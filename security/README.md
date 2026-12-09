# HHF App Catalogue — daily CVE feed

One JSON feed of new CVEs and security advisories for the apps in the
HHF Technology Forum app catalogue, rebuilt every day and committed to
this repo so every run is traceable in git history. The forum's apps
page checks the stable root `security/latest.json` first; downloads after a change read the matching archive parts.
`latest.json` is the fresh, open-focused file users fetch; archived
history is split into `security/archive/state-NNN.json` parts. Every
JSON file stays below 6 MB.

## Files

```
security/
  latest.json                  fresh current state: open advisories + archived counts
  archive/state-NNN.json       archived state, split below 6 MB per file
  runs/YYYY-MM-DD.json         that day's new / updated / archived / delta
  runs/YYYY-MM-DD-part-NNN.json  oversized run records, split below 6 MB
  runs/index.json              listing of all run files
  review/name-matches.json     low-confidence candidates for human review
  ignore.json                  [{id, app_reference, reason}] — suppresses new matches
  osv-map.json                 curated non-Go OSV package mappings ({} now)
  ghsa-state.json              GHSA scan cursor (next repo index, see below)
  requirements.txt             Python dependencies (requests, PyYAML)
  scripts/cve_feed.py          the runner (stdlib + requests + PyYAML)
  README.md                    this file
.github/workflows/security-cve.yml   the daily workflow
```

## Inventory — the only source

`config/releases.yml` is the only inventory source. No scraping of
`/apps`, no forum API, no other repos. Every run parses it fresh, so an
app added to the forum appears in the next morning's run.

- `app_reference` is the exact key/slug `releases.yml` uses for the
  entry, copied unchanged. `name` and `repo` are copied verbatim too.
  Nothing is normalised, guessed or enriched.
- 13 entries have no `app_reference` (Pangolin-family sub-entries using
  `icon_app`). They are keyed by their full repo instead (`fosrl/newt`,
  `fosrl/badger`), so two repos sharing a slug can never collide; when
  several entries share one repo (the `fosrl/apple` iOS/macOS pair) they
  share one entry, named after the repo. The entry's `app_reference`
  field holds the map key for these.
- `inventory_delta` in each run file lists the keys added to or removed
  from `releases.yml` since the previous run. The previous inventory is
  reconstructed from the run-file ledger (union of all `added` keys
  minus all `removed` keys), so **do not delete run files** — they are
  the inventory ledger as well as the audit trail. The persisted delta
  is the NET change for the date, from the inventory before that date:
  re-running a date recomputes it, so a rerun never erases the recorded
  additions (the 24 Nov +1,148 survives), and a removal plus a
  same-date re-add nets to no change. The live-state transitions are
  computed separately, from the inventory the ledger currently implies
  for the date: an app that returns is restored exactly once, and an
  app that is gone is removed exactly once.

## Sources

All feed-pull, no per-app scraping. A run covers the calendar day given
by `--date` (default: yesterday, UTC — the last complete day).

| Source | What it contributes |
| --- | --- |
| **NVD** | CVEs published in the 24 h window. Keyless by default (5 req/30 s); the optional `NVD_API_KEY` env var is honoured when set (50 req/30 s). A second query by `lastMod*` re-reads CVEs changed after their publication day (live runs only, not `--from-file` replays), so a CVE that gains its first CPE, or is rejected upstream, is reconciled on the next run instead of being missed forever. A rate-limit or outage answer (HTTP 403, 429 or 5xx, or a dropped connection) is retried after 10, 30 and 60 s before the run gives up; a rejected API key (HTTP 404) switches the run to keyless. |
| **CISA KEV** | The full Known Exploited Vulnerabilities catalogue (one file). Sets the `kev` flag on any advisory whose CVE is listed, and adds KEV-direct advisories for catalogue apps even when the CVE is older than the window. Only entries added on or before the run date flag advisories: an entry added later is not retroactively applied to earlier run dates (the KEV catalogue is fetched whole on every run, so an unbounded lookup would backdate every later addition). |
| **OSV** | Batch query for Go packages only — `github.com/{owner}/{repo}`, ecosystem `Go` — plus any curated mapping in `osv-map.json`. The batch endpoint returns only id + modified per advisory, so the full record is fetched from `/v1/vulns/{id}` for results modified on or after the window start (that is where the publication date, aliases, version ranges and withdrawal status live); without it no new OSV advisory can enter the feed. The gate is the window start, not the window: a record OSV publishes late in the day and edits after midnight must still be fetched by the run for its publication date. When a repo is queried under several package identities (the Go lookup plus a curated mapping), the record is evaluated against each package and the one with a fixed version wins, so a curated package's fix is not missed. Adds structured `fixed_in` (from version ranges), GHSA aliases, and GHSA-only advisories (no CVE) published in the window. Records modified in the window refresh already-open advisories. Per-query pagination (`next_page_token`) is followed. |
| **GHSA** | Per-repo `/repos/{owner}/{repo}/security-advisories`. Only runs when `GITHUB_TOKEN` is set (the daily workflow provides it); local runs skip it and note that in the run file. Returns all open advisories for the repo, so it also catches advisories NVD has not enriched yet. Only advisories in state `published` enter the feed as hits; `withdrawn` items are kept so the withdrawal is recorded, and `draft`/`closed` items are skipped (an unpublished advisory must not reach a public feed). A repo is checked for public visibility first — private repos are skipped and counted in `ghsa_private_skipped`. Pages are followed via the `Link` header's `rel="next"` URL. The Actions token allows 1,000 REST requests/hour and the catalogue has 1,148 repos, so one run cannot cover the whole list: the scan stops at 800 requests and resumes from `security/ghsa-state.json` (an index into the sorted repo list) on the next run, wrapping to 0 once the whole list has been covered. A quota error stops the scan cleanly without advancing past the failing repo. |
| **ecosyste.ms** | One `advisories.ecosyste.ms/api/v1/advisories/lookup?repository_url=` call per inventory repo (about 2,700, four at a time, about five minutes). It lists every advisory whose affected repository is that repo, from GHSA, OSV and the CVE list. Live runs only (a `--from-file` replay skips it; `--no-ecosystems` turns it off). Lookups stop when fewer than 200 requests of the hourly quota remain, after 30 minutes, or after 20 failed answers in a row (an outage); answers already in are kept and the run finishes with partial coverage. The contact address for ecosyste.ms's polite pool comes only from the `HHF_ECOSYSTEMS_MAILTO` environment variable (an Actions variable), never from a file. It does two things, described under *ecosyste.ms checks* below. |

## Confidence

Every advisory carries one of these. `cpe`, `repo`, `text`, `product`
and `ghsa` are high confidence and go into `latest.json`; `name` is low
confidence and goes only to `security/review/name-matches.json`.

| Confidence | Meaning |
| --- | --- |
| `cpe` | A CPE product name in the NVD record equals the app's normalised repo slug or `app_reference`. |
| `repo` | The CVE references the exact repo, or the affected product is the repo: a GHSA/OSV record for the repo, or an NVD description naming `owner/repo`. KEV hits never get `repo`. |
| `text` | Description text only: an NVD description whose subject is the app — the app is the first-named product in the description, passing the subject guard — or a KEV vendor/product name match that does not name the same app in both fields. The CVE does not reference the repo. |
| `product` | A KEV hit where BOTH the KEV `vendorProject` and `product` exactly match the same app in `releases.yml`. A plugin entry names the vendor but a different product, so it lands in `text`, not `product`. |
| `ghsa` | The hit came from the GHSA source for that repo. |
| `name` | Low confidence, review file only: matched only by the display name as a passing mention, or via a generic/blocklisted term. |

Matching rules (from the v3.6 dry-run matcher, verified on 4,232 CVEs):

- **First-term-wins.** A CVE description usually leads with the
  vulnerable product; other inventory apps named later are connectors,
  components or mentions. Only the app(s) named first count; the rest
  become `passing_mention` review candidates.
- **Blocklist.** Single generic words (`linux`, `server`, `core`, `app`,
  `windows`, …) and measured collision terms (`panel`, `notes`,
  `webmail`, `webhook`, `relay`, `trip`, `vector`, `pulse`, `unbound`,
  `dash`, `manifest`, `gravity`, `apple`, `plane`, `frontend`,
  `recipes`, `certificates`, `flood`, `sink`, `anchor`, `slash`,
  `memories`, `haven`, `operational`, `wishlist`, `twenty`,
  `analytics`, `plausible`, `news`, `docs`, `runs on`, `sync in`,
  `self hosted`) never produce a hit. They are counted per day in the
  run files instead of being dropped, but are not listed in the review
  file (see `security/review/name-matches.json` below).
- **Subject guard** (`wordpress`, `woocommerce`, `semaphore`, `bracket`,
  `prestashop`, `sunshine`): the description must start with the app
  name, so plugin CVEs and kernel mentions do not match the core app.
  Failures become `subject_guard` review candidates.
- **Hyphen-compound guard.** A term followed by `-` in the original
  text (`gitea-mirror`, `pterodactyl-addon`) names a different product.
  Recorded as `hyphen_compound` review candidates. A term preceded by
  `-` is also a compound (`custom-homepage` is Posit's endpoint, not
  the Homepage app) — unless the word before the hyphen is one of the
  app's own terms (the app's own hyphenated name).
- **Qualified-name guard.** A term preceded by a capitalised word that
  is not one of the app's own name/repo terms (`Autodesk Fusion`,
  `PluginUs.Net WOLF`) names a different product's feature. Recorded as
  `qualified_name` review candidates. Articles and prepositions
  (`The Traefik…`) are ignored, and a qualifier that IS one of the
  app's terms (`AdGuard Home`) still hits.
- **Component guard.** A term preceded by `its`/`their` with a
  component word (`integration`, `component`, `module`, `extension`,
  `connector`, `adapter`) in the next three words (`its HedgeDoc
  case-notes integration`) is a feature of another product. Recorded as
  `component_mention` review candidates. `plugin` is deliberately not
  a component word — genuine plugin CVEs say `X plugin`.
- **Path guard.** A term preceded by `/` (`/api/gitea/test-connection`)
  is part of a URL/file path, not the product.
- **Dotted-name guard.** A term followed by `.` plus a letter
  (`haproxy.router.openshift.io`) is part of a domain/annotation.
  Recorded as `dotted_name` review candidates — unless the dotted name
  is the app's own name (`changedetection.io`, `rocket.chat`,
  `draw.io`, …), in which case the mention is the product. Dots are
  normalised to spaces before term matching (like hyphens), so a
  description naming `draw.io` directly matches at all.
- **Per-term exclusions** (`TERM_EXCLUDE` in the script): a term is
  skipped when the description contains a marker naming a different
  product or context — `fusion` + VMware/ThemeFusion, `ghost` + Hide My
  WP Ghost, `postal` + POSTAL 2/Steam, `coder` + Kiro, `outline` + Leo,
  `bracket` + Typesense, `semaphore` + kernel, `keycloak` + HCL,
  `atuin`/`stash` + linux kernel, `prometheus` + LXD,
  `ntfy` + linux kernel (nouveau kernel code), `gitea` + gitea-mirror,
  `haproxy` + openshift (OpenShift Router is HAProxy-based; HAProxy
  itself is only the injection target). Recorded as `term_exclude`
  review candidates.
- **KEV.** `kev` is a separate boolean flag on the advisory, not a
  confidence tier. A KEV-direct hit (CVE known only from the KEV feed)
  matches on the KEV `vendorProject` OR the `product`, exact key,
  skipping blocklisted generic keys — the v3.6 rule, validated in the
  dry run. A KEV-direct hit is `product` when BOTH the `vendorProject`
  and the `product` exactly match the same app in `releases.yml`;
  otherwise it is `text`. KEV names the product, it does not reference
  the repo, so KEV hits never get `repo`. This keeps plugin CVEs out of
  the product tier: a WordPress plugin entry names the vendor WordPress
  but a different product, so it lands in `text`. The product names the
  vulnerable product, so when it matches a catalogue app, a vendor match
  to a DIFFERENT app gets no hit at all (the vendor is the
  ecosystem/company, not the product). The vendor often names
  the company, not the product (Teclib → GLPI, Apache → Superset,
  Grafana Labs → Grafana), so those hits are `text` too. Excluded pairs
  — Ivanti Sentry and ONLYOFFICE Docs — never match. A vendor or product
  that matches
  only via a blocklisted term (Apple → the Pangolin Apple client,
  Linux → the Pangolin Linux client) is a `name` candidate (`blocklist`
  reason). KEV `name` candidates are listed only when the KEV entry
  was added in the run window, so stale entries are not re-listed
  every day.
- **Ignored ids.** Any `(id, app_reference)` in `security/ignore.json`
  suppresses NEW matches for that pair. An open advisory that is added
  to the ignore list is archived with reason `ignored` and stays in the
  public history (in the archive state files and in earlier run
  files) — the ignore list is not a deletion tool. Removing the entry
  reopens the advisory on the next run.

## ecosyste.ms checks

- **Confirmation.** Each open advisory of an app whose lookup answered gets `"ecosystems": "listed"` or `"unlisted"`. A `text` hit from another source becomes `repo` tier, with `"confirmed_by": "ecosyste.ms"`, so the forum shows it publicly, only when the record names the app's repo as *the* affected one: the repo is the only entry of `affected_repository_urls`. `repository_url` is not used: ecosyste.ms sets it from the first repository link in the references. The lookup also returns records that merely reference the repo (an Uptime Kuma CVE lists Dockge too); those mark the hit `listed` but leave it `text`. An unlisted `text` hit stays `text` (staff review). Ids are compared in the feed's form, so a stored upper-case GHSA alias matches. Apps whose lookup failed are left unchanged: a failure never confirms or denies.
- **Advisories only ecosyste.ms knows.** A record whose ids (CVE, GHSA, GO) match nothing the app already holds (open, archived, removed, ignored or withdrawn) enters as `source: "ecosystems"`, `confidence: "text"`, so staff review it before it is public. Withdrawn records, records with no usable id and records published more than 365 days before the run date are skipped. Fixed versions come from the record's packages that are the app's own (the repo path, a Go `/vN` suffix allowed, or a name whose last segment is exactly the repo name; `traefik-plugin-x` is not Traefik), otherwise, for a record that names the app's repo as the affected one, from the same "before X" wording the NVD path reads. A record that only references the repo gets no fixed version, so it is never archived as fixed.
- **Versions for those.** Apps whose open advisories all came from ecosyste.ms and are still `text` tier (a later GHSA record that raises one makes it public, and it is checked on GitHub like any other) do not spend the GitHub token's latest-release budget, and the GHSA scan does not reserve lookups for them on runs where ecosyste.ms runs (with `--no-ecosystems` or a replay they are reserved and checked on GitHub as before). Their advisories are judged against `repos.ecosyste.ms`'s release index instead. That index lags GitHub by days to weeks, so it can only archive fewer, never one that is still affected. It is used for nothing else: the app's displayed `latest_release` and the Past rules stay on GitHub.

The run file records `ecosystems_repos`, `ecosystems_errors`, `ecosystems_added`, `ecosystems_confirmed`, `ecosystems_versions` and `ecosystems_version_errors`, and `source_coverage.ecosystems` holds the source status.

## `security/latest.json`

Top-level keys:

| Field | Meaning |
| --- | --- |
| `schema_version` | `1`. Bump when the shape changes. |
| `generated_at` | UTC timestamp of the run that wrote the file. |
| `inventory` | `{"source": "config/releases.yml", "apps": <entry count>}`. |
| `summary` | `{"open": N, "archived": N, "new_today": N, "critical_open": N, "kev_open": N}` — counts over open advisories, except `archived` (all archived) and `new_today` (this run's new count). |
| `archive_files` | Archived-state parts, e.g. `["archive/state-001.json"]`. Full archived advisory objects live there, not in `latest.json`. |
| `apps` | Map keyed by `app_reference` (or the repo-slug fallback). Only apps with at least one open or archived advisory appear. |
| `removed_apps` | Whole entries for apps gone from `releases.yml` that had advisories. Never dropped. |

Per-app entry:

| Field | Meaning |
| --- | --- |
| `app_reference` | The map key; for fallback entries it is the full repo (e.g. `fosrl/newt`). |
| `name` | Display name, verbatim from `releases.yml` (repo slug when several entries share a fallback key). |
| `repo` | `owner/repo`, verbatim from `releases.yml`. |
| `open_count` | Number of open advisories. |
| `max_severity` | Highest severity among open advisories, or `null` when none are open. |
| `open` | List of advisory objects (below), severity descending, then id. |
| `archived_count` | Number of archived advisories for the app. The archived objects are in the `archive_files` parts. |
| `latest_release` | The app's latest version from GitHub (see "Archiving"), present once a token run has looked it up. Kept when a later lookup fails. |
| `latest_release_checked` | Run date of the last successful lookup. |
| `latest_release_error` | Why the last lookup found no version (`no_version_tag`, `unparseable_tag`, `not_github`, `budget`, `http_403`, …). Absent after a successful lookup. |

Advisory object — every field is always present; `null` when unknown:

| Field | Meaning |
| --- | --- |
| `id` | `CVE-…` when one exists, else the `GHSA-…` id. |
| `aliases` | Other ids for the same advisory (GHSA, CVE, GO-…). Sorted. |
| `source` | `nvd`, `ghsa`, `osv` or `kev` — the source that first found it. |
| `confidence` | `cpe`, `repo`, `text`, `product` or `ghsa` (see above). |
| `severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` or `UNKNOWN`. |
| `score` | Numeric CVSS base score, or `null` (KEV records carry no score; OSV records carry one when the OSV severity entry has it). NVD severity reads CVSS 4.0, then 3.1, 3.0, then 2.0 — for V2 the `baseSeverity` sits beside `cvssData`, not inside it, and when it is absent the severity is derived from the score (V2 has no CRITICAL: ≥ 7.0 HIGH, ≥ 4.0 MEDIUM, > 0 LOW). |
| `kev` | `true` when the CVE is in the CISA KEV catalogue. |
| `title` | One line: first sentence of the description, or the KEV vulnerability name. |
| `summary` | Short plain text (description truncated to 300 chars). |
| `affected` | Affected range as stated by the source, e.g. `< 3.7.18`, `<= 6.43.1`, `>= 1.6.0, < 1.6.6`. |
| `fixed_in` | First version not affected, or `null`. See "Fixed versions" below. |
| `fixed_branches` | Every branch fix named by the source (e.g. `["1.123.96", "2.47.6", "2.48.3", "3.2.2"]`), ascending; `null` when the source names no fix. `fixed_in` is the highest of these. |
| `fixed_after` | GHSA only, present when set: exclusive bounds from `patched_versions` (`"> 4.0.3"` gives `["4.0.3"]`). Compared with `fixed_in`: the higher bound decides. |
| `latest_release` | The repo's latest GitHub release tag (leading `v` stripped), or `null`. Populated only when a token is available; see "Archiving". |
| `remediation` | `{"action", "text", "workaround", "links"}` — see "Remediation". |
| `published` | CVE/advisory publication date (`YYYY-MM-DD`). For KEV-direct hits, the date the CVE was added to KEV. |
| `first_seen` | Date this feed first saw the advisory. |
| `last_seen` | Last date the advisory appeared in a source pull (NVD window, KEV catalogue, OSV batch or GHSA list). |
| `status` | `open` or `archived`. |
| `archived_at` | Date it was archived, or `null`. |
| `archive_reason` | `fixed_in_latest`, `withdrawn`, `ignored`, `historical`, `app_removed`, or `null`. |
| `references` | `{"nvd": <url or null>, "ghsa": <url or null>, "kev": <catalogue url or null>}`. |

### Fixed versions

`fixed_in` is derived from source data only, never invented:

- NVD descriptions state it as `before X` / `prior to X` (`X` is the
  first fixed version) or explicitly as `fixed in X` / `patched in X` /
  `upgrading to X`. When several branches are named (`before 2.11.62,
  3.x before 3.7.18`, or one `before` introducing a list, `before
  1.123.96, 2.47.6, 2.48.3, and 3.2.2`), `fixed_in` is the highest bound
  — the current line's fix. Taking only the first version of a list is
  unsafe: `Upgrade to 1.123.96 or later` would bless 2.47.5, which
  predates its branch's fix (2.47.6). A comma/and-separated list item
  that is a pre-release (`3.8.0-rc.1` in `before 3.7.18, and 3.8.0-rc.1
  contain...`) is a vulnerable version of another branch, not a fix, so
  it is skipped; only a version directly after a `before`/`fixed in`
  marker counts as a fix (`3.8.0-rc.1 before 3.8.0-rc.2` fixes in
  rc.2). Pre-release versions compare semver-style (`rc.1` < `rc.2` <
  the release), and build metadata is ignored (`1.2.3+build.7` ==
  `1.2.3`). `through X` / `X and earlier` /
  `up to X` mean `X` is still vulnerable, so `fixed_in` stays unknown
  and `affected` is `<= X`. A version followed by `of <product>`
  (`upgrade to 2.4.1 of the proxy`) is a dependency's version, not the
  app's fix, so it is skipped. When the description states a lower
  bound (`Kestra 1.3.24 before 2.0.0`) and names exactly one fixed
  version, `affected` is `>= 1.3.24, < 2.0.0`; with several branch
  fixes the lower bound is ambiguous and is dropped. `fixed_branches`
  lists every branch fix named (`["1.123.96", "2.47.6", "2.48.3",
  "3.2.2"]`), so the remediation text can name them all instead of
  blessing one version for every branch.
- OSV records give it structurally (version-range `fixed` events);
  GHSA repository advisories give `patched_versions` (one version,
  `>= X`, or several comma-separated branches), the global API gives
  `first_patched_version`, and a range with a single upper bound
  (`< X`) implies `X` when neither is set. When sources disagree, the
  highest fixed version wins.
  An exclusive bound (`> 3.0.41, > 4.0.3`) is not a fix version: it
  goes in `fixed_after` (GHSA only, absent otherwise). The current
  fix is the highest of `fixed_in` and `fixed_after` (exclusive wins a
  tie): a release counts as fixed at or above it when inclusive, and
  only strictly above it when exclusive. Older branch fixes never
  archive on their own. When a repository
  advisory names several packages (BigBlueButton and ScaleLite), only
  the tracked app's package supplies fixes; if none matches, all do.
- No bound in the source means `fixed_in` is `null` — even when a fix
  obviously exists somewhere. The advisory then says so (`monitor`).

- A GHSA advisory that names no fix, was published more than 90 days
  before the run (`OUT_OF_RANGE_DAYS`) and is not KEV archives as
  `fixed_in_latest` when the app's latest release is clear of every upper
  bound of its affected range (above `<= X`, or at least `X` for `< X`) (`<= 4.6.2`, `< 4.6.2`, a single version,
  or each line of `stable <= 2.7.8; beta <= 2.8.0.beta6`). Every clause
  must parse in full, so a range with no upper bound, a commit cutoff
  (`< 64e00e7`), a wildcard (`0.23.x`) or free text stays open. When
  GitHub revises a range that names no fix, the new range replaces
  the stored one before this check. Every vulnerability row's range is
  kept (`<= 1.0.0; = 1.5.0`), and a row with no range sets
  `range_open`, which keeps the advisory open. Only records written by this
  converter (`ranges_complete`) qualify: older stored records kept just
  the first row's range and wait until the GHSA scan reaches their repo. An unfixed issue
  usually gets its range widened within weeks, which reopens it.

### Remediation

Derived from the source data only:

| `action` | When |
| --- | --- |
| `upgrade_urgent` | `fixed_in` is known and the advisory is KEV-listed or CRITICAL. Text: `Upgrade to <fixed_in> or later.` When the source names several branch fixes, the text adds `Also fixed in <others>.` — `Upgrade to 3.2.2 or later. Also fixed in 1.123.96, 2.47.6, 2.48.3.` |
| `upgrade` | `fixed_in` is known. Text: `Upgrade to <fixed_in> or later.` (plus the branch list when there is one). |
| `mitigate` | No fix, but the source provides a workaround. `workaround` holds it. |
| `monitor` | No fix published yet. Text: `No fix published yet.` |

`links` lists the source URLs (NVD detail, GHSA advisory, KEV
catalogue, and any advisory-type references from OSV/GHSA).

## Archiving (never delete history)

An open advisory moves to `archived` when:

| Reason | Trigger |
| --- | --- |
| `fixed_in_latest` | `latest_release >= fixed_in`. Compared semver-style; anything unparseable leaves the advisory open (safe fallback). |
| `withdrawn` | Rejected/withdrawn upstream (NVD `vulnStatus: Rejected`, an OSV `withdrawn` field, or a GHSA `withdrawn_at`). |
| `ignored` | The `(id, app_reference)` pair was added to `security/ignore.json`. |
| `historical` | A GHSA-only advisory first found in this run, published more than 365 days before the run date, for an app whose latest release could not be looked up this run. The GHSA scan returns every advisory a repo has ever published, so this keeps a repo's first scan from opening years of old issues. KEV advisories and advisories already in the feed (open or archived) are never archived this way. Apps with a historical advisory are included in the latest-release lookup; once a version is known, an advisory fixed in it is relabelled `fixed_in_latest` and any other one reopens. |
| `app_removed` | The app left `releases.yml`. The whole app entry moves under `removed_apps`; its open advisories are archived with this reason. |

Archiving sets `status`, `archived_at` and `archive_reason` and keeps
every other field unchanged. An archived advisory that comes back with
a material change (a new fixed version, a severity change, new
aliases — for example, a regression, or an app returning to
`releases.yml`) returns to `open` with a new `first_seen`; the old
archive copy stays. An unchanged archived advisory returned by a
source is not reopened: it would be archived again on the same run and
add a duplicate new+archived event to every day's history — unless its
archive reason no longer applies (an ignore entry was removed from
`ignore.json`, or an upstream withdrawal was lifted), in which case it
reopens.

`latest_release` is looked up for every app with an open advisory,
only when a token is available. The latest GitHub release comes
first (its configured `tag_prefix`, then a leading `v`, stripped). A
repo with no releases, or whose release tag is not a version, falls
back to the highest version among its 100 most recent tags
(pre-release tags only when the app tracks pre-releases). GitLab and
Forgejo repos are not looked up (`not_github`). The check stops just
short of the token's 1,000 requests/hour, after the GHSA scan, and
the apps it skipped or could not resolve are listed in the run file's
`sources.latest_release_failed`. Only a version looked up successfully in the same run can archive an advisory as `fixed_in_latest`; a stored `latest_release` from an earlier run is kept for display but never used to archive, and a failed lookup (including a release tag that is not a version) leaves the stored version and its date as they were. Any failure leaves the advisory open.

A run inside GitHub Actions without `GITHUB_TOKEN` fails instead of
committing a run that silently skipped GHSA and this check.

## `security/runs/YYYY-MM-DD.json`

One file per run. Fields:

| Field | Meaning |
| --- | --- |
| `schema_version`, `date`, `generated_at` | As in `latest.json`; `date` is the run date. |
| `window` | `{"start", "end"}` — the UTC day covered (`[date 00:00Z, next day 00:00Z)`). |
| `sources` | `{"nvd_pulled", "nvd_file", "nvd_modified_checked", "nvd_modified_reconciled", "kev_entries", "osv_queried", "osv_records_in_window", "ghsa_checked", "ghsa_advisories", "ghsa_error", "ghsa_repos_scanned", "ghsa_next_index", "ghsa_budget_hit", "ghsa_private_skipped", "latest_release_checked", "latest_release_failed"}`. `nvd_file` is the file name of the saved pull used (never a local path), or `null` for a live pull. `nvd_modified_checked` / `nvd_modified_reconciled` are the post-publication re-read (live runs only). `ghsa_repos_scanned` / `ghsa_next_index` show where the resumable GHSA scan got to; `ghsa_budget_hit` means it stopped at the 800-request budget and resumes next run; `ghsa_private_skipped` counts advisories skipped because their repo is private. `latest_release_checked` is how many apps had their latest version looked up; `latest_release_failed` lists `{app_reference, error}` for each app left without one. |
| `inventory` | `{"source": "config/releases.yml", "apps": <entry count>}`. |
| `inventory_delta` | `{"added": [keys…], "removed": [keys…]}`. The first run lists every key under `added`. |
| `new` | Advisory objects that entered `open` this run. Each carries an extra `app_reference` field (and `reopened: true` when it returns from the archive). |
| `updated` | Open advisories whose material fields changed this run (severity/score assigned later, `fixed_in` now known, KEV flag newly set, aliases added, confidence upgraded by stronger evidence). `last_seen` bumps and `latest_release` refreshes do not count. A severity-only update never rewrites a precise stored `affected` range — only a raised `fixed_in` moves its upper bound, and a range with a lower bound keeps it. |
| `archived` | Advisory objects archived this run (with `app_reference`). |
| `summary` | `{"new", "updated", "archived", "by_confidence": {cpe/repo/text/product/ghsa counts among new}, "kev_new", "name_matches_set_aside", "name_matches_by_reason": {reason: count}}`. |
| `state_after` | `{"open", "archived", "critical_open", "kev_open"}` after the run. |

When a run's records would make its JSON file 6 MB or larger, the
`YYYY-MM-DD.json` file becomes a manifest with empty `new` / `updated`
/ `archived` lists and a `parts` list; the records live in
`runs/YYYY-MM-DD-part-NNN.json` files, each below 6 MB.

`security/runs/index.json` lists every run file with its date, file
name and counts. Re-running a date merges with that date's existing
run file: entries a previous execution recorded stay, and only
genuinely new ones are added. The state, not the run file, decides
what counts as new.

## `security/review/name-matches.json`

A cumulative queue of plausible low-confidence candidates, one entry
per `(cve, app, reason)`, carried forward across runs:

| Field | Meaning |
| --- | --- |
| `cve`, `app_reference`, `app`, `repo` | What matched. |
| `term` | The term that matched (description term, or KEV product/vendor name). |
| `reason` | `hyphen_compound`, `term_exclude`, `subject_guard`, `passing_mention`, `dotted_name`, `qualified_name`, `component_mention`. |
| `published`, `summary` | Date and a short description excerpt. |

Generic-term `blocklist` matches are counted per day in each run
file's `summary.name_matches_set_aside` (with a
`summary.name_matches_by_reason` breakdown) but are not listed here:
they are dominated by common words (`server`, `core`, `linux`) and
number in the thousands per week — noise, not reviewable candidates.
The file is a queue for a human to confirm or add to `ignore.json`,
not a feed. Candidates added to `ignore.json` are dropped from the
queue on the next run, not carried forward.

## `security/ignore.json` and `security/osv-map.json`

- `ignore.json`: `[{"id": "CVE-…", "app_reference": "…", "reason": "…"}]`.
  An entry suppresses NEW matches for its `(id, app_reference)` pair
  and archives an already-open advisory as `ignored`; the archived copy
  stays in the public history. Starts empty.
- `osv-map.json`: `{"owner/repo": {"ecosystem": "npm", "package": "name"}}`
  for repos whose package lives in an ecosystem other than Go. Starts
  empty; Go packages need no entry (the mapping is deterministic).

## Running locally

```bash
# Install the dependencies first:
pip install -r security/requirements.txt

# One day from the saved NVD pull (backfill):
python3 security/scripts/cve_feed.py --from-file nvd-7d.json \
    --date 2026-11-24 --releases-file releases.yml

# A full live run (needs no token; GHSA and latest_release are skipped):
python3 security/scripts/cve_feed.py --live --date 2026-12-01

# With a token (GHSA + latest_release, as the workflow does):
GITHUB_TOKEN=ghp_… python3 security/scripts/cve_feed.py --live
```

Options: `--root PATH` (repo root, default: parent of `security/`),
`--releases-file PATH` (default: `config/releases.yml` in the repo
checkout), `--date YYYY-MM-DD` (default: yesterday UTC), `--from-file
PATH`, `--live`, `--no-kev`, `--no-osv`, `--no-ghsa`. Dependencies:
Python 3.12 plus `security/requirements.txt` (`requests`, `PyYAML`).
The script never writes outside `security/` and never touches
`config/releases.yml`.

## The workflow

`.github/workflows/security-cve.yml` runs the script daily at 02:30
UTC (08:00 IST) — **the schedule is commented out until the initial
PR is merged**; `workflow_dispatch` is enabled for manual runs.

- Concurrency group `security-cve`, `cancel-in-progress: false`.
- Permissions: `contents: write` only.
- It fetches `releases.yml` from the checkout, runs the script, validates
  every JSON output, aborts if anything outside `security/` changed
  (`git status --porcelain` guard), then commits only paths under
  `security/` with message `security: daily CVE run YYYY-MM-DD`,
  runs `git pull --rebase`, and pushes.
- Commits use the neutral `github-actions[bot]` identity. No personal
  name, login or email appears in any file, commit or branch name.
- `NVD_API_KEY` is read only if the secret exists; no secrets are
  created by the workflow.

## Known limitations

- **NVD enrichment lag.** In the 24–30 Nov 2026 window only 60 of
  4,232 new CVEs (1.4%) had any CPE data, and most sat at
  Received/Deferred for days. Description matching carries the signal;
  the 24 h window means a CVE is evaluated once, at publication. KEV,
  OSV and GHSA (not window-bound in the same way) partly compensate.
- **No deployed-version data.** A hit means "this app has a new CVE,
  fixed in X", not "your install is vulnerable". `fixed_in_latest`
  compares against the repo's latest release, which is the closest
  available proxy.
- **Coverage.** 1,150 inventory entries cover ~89% of the 1,294
  catalogue apps; the 144-app gap is a separate reconciliation (the
  catalogue lists apps `releases.yml` does not).
- **GHSA and `latest_release` need a token.** Local runs skip both;
  the first scheduled run populates them.
- **Matcher false positives.** Description matching is heuristic. The
  backfill cross-check against the v3.6 dry run found and fixed three
  (Linux-kernel `ntfy` code identifiers, `gitea-mirror`, OpenShift
  Router vs HAProxy); the review file and `ignore.json` exist for the
  rest. See the run files' `name_matches_set_aside` counts.

### Publication contract and source coverage

Before publishing, the workflow runs
`python3 security/scripts/validate_cve_feed.py` against the staged generation
and repeats the check after rebasing. The validator checks v1 inline or split
layout, exact ordered archive paths, part numbers and generation, app identity,
advisory status and IDs, conflicting open copies and raw archive counts. Archived
duplicates and overlap with an open row are valid publisher history. Contract
fixtures in `tests/fixtures/cve_contract` are shared with the consumer; pull
requests exercise them offline without write credentials. Decoded size limits
mirror the receiver: 24 MiB for an inline or split root, 6 MiB per archive part,
16 archive parts, and 32 MiB total including the second pinned split-root read.

The publisher also validates the prior generation before rebuilding its state.
Only a missing root starts a new feed; a bad part or count aborts without
rewriting outputs. The gate checks published counts when present, including
raw archive history for removed apps. Split-feed ordering fields allow null
or strings of at most 40 UTF-8 bytes.

For an isolated preparation of v2, copy an existing validated split generation
to a scratch directory and run
`python3 security/scripts/validate_cve_feed.py --security-dir /path/to/security --publish-v2`.
The scheduled workflow does not enable v2. The parallel `v2/latest.json`
manifest (64 KiB maximum) has schema 2, the exact `generated_at`, and ordered
`files` descriptors with `kind`, `path`, `bytes` and `sha256`. The root
comes first; archive descriptors follow the split-v1 order. Relative paths are
`blobs/<sha256>.json`. Never overwrite a mismatched blob. Write blob files and
validate before replacing the manifest, then publish the files in one commit.
Leave v1 accessible until observation and rollback gates are met. Old v2 blobs
remain immutable and are retained; any future pruning requires a separate
retention policy covering in-flight manifests. Roll back by selecting v1 on
the consumer; never assume a corrupt v2 manifest means v2 is absent.

The root and run metadata have a separate `source_coverage` map for
NVD, KEV, OSV, and GHSA. Source status is `ok`, `partial`, `failed` or
`disabled`; each retains the last fully successful source window across
partial/failed runs and older replays. OSV reports attempted, successful and
failed packages, failed batches and failed detail fetches. A package counts
only after all its pages succeed. GHSA shows eligible and completed repos,
sweep ID, safe stop reason and next position. The UTC window dates
`last_progress_at` and `last_completed_sweep_at` are separate. Older replays
do not advance the live cursor or add another stalled window.
GitHub job success is not equivalent to full source coverage. An NVD primary
fetch failure, including incomplete pagination, prevents publication. A
failed modification pull marks NVD partial without advancing its last
successful window. See the
workflow failure and the last good window.

Initial operator review thresholds: publisher or non-GHSA source window older than
36 hours, a published generation not applied within four hours, or GHSA
`stalled_runs >= 2` across distinct windows. The plugin observes the applied generation separately;
source coverage does not make a failed import healthy. The pinned Dec 4–7
sample reached the GHSA budget every run but the cursor advanced
(292, 594, 908, 1214); this verifies a partial sweep, not a repo blocked on the
same page. Do not skip repositories or change page continuation without
evidence of that case.

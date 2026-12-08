# hhf-forum-automation

Automation for forum.hhf.technology:

- **Docs import** (`src/hhf/docs_import.py`, `config/docs.yml`): imported MDX docs into forum topics. It was a one-off import, so it no longer has a workflow; run `python -m hhf.docs_import --dry-run` locally to preview, with the same `DISCOURSE_*` variables, if it is ever needed again.
- **Form sync** (`form-sync.yml`, `src/hhf/form_sync.py`, `forms/`): keeps the onboarding form in sync from `forms/onboarding.yml`.
- **Release feed** (`release-feed.yml`, `src/hhf/release_feed.py`, `config/releases.yml`): see below.

Secrets: `DISCOURSE_URL`, `DISCOURSE_API_KEY` (set with `scripts/set-secrets.sh`).

Where the forum credentials live:

- **`forum-feed` environment** (deployment branch `main`, no required reviewers): used by `release-feed`, which runs on a schedule, on pushes of `config/releases.yml` and on dispatch.
- **`forum-production` environment** (deployment branch `main`, required reviewers): used by `form-sync`.
- Each environment holds its own `DISCOURSE_URL` and `DISCOURSE_API_KEY`, and the optional variable `DISCOURSE_API_USERNAME`, the forum account the key belongs to. Without that variable the workflows act as `system`. The release feed also reads `WORKFLOW_WEBHOOK_URL_RELEASE` and `WORKFLOW_WEBHOOK_TOKEN` from `forum-feed`.
- Repository-level secrets with the same names still work, because environment jobs can read them, but environment values win. `scripts/set-secrets.sh` writes only repository-level secrets, so set the environment secrets in Settings > Environments, including `WORKFLOW_WEBHOOK_URL_RELEASE` and `WORKFLOW_WEBHOOK_TOKEN` in `forum-feed`. Delete the repository-level copies only after every environment holds the secrets its jobs read.
- The API user must be an admin: provisioning creates groups through `/admin/groups.json` and changes the `default_categories_muted` site setting, and form sync edits Discourse Workflows.

The daily briefing and weekly advisory moved to https://github.com/hhftechnology/hhf-blog-automation.

## Release feed

### Forum-managed approval and large imports

The catalogue can generate configuration PRs after staff approval in the forum, including one PR for a reviewed 2,000-app selection. Its dedicated GitHub App verifies the approved contents and successful `validate` checks before merging. Manual configuration PRs remain supported. Owner setup and forum behavior are documented in the catalogue's `docs/release-onboarding.md`.

New channel provisioning runs immediately after configuration merges, then continues every fifteen minutes. Each run handles at most fifty incomplete channels and checks a ten-minute deadline between channels. `state/release_provisioning.json` records partial IDs, activation timestamps and safe error classifications; only completed channels enter `state/release_channels.json`. One failed channel does not prevent other selected channels or existing release polling. Retrying reuses existing resources.

Release polling remains every six hours. It reads all GitHub release pages, distinguishes fetch errors from empty repositories, and persists processed release identities after every successful post. Existing last-tag state migrates on the first successful scan; a missing checkpoint requires repair rather than silently dropping missed versions. Forum release headings reconcile posts that succeeded before state persistence. For a new GitLab or Forgejo/Gitea channel, one run saves the existing release identities before a later run creates its public subscription resources. Existing channels poll before that snapshot work. Subsequent polls post new identities even when their tag date is old. An already-exposed legacy channel without a checkpoint is recovered only with a saved activation time and verified GitLab release dates; ambiguous cases stay in provisioning for review. A saved category without its release topic, or an existing release group without saved category or topic IDs, is treated as potentially exposed and stays in review until a checkpoint is restored. If group lookup fails, activation retries without taking a baseline. Activation snapshots resume after the last attempted track, even after a failed fetch, without moving the polling cursor. Raw Git tags and historical backfill remain outside this feed.

To recover a missing legacy checkpoint, inspect the channel's existing forum release headings and GitHub's current published releases before changing `state/releases.json` in a reviewed PR. Never delete the state file to silence an error: that would rebaseline every channel. Correct provisioning exceptions at their source and rerun; do not clear saved IDs.

Validation and recovery tests: `python -m hhf.release_feed --validate-only` and `python -m pytest -q`. These are offline; live GitHub App permissions, forum provisioning and DM delivery need a pilot with owner credentials. Do not assume two thousand categories perform acceptably without measuring the production forum.

### Existing release channel setup

Long polling cycles save a channel cursor in `state/releases.json` and resume on fifteen-minute provisioning runs (`--bootstrap --continue-poll`). The normal cycle still starts every six hours. Rate-limit deferrals keep the release checkpoint unchanged; repository-budget exhaustion resumes at the next unprocessed channel. Deadlines are checked between repositories, so unusually large individual histories require pilot measurements.

Every 6 hours the feed provisions missing release channels, then posts new releases of the repos in `config/releases.yml` as replies in one pinned, closed topic per repo (parent category "Project Releases" by default). State is `state/releases.json`; channel IDs and discussion bindings are published as a full snapshot in `state/release_channels.json`. The first run only records a baseline. A `repo` is GitHub `owner/name`, or `<host>/<path>` on an allowlisted GitLab host (gitlab.com, framagit.org) or Forgejo/Gitea host (codeberg.org, akkoma.dev, gitea.baerentsen.space, forgejo.isvery.ninja, lavaforge.org), for example `codeberg.org/readeck/readeck`. The list lives in `src/hhf/sources/releases.py`; adding a host is a reviewed code change, and the catalogue plugin keeps the same list.

Each entry may set `parent` (parent category name, default "Project Releases"), `name` (subcategory name, default the repo basename) and `tag_prefix` (only tags starting with it are posted, so one repo can feed several subcategories, e.g. `ios-` / `mac-`, or skip moving tags like `stable`). State is keyed by the repo, or `repo#tag_prefix` when a prefix is set. Group names must be 1-60 characters of `a-z0-9_-` (the forum's `max_username_length`, 36 since 2026-11-26, is the real cap). Catalogue channels use `releases-<app reference>` handles (`group_handle`, mirrored by the plugin). New child categories give their release group `create_post` permission so members can reply in the separate open discussion topic; everyone remains read-only and the release feed topic is pinned and closed.

Provisioning keeps partial category/topic progress. If an icon redirect is blocked, the channel
provisions without flair: no request is made to the blocked destination. Group repair can add flair
once a valid icon is available. Other icon failures, such as a 403 from the asset host, and
channel-specific validation errors stay pending with a bounded retry time in
`state/release_provisioning.json`; unrelated channels can progress on the next run. Resolved
providers may redirect GitHub releases to GitHub's canonical API or icons to its known public
image CDN. These redirects are checked explicitly; no API credential goes to another origin.
Permanent provider errors on established channels are recorded in `state/releases.json` without
marking any release seen. Group repair continues from its saved page and yields when the forum
throttles it. Forum API authentication and server failures still fail the run, even if a later channel defers.

### Catalogue lifecycle handoff

The release workflow initially leaves its catalogue reader off. After deploying the compatible
catalogue endpoints and scoping the existing forum-feed API key for release lifecycle, set the
`HHF_RELEASE_LIFECYCLE_POLICY` workflow variable to `true` to read policy on the existing
configured forum origin. Keep catalogue enforcement off during shadow rollout. Once a valid
policy is seen, cached holds remain authoritative during endpoint errors or a failed downgrade;
only an explicit valid policy can change them. A 404 allows legacy behavior only before the
first valid response. Do not set the workflow variable or change production credentials solely
to run repository tests.

Sleeping-only repositories get a one-page stable-release discovery check, at most 25 repos per
run and no more than daily after success (`--sleeping-poll-hours`, 1–168). When a repository also
has an active channel, discovery can reuse that repository's ordinary fetch; follow rules remain
per channel. Discovery submits public, immutable release ID and publication facts for staff
review, and never creates a post, DM, topic, or group. Automatic sleeping discovery is currently
GitHub-only: GitLab does not expose an immutable release ID here, and Forgejo/Gitea publication dates
can be tag dates. These channels can wake through verified commit evidence. Failed discovery
retries in later runs without advancing publication checkpoints. Authentication, server, and
forum connection failures fail the run rather than reporting successful discovery.

Hardening follow-up (2026-12-06): inventory blocked icon sources after the queue drains and move
approved artwork to trusted origins. Add provider-specific discovery only when a release ID and
actual publication time can both be verified.

After catalogue-confirmed resumption, releases with a trustworthy publication time at or before
the wake watermark are checkpointed silently. For releases without a reliable publication time, the
first successful post-wake fetch silently checkpoints the identities it finds; subsequent unseen
identities can post even when the provider reports an older tag date. Missing policy never reopens
a held channel, even if the channel was temporarily removed from release configuration.

For a rollout rollback, disable catalogue enforcement but keep the compatible reader running.
Wait for a successful, full release poll after it accepts the new policy. A successful
provision-only or partial poll does not count. In the committed `state/releases.json`,
verify that every previously held channel has a `tracking[channel_key].resume_snapshot_for`
matching the effective resume floor (the later of its persisted resume floor and its activation time).
If a channel is parked, unfinished, or absent from the config, keep the compatible reader
until it can checkpoint that channel, or keep the channel out of polling during rollback.
Only then roll back the binary. Do not clear the saved state.


Subscribing: releases are muted for everyone by default, so they stay out of Latest. A member joins the repo's public group (for example `releases-traefik`) to get the subcategory on Watching and a DM for every release. To unsubscribe, leave the group (stops the DMs) and set the subcategory's bell back to Normal: Discourse does not reset notification levels when a member leaves a group.

Setup (the API user must be an admin, see above):

1. Add an entry to `config/releases.yml`. New channels need `app_reference` for a catalogue-approved icon or a reviewed HTTPS `icon_url`; `groups` may be omitted, in which case it is generated from the channel name. Explicit group names for new channels must start with `releases-`; completed legacy mappings retain their existing names. `icon_app` borrows a catalogue app's icon without linking the channel to that app (the Pangolin components use `icon_app: pangolin`).

   Release groups are titled after the app (`group_title`): "Agregarr releases", or "Pangolin Newt releases" under a product parent, never the `owner/repo` path. Every full run (the 6-hourly schedule and pushes of `config/releases.yml`) renames groups whose title drifted and gives a flair to any group without one; `python -m hhf.release_feed --repair-groups` does just that step on demand. Each invocation scans at most three pages and saves its place in `state/releases.json`. A successful exit can mean a pause or rate-limit deferral. Repeat the command until it reports `group repair scan complete` and exits successfully.
2. Run `python -m hhf.release_feed --bootstrap --dry-run` to review the planned resources. A normal scheduled run provisions missing category, pinned closed release topic, public group with its approved icon, group Watching, and an open discussion topic for newly created channels. It records IDs in `state/release_channels.json`; the workflow commits that mapping for the catalogue to consume. Existing configured channels, groups, members, and topic status are left alone.
3. Generate and import the DM workflow: `python scripts/build_workflow_json.py --out docs/workflows`, then import `docs/workflows/4-release-notify.json`. In its Webhook node attach a Bearer Token credential holding `WORKFLOW_WEBHOOK_TOKEN`; the production URL it shows is `WORKFLOW_WEBHOOK_URL_RELEASE`. Then **Publish** the workflow: an imported workflow is a draft, and its webhook only accepts calls once published. Without it, posts still go out but no DMs are sent.
4. Set the secrets `WORKFLOW_WEBHOOK_URL_RELEASE` and `WORKFLOW_WEBHOOK_TOKEN` in the `forum-feed` environment (Settings > Environments). `scripts/set-secrets.sh` writes only repository-level copies, which a value in `forum-feed` overrides. Without them the feed still posts, and only the DMs are skipped. The workflow validates each payload before sending DMs. Its webhook uses `on_received`, so HTTP 200 confirms receipt only; asynchronous validation or delivery failures do not change that response. A webhook failure only warns; the post is already made and the state still advances.

Pull requests run `--validate-only` and the mocked suite without Discourse credentials. Merging a `config/releases.yml` change to `main` starts provisioning immediately; fifteen-minute runs continue pending provisioning and six-hour runs poll releases.

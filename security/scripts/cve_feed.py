#!/usr/bin/env python3
"""Daily CVE feed for the HHF App Catalogue.

Inventory: config/releases.yml is the ONLY source. app_reference, name and
repo are copied verbatim from it; nothing is normalised, guessed or
enriched. Apps added to or removed from releases.yml appear in that run's
inventory_delta.

Sources (all feed-pull, no per-app scraping):
  NVD   -- 24h publication window for the run date (keyless, or with the
           optional NVD_API_KEY env var when present). A second query
           by modification date (lastMod) reconciles CVEs NVD rejects
           or enriches after their publication day; it runs on live
           runs only, not on --from-file replays.
  KEV   -- CISA Known Exploited Vulnerabilities catalogue (one file).
           A KEV entry is only flagged when CISA had already added it
           on the run date (dateAdded <= run date), so a backfill does
           not assign later KEV membership to an earlier run.
  OSV   -- batch query for Go packages only (github.com/{owner}/{repo},
           ecosystem Go), plus any curated mapping in security/osv-map.json.
           The batch endpoint returns only id + modified, so the full
           record is fetched from /v1/vulns/{id} for results modified
           in-window (that is where the publication date lives).
  GHSA  -- per-repo /repos/{owner}/{repo}/security-advisories, only when
           GITHUB_TOKEN is set (the daily workflow provides it). The
           Actions token allows 1,000 REST requests/hour and the
           catalogue has 1,148 repos, so the scan resumes from
           security/ghsa-state.json (an index into the sorted repo
           list) and wraps once the whole list has been covered. Only
           published and withdrawn items are merged (a draft or closed
           advisory is unpublished and must not reach the public
           feed); a repo that returns items has its visibility checked
           first, and a private repo's advisories are skipped.

  ecosyste.ms -- one advisories.ecosyste.ms lookup per inventory repo
           (live runs only). Confirms text-tier hits it ties to the
           app's repo (they become repo tier) and adds advisories no
           other source tied to the app as text tier for staff review.
           See security/README.md, "ecosyste.ms checks".

State model: security/latest.json IS the state. There is no separate seen
file. A (CVE, app) pair already open in latest.json is not "new" again;
its last_seen is refreshed. Archiving never deletes history: open entries
move to archived (or, for removed apps, under removed_apps).

Confidence (documented in security/README.md):
  cpe   -- CPE product match against the repo slug / app_reference.
  repo  -- the CVE references or the affected product point at the
           exact repo: an NVD description naming "owner/repo", or a
           GHSA/OSV record for the repo.
  text  -- description text only: the app is the subject of an NVD
           description (first-named product, passing the subject
           guard), or a KEV vendor/product name match that does not
           name the same app in both fields. The CVE does not
           reference the repo.
  product -- a KEV hit where BOTH the KEV vendorProject and product
           exactly match the same app in releases.yml. (A plugin
           entry names the vendor but a different product, so it
           lands in text, not product.)
  ghsa  -- the hit came from the GHSA source for that repo.
  name  -- low confidence; goes to security/review/name-matches.json only,
           never to latest.json.

Usage:
  python3 security/scripts/cve_feed.py --live [--date YYYY-MM-DD]
  python3 security/scripts/cve_feed.py --from-file nvd-7d.json --date 2026-11-24
  python3 security/scripts/cve_feed.py --live --date 2026-12-01 --no-ghsa

Options:
  --root PATH           repo root (default: parent of security/)
  --releases-file PATH  local releases.yml (default: config/releases.yml
                        in the repo checkout)
  --date YYYY-MM-DD     run date; window is [date 00:00Z, next day 00:00Z).
                        Default: yesterday (UTC) -- the last complete day.
  --from-file PATH      use a saved NVD JSON pull instead of fetching NVD
  --live                fetch NVD live (default when --from-file is absent)
  --no-kev / --no-osv / --no-ghsa   skip a source
"""
import argparse
import json
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from functools import cmp_to_key
from pathlib import Path

import requests
import yaml

if __package__:
    from .validate_cve_feed import validate_v1
else:
    from validate_cve_feed import validate_v1

UA = {"User-Agent": "Mozilla/5.0 (HHF CVE monitor; +https://forum.hhf.technology)"}
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
GHSA_URL = "https://api.github.com/repos/{owner}/{repo}/security-advisories"
REPO_URL = "https://api.github.com/repos/{owner}/{repo}"
RELEASES_LATEST_URL = "https://api.github.com/repos/{owner}/{repo}/releases/latest"
RELEASES_LIST_URL = "https://api.github.com/repos/{owner}/{repo}/releases"
TAGS_URL = "https://api.github.com/repos/{owner}/{repo}/tags"

SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}

BLOCKLIST = {
    "linux", "windows", "android", "ios", "macos", "server", "client",
    "app", "core", "platform", "drop", "payload", "tables", "tasks",
    "forms", "mail", "chat", "cap", "actual", "sure", "loops", "kept",
    "answer", "web", "cloud", "api", "os", "system", "tool", "tools",
    "manager", "monitor", "dashboard", "proxy", "auth", "admin", "user",
    "account", "profile", "contact", "people", "team", "project", "task",
    "todo", "note", "memo", "list", "board", "chart", "graph", "table",
    "report", "data", "query", "index", "cache", "queue", "job", "worker",
    "cron", "event", "gateway", "router", "storage", "backup", "restore",
    "archive", "file", "folder", "media", "image", "video", "audio",
    "photo", "music", "ebook", "comic", "recipe", "meal", "food",
    "fitness", "health", "finance", "budget", "expense", "money",
    "crypto", "wallet", "bank", "shop", "store", "order", "inventory",
    "asset", "fleet", "gps", "map", "travel", "booking", "hotel",
    "flight", "ticket", "poll", "vote", "survey", "form", "quiz",
    "game", "radio", "tv", "podcast", "feed", "reader", "gallery",
    "editor", "terminal", "ssh", "vpn", "dns", "scanner", "tracker",
    "logger", "metrics", "alerts", "status", "uptime", "speed", "test",
    "demo", "example", "sample", "template", "theme", "plugin",
    "extension", "wiki", "blog", "forum", "cms", "site", "page", "seo",
    "ads", "market", "sale", "lead", "customer", "vendor", "supplier",
    "partner", "reward", "coupon", "gift", "donate", "fund", "invest",
    "trade", "stock", "tax", "legal", "contract", "sign", "hr",
    "payroll", "recruit", "hire", "shift", "time", "clock", "leave",
    "vehicle", "maintenance", "repair", "service", "dispatch", "route",
    "delivery", "warehouse", "supply", "quality", "audit", "compliance",
    "risk", "policy", "security", "threat", "vuln", "siem", "soc",
    "incident", "forensic", "malware", "phishing", "spam", "fraud",
    "captcha", "rate", "limit", "quota", "usage", "meter", "bill",
    "cost", "price", "plan", "tier", "trial", "free", "pro", "plus",
    "premium", "enterprise", "business", "starter", "basic", "standard",
    "advanced", "ultimate", "max", "ultra", "prime", "gold", "silver",
    "bronze", "platinum", "diamond", "vip", "elite", "go", "now", "one",
    "io", "hq", "ops", "it", "ml", "sdk", "cli", "ux", "ide", "viewer",
    "player", "browser", "find", "lookup", "filter", "sort", "tag",
    "label", "mark", "flag", "star", "like", "rate", "review", "comment",
    "post", "share", "send", "inbox", "outbox", "draft", "sent", "trash",
    "category", "group", "item", "card", "column", "row", "cell",
    "field", "input", "output", "result", "log", "history", "version",
    "change", "diff", "merge", "branch", "commit", "push", "pull",
    "clone", "fork", "repo", "package", "module", "library", "framework",
    "snippet", "mock", "stub", "fake", "dummy", "seed", "fixture",
    "init", "setup", "install", "config", "setting", "option",
    "preference", "owner", "founder", "ceo", "cto", "cfo", "director",
    "chief", "head", "boss", "president", "chairman", "board",
    "government", "state", "city", "county", "district", "zone",
    "region", "area", "sector", "division", "department", "unit",
    "branch", "office", "desk", "door", "gate", "lobby", "hall", "room",
    "suite", "floor", "level", "roof", "wall", "window", "stair",
    "bridge", "tunnel", "road", "street", "avenue", "lane", "alley",
    "path", "trail", "track", "course", "field", "court", "arena",
    "stadium", "gym", "pool", "rink", "range", "club", "league", "cup",
    "trophy", "medal", "title", "champion", "winner", "loser", "score",
    "point", "goal", "run", "hit", "pitch", "throw", "catch", "kick",
    "pass", "shoot", "dunk", "serve", "volley", "rally", "match", "game",
    "set", "round", "bout", "fight", "race", "sprint", "marathon",
    "olympic", "world", "championship", "tournament", "season",
    "playoff", "final", "semi", "quarter", "heat", "trial", "qualifier",
    "friendly", "practice", "training", "drill", "exercise", "workout",
    "warmup", "cooldown", "stretch", "yoga", "spin", "boxing", "mma",
    "judo", "karate", "fencing", "archery", "shooting", "hunting",
    "fishing", "camping", "hiking", "climbing", "skiing", "surf",
    "sail", "kayak", "canoe", "raft", "dive", "swim", "walk", "jog",
    "cycle", "ride", "drive", "rally", "drift", "drag", "kart",
    "skate", "board", "ski", "snow", "ice", "roller", "blade",
    "scooter", "segway", "hoverboard", "ebike", "ev", "auto", "space",
    "planet", "star", "galaxy", "universe", "cosmos", "astro", "orbit",
    "launch", "mission", "crew", "cargo", "satellite", "station",
    "base", "camp", "colony", "habitat", "dome", "research", "science",
    "physics", "chemistry", "biology", "medicine", "clinic", "hospital",
    "pharmacy", "drug", "pill", "dose", "vaccine", "therapy",
    "treatment", "diagnosis", "symptom", "disease", "illness",
    "condition", "syndrome", "disorder", "injury", "wound", "pain",
    "fever", "cold", "flu", "virus", "bacteria", "fungus", "parasite",
    "allergy", "asthma", "diabetes", "cancer", "tumor", "heart",
    "brain", "lung", "liver", "kidney", "bone", "muscle", "skin", "eye",
    "ear", "nose", "mouth", "tooth", "dental", "vision", "hearing",
    "speech", "language", "mind", "mental", "psych", "counsel",
    "coach", "mentor", "tutor", "teacher", "professor", "doctor",
    "nurse", "surgeon", "dentist", "therapist", "psychologist",
    "psychiatrist", "counselor", "social", "worker", "caregiver",
    "nanny", "babysitter", "trainer", "instructor", "guide", "leader",
    # Measured in the 23-30 Nov 2026 dry run (v2): single words/phrases
    # whose CVE-description matches were (near-)always another product.
    "panel", "notes", "webmail", "webhook", "relay", "trip", "vector",
    "pulse", "unbound", "dash", "manifest", "gravity", "apple", "plane",
    "frontend", "recipes", "certificates", "flood", "sink", "anchor",
    "slash", "memories", "haven", "operational", "wishlist", "twenty",
    "runs on", "sync in", "docs", "news", "plausible", "analytics",
    "self hosted",
}

# Apps whose name is also an ecosystem, a component, or an ordinary
# word: only match when the description names the app as the subject
# (it must START with the app name), not a plugin, a component, or a
# passing mention. Measured in the dry run: WordPress/WooCommerce
# plugin CVEs ("Listdom plugin for WordPress before 6.5.0"), and
# Semaphore the OS primitive in kernel/driver CVEs.
SUBJECT_GUARD = {"wordpress", "woocommerce", "semaphore", "bracket",
                 "prestashop", "sunshine"}

# KEV (vendor, product) pairs that name a DIFFERENT product from the
# catalogue app the product name alone would match: Ivanti Sentry is
# not Sentry (getsentry), ONLYOFFICE Docs is not Docs (suitenumerique).
KEV_EXCLUDE = {("ivanti", "sentry"), ("onlyoffice", "docs")}

# Description terms that are also another product's name or an ordinary
# word in a specific context: skip the term when the description
# contains any of the listed markers. Measured in the dry run:
# "fusion" + VMware/ThemeFusion, "ghost" + Hide My WP Ghost (plugin),
# "postal" + POSTAL 2 (game) / Steam, "coder" + Kiro Web,
# "outline" + Leo (editor), "bracket" + Typesense,
# "semaphore" + kernel (Zephyr/kernel object framework).
TERM_EXCLUDE = {
    "fusion": ["vmware", "themefusion", "fusion builder"],
    "ghost": ["hide my wp ghost"],
    "postal": ["postal 2", "steam"],
    "coder": ["kiro"],
    "outline": ["leo"],
    "bracket": ["typesense"],
    "semaphore": ["kernel"],
    "keycloak": ["hcl"],
    "atuin": ["linux kernel"],
    "stash": ["linux kernel"],
    "prometheus": ["lxd"],
    # Measured in the 24-30 Nov 2026 backfill cross-check (v3.6 found
    # neither): "ntfy" is a nouveau kernel-code identifier (ntfy->allowed,
    # nvkm_event_ntfy) in Linux kernel CVE descriptions; "gitea" in a
    # gitea-mirror description is the mirror tool, not Gitea.
    "ntfy": ["linux kernel"],
    "gitea": ["gitea-mirror"],
    # Measured in the 2026-12-01 live run: CVE-2026-105843 is a flaw in
    # OpenShift Router (HAProxy-based); HAProxy itself is only the
    # injection target ("written ... into the shared HAProxy
    # configuration file"). "openshift" in the description means the
    # subject is the router, not HAProxy.
    "haproxy": ["openshift"],
}



def norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", (s or "").lower()).strip("_")


def words(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (s or "").lower()).strip()


# ---------------------------------------------------------------- versions

VERSION_TOKEN = r"v?\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.\-]+)?"


def parse_version(v):
    """Parse a version string into (core tuple, pre-release identifiers),
    or None.

    The pre-release part is the suffix after the first "-" split on
    "."; None when the version is a plain release. Build metadata
    after "+" is ignored for precedence (semver 10): "1.2.3+build.7"
    is the release 1.2.3, not a pre-release of it, so it can establish
    a fix at 1.2.3. Semver orders pre-release identifiers, not just
    their presence: "3.8.0-rc.1" < "3.8.0-rc.2", and a release sorts
    above its own pre-releases. Safe fallback: anything that does not
    look like a dotted numeric version (optionally v-prefixed,
    optionally with a pre-release suffix) returns None, and the caller
    must leave the advisory open.
    """
    if not v or not isinstance(v, str):
        return None
    s = v.strip().lstrip("vV")
    s = s.split("+", 1)[0]  # build metadata carries no precedence
    core, sep, suffix = s.partition("-")
    parts = core.split(".")
    if not 1 <= len(parts) <= 4 or not all(p.isdigit() for p in parts):
        return None
    nums = tuple(int(p) for p in parts)
    return (nums, tuple(suffix.split(".")) if suffix else None)


def _cmp_pre(a, b):
    """Semver pre-release comparison. Numeric identifiers compare
    numerically and sort below alphanumeric ones; alphanumeric ones
    compare lexically; a shorter list sorts below a longer one when
    all preceding identifiers are equal ("alpha" < "alpha.1")."""
    for x, y in zip(a, b):
        if x == y:
            continue
        xd, yd = x.isdigit(), y.isdigit()
        if xd and yd:
            return -1 if int(x) < int(y) else 1
        if xd:
            return -1
        if yd:
            return 1
        return -1 if x < y else 1
    if len(a) == len(b):
        return 0
    return -1 if len(a) < len(b) else 1


def version_cmp(a, b):
    """-1 / 0 / 1, or None when either side is not a parseable version."""
    pa, pb = parse_version(a), parse_version(b)
    if pa is None or pb is None:
        return None
    (na, prea), (nb, preb) = pa, pb
    n = max(len(na), len(nb))
    na = na + (0,) * (n - len(na))
    nb = nb + (0,) * (n - len(nb))
    if na != nb:
        return -1 if na < nb else 1
    if prea is None and preb is None:
        return 0
    if prea is None:
        return 1  # a release sorts above its pre-release
    if preb is None:
        return -1
    return _cmp_pre(prea, preb)


# A GHSA advisory first found more than this many days after it was
# published is history, not news, when the app's version is unknown.
HISTORICAL_DAYS = 365


# A GHSA advisory with no fixed version, published more than this many
# days ago, is settled when the latest release is above its affected
# range: an unfixed issue usually gets its range widened within weeks.
OUT_OF_RANGE_DAYS = 90

# One version as GitHub writes it in a range: digits and dots, an
# optional "v", and an optional pre-release from a known list. Anything
# else (a commit hash, "0.23.x", free text) fails the whole check.
_BRANCH_LABEL = r"(?:stable|beta|tests-passed|main|latest|esr)"
_RANGE_VERSION = (r"v?\d+(?:\.\d+)*"
                  r"(?:[.-]?(?:alpha|beta|rc|pre|dev)\.?\d*"
                  r"(?:-(?:dev|latest))?)?")
_RANGE_CLAUSE = re.compile(
    r"(?:[a-z][a-z/-]*\s+)?(>=|>|<=|<|=)?\s*(" + _RANGE_VERSION + r")")


def above_affected_range(adv, version, run_date):
    """True when `version` is above every upper bound of a GHSA
    advisory's affected range, the advisory names no fix, and it was
    published more than OUT_OF_RANGE_DAYS before the run. Each part of
    a multi-line range ("stable <= 2.7.8; beta <= 2.8.0.beta6") must
    have exactly one upper bound or be a single version ("v3.11").
    Every clause must parse in full: a part with no upper bound
    (">= 1.0"), a commit cutoff ("< 64e00e7"), a wildcard or free text
    ("<= 0.23.x rolling through 3f9d6ff") or any unsure comparison
    keeps the advisory open. A pre-release bound is
    cut to its release part (2.8.0.beta6 -> 2.8.0), which is above
    it, so the check stays on the safe side. KEV stays open."""
    if (not version or adv.get("source") != "ghsa" or adv.get("kev")
            or adv.get("fixed_in") or adv.get("fixed_after")
            or adv.get("range_open") or not adv.get("ranges_complete")):
        return False
    try:
        published = datetime.strptime(adv.get("published") or "",
                                      "%Y-%m-%d").date()
        today = datetime.strptime(run_date, "%Y-%m-%d").date()
    except ValueError:
        return False
    if (today - published).days <= OUT_OF_RANGE_DAYS:
        return False
    parts = [p for p in re.split(r"[;|]", adv.get("affected") or "")
             if p.strip()]
    if not parts:
        return False
    for part in parts:
        part = part.replace("\u2264", "<=").replace("\u2265", ">=")
        upper = None
        # Discourse names several branches for one cap
        # ("beta,tests-passed <= 2.8.0.beta8"): join a leading run of
        # known branch labels before commas split the conditions. Only
        # those names join, so "all, except 1.0" stays unreadable.
        part = re.sub(r"^\s*(" + _BRANCH_LABEL + r"(?:\s*,\s*"
                      + _BRANCH_LABEL + r")+)\s+",
                      lambda m: re.sub(r"\s*,\s*", "/", m.group(1)) + " ",
                      part.lower())
        clauses = [c.strip().lower()
                   for c in re.split(r",|&&", part)]
        for clause in clauses:
            m = _RANGE_CLAUSE.fullmatch(clause)
            if not m:
                return False  # commit cutoff, "x" wildcard, free text
            op, ver = m.group(1), m.group(2)
            if op in ("<", "<="):
                if upper:
                    return False
                upper = (op, ver)
            elif op in (None, "=") and len(clauses) == 1:
                upper = ("<=", ver)  # one affected version
            elif op not in (">", ">="):
                return False
        if not upper:
            return False
        op, bound = upper
        # A pre-release bound is cut to its release part, which is
        # above it (2.8.0.beta6 -> 2.8.0), so the check stays safe.
        bound = re.match(r"v?\d+(?:\.\d+)*", bound).group(0)
        c = version_cmp(version, bound)
        if c is None or c < 0 or (c == 0 and op == "<="):
            return False
    return True


def is_historical(adv, key, open_before, fresh_versions, run_date):
    """True for a GitHub advisory that enters the feed this run, was
    published more than HISTORICAL_DAYS before the run date, and belongs
    to an app whose latest release could not be looked up this run. The
    GHSA scan returns every advisory a repo ever published, so the first
    scan of a repo would otherwise open years of fixed issues. With a
    version, fixed_in_latest decides instead. Advisories already tracked
    (open or archived),
    known exploited (KEV) or with no publication date stay open; age
    alone never archives an advisory that is already in the feed."""
    if adv.get("source") != "ghsa" or adv.get("kev"):
        return False
    if (adv["id"], key) in open_before or fresh_versions.get(key):
        return False
    try:
        published = datetime.strptime(adv.get("published") or "",
                                      "%Y-%m-%d").date()
        today = datetime.strptime(run_date, "%Y-%m-%d").date()
    except ValueError:
        return False
    return (today - published).days > HISTORICAL_DAYS


def has_historical(entry):
    return any(a.get("archive_reason") == "historical"
               for a in entry.get("archived", []))


def _current_copies(archived):
    """id -> index of the copy that speaks for that advisory: the one
    archived last (then last seen), later list position breaking ties.
    Older copies of the same id are superseded history."""
    best = {}
    for i, adv in enumerate(archived):
        rank = (adv.get("archived_at") or "", adv.get("last_seen") or "",
                adv.get("first_seen") or "", i)
        if adv["id"] not in best or rank > best[adv["id"]][0]:
            best[adv["id"]] = (rank, i)
    return {adv_id: i for adv_id, (_, i) in best.items()}


def relabel_historical(key, entry, ignore, withdrawn_ids):
    """A historical advisory that is withdrawn or ignored takes that
    reason at once, even while the app's version is unknown, so a later
    version lookup cannot reopen it after the withdrawal has left the
    daily window."""
    for adv in entry.get("archived", []):
        if adv.get("archive_reason") != "historical":
            continue
        if (adv["id"], key) in ignore:
            adv["archive_reason"] = "ignored"
        elif adv["id"] in withdrawn_ids:
            adv["archive_reason"] = "withdrawn"


def settle_historical(key, entry, version, run_date):
    """Decide an app's historical advisories with its fresh version.
    Only the current copy of each advisory decides (see
    _current_copies); superseded historical copies are dropped, since a
    stale fixed version must never reopen an advisory. A current copy
    fixed in that version keeps its archive date and is relabelled
    fixed_in_latest; any other current historical copy moves back to
    open (and leaves Past, since only the missing version put it
    there). Returns the reopened advisories as new-entry events."""
    archived = entry.get("archived", [])
    current = _current_copies(archived)
    reopened, kept = [], []
    open_ids = {a["id"] for a in entry.get("open", [])}
    for i, adv in enumerate(archived):
        if adv.get("archive_reason") != "historical":
            kept.append(adv)
            continue
        if current[adv["id"]] != i:
            continue  # superseded copy
        if adv["id"] in open_ids:
            # Intake already reopened a refreshed copy (say, a widened
            # range): the open record decides, and the stale historical
            # copy must not show in Past as fixed.
            continue
        if fixed_by(adv, version) or \
                above_affected_range(adv, version, run_date):
            adv["archive_reason"] = "fixed_in_latest"
            adv["latest_release"] = version
            kept.append(adv)
            continue
        if adv["id"] not in open_ids:
            adv = dict(adv, status="open", archived_at=None,
                       archive_reason=None, latest_release=version,
                       last_seen=run_date)
            entry.setdefault("open", []).append(adv)
            open_ids.add(adv["id"])
            e = dict(adv)
            e["app_reference"] = key
            e["reopened"] = True
            reopened.append(e)
    entry["archived"] = kept
    return reopened


def version_gte(a, b):
    """True if a >= b, False if a < b, None if unsure (leave open)."""
    c = version_cmp(a, b)
    return None if c is None else c >= 0


def fix_threshold(fixed_in, fixed_after):
    """The current line's fix as (version, exclusive): the highest of
    fixed_in and the fixed_after bounds. On a tie the exclusive bound
    wins (a release after X is later than X). None when neither is
    set."""
    after = _sort_versions(fixed_after)
    if after and (not fixed_in or
                  (version_cmp(after[-1], fixed_in) or 0) >= 0):
        return after[-1], True
    return (fixed_in, False) if fixed_in else None


def fixed_by(adv, version):
    """True when release `version` carries the advisory's current fix:
    at or above it when inclusive, strictly above it when exclusive.
    Older branch fixes do not count, and unsure comparisons count as
    not fixed."""
    t = fix_threshold(adv.get("fixed_in"), adv.get("fixed_after"))
    if not version or not t:
        return False
    c = version_cmp(version, t[0])
    return c == 1 if t[1] else c in (0, 1)


# ---------------------------------------------------------------- severity

def score_to_severity(score):
    if score is None:
        return "UNKNOWN"
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "UNKNOWN"
    if s >= 9.0:
        return "CRITICAL"
    if s >= 7.0:
        return "HIGH"
    if s >= 4.0:
        return "MEDIUM"
    if s > 0:
        return "LOW"
    return "UNKNOWN"


def _v2_severity(score):
    """CVSS v2 bands (v2 has no CRITICAL: 7.0-10.0 is HIGH). Used only
    when a V2-only record carries a score but no baseSeverity."""
    if score is None:
        return "UNKNOWN"
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "UNKNOWN"
    if s >= 7.0:
        return "HIGH"
    if s >= 4.0:
        return "MEDIUM"
    if s > 0:
        return "LOW"
    return "UNKNOWN"


def nvd_severity(cve):
    # CVSS 4.0 first: NVD now scores some records only under V40, and
    # dropping it turned a 7.1 HIGH (CVE-2026-125166, TYPO3) into UNKNOWN.
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for m in cve.get("metrics", {}).get(key, []) or []:
            d = m.get("cvssData", {})
            sev = d.get("baseSeverity")
            if sev and sev != "?":
                return sev.upper(), d.get("baseScore")
            return "UNKNOWN", d.get("baseScore")
    for m in cve.get("metrics", {}).get("cvssMetricV2", []) or []:
        d = m.get("cvssData", {})
        # V2 puts baseSeverity BESIDE cvssData, not inside it (unlike
        # V31/V30/V40); reading it from cvssData lost the severity for
        # V2-only records.
        sev = m.get("baseSeverity") or d.get("baseSeverity")
        if sev and sev != "?":
            return sev.upper(), d.get("baseScore")
        return _v2_severity(d.get("baseScore")), d.get("baseScore")
    return "UNKNOWN", None


# ------------------------------------------------------- fixed / affected

FIXED_PATTERNS = [
    re.compile(r"(?:fixed|patched|addressed|resolved)\s+in\s+(?:version\s+)?("
               + VERSION_TOKEN + r")", re.I),
    re.compile(r"upgrad(?:e|ing) to (?:version\s+)?(" + VERSION_TOKEN + r")",
               re.I),
]
BEFORE_RE = re.compile(r"(?:before|prior to|earlier than)\s+(?:version\s+)?("
                       + VERSION_TOKEN + r")", re.I)
THROUGH_RE = re.compile(r"(?:through|up to)\s+(?:version\s+)?("
                        + VERSION_TOKEN + r")", re.I)
EARLIER_RE = re.compile(r"(" + VERSION_TOKEN + r")\s+and earlier", re.I)


def _highest(versions):
    best = None
    for v in versions:
        if best is None or version_cmp(v, best) == 1:
            best = v
    return best


def _sort_versions(versions):
    """Deduped, ascending (semver) list of the parseable versions."""
    seen = []
    for v in versions or []:
        if v and parse_version(v) is not None and v not in seen:
            seen.append(v)
    return sorted(seen, key=cmp_to_key(
        lambda a, b: version_cmp(a, b) or 0))


def _of_other_product(desc, end):
    """True when the version ending at desc[:end] is followed by
    "of <product>" -- the version belongs to another component, not
    the matched app ("upgrade to 2.4.1 of the proxy as a workaround").
    A fix for a dependency must not become the app's fix, and must
    not archive the advisory against an unrelated version."""
    return re.match(r"\s+of\s+(?:the\s+|a\s+|an\s+|this\s+|that\s+)?[A-Za-z]",
                    desc[end:]) is not None


def _collect_versions(pat, desc):
    """All versions a pattern names, including a comma/and-separated
    list after one match ("before 1.123.96, 2.47.6, 2.48.3, and 3.2.2").
    A version directly after the marker is always collected (a fix can
    itself be a pre-release, "fixed in 3.8.0-rc.2"), but a
    comma/and-separated list item that is a pre-release is a vulnerable
    version of another branch ("...before 3.7.18, and 3.8.0-rc.1
    contain..."), not a fix, so it is skipped. Without the skip, the
    Traefik batch recommended the still-vulnerable 3.8.0-rc.1 as the
    fix for CVE-2026-137478 and CVE-2026-137481.
    A list continuation is only ever versions directly after a comma,
    so it cannot pick up unrelated version numbers from the prose.
    A version followed by "of <product>" is a dependency's version,
    not the app's, and is skipped (see _of_other_product)."""
    out = []
    tail_re = re.compile(r"((?:\s*,\s*(?:and\s+)?" + VERSION_TOKEN + r")*)")
    for m in pat.finditer(desc):
        if not _of_other_product(desc, m.end()):
            out.append(m.group(1))
        tail = tail_re.match(desc, m.end())
        if tail and tail.group(1):
            for vm in re.finditer(VERSION_TOKEN, tail.group(1)):
                v = vm.group(0)
                if _of_other_product(desc, m.end() + vm.end()):
                    continue
                pv = parse_version(v)
                if pv is not None and pv[1] is not None:
                    continue  # pre-release list item: a vulnerable version
                out.append(v)
    return out


# A version directly before "before"/"through" is the range's lower
# bound ("Kestra 1.3.24 before 2.0.0" affects >= 1.3.24, < 2.0.0).
# Without it the feed reports "< 2.0.0" and wrongly marks versions
# below 1.3.24 as affected.
INTRODUCED_BEFORE_RE = re.compile(
    r"(" + VERSION_TOKEN + r")\s+(?:before|prior to|earlier than)"
    r"\s+(?:version\s+)?(" + VERSION_TOKEN + r")", re.I)
INTRODUCED_THROUGH_RE = re.compile(
    r"(" + VERSION_TOKEN + r")\s+(?:through|up to)"
    r"\s+(?:version\s+)?(" + VERSION_TOKEN + r")", re.I)


def parse_fixed_affected(desc):
    """Derive (affected, fixed_in, fixed_branches) from a free-text
    description.

    fixed_in is the first version NOT affected. NVD/CNA descriptions state
    it as "before X" / "prior to X" (X is the first fixed version) or
    explicitly as "fixed in X". When several branches are named
    ("before 2.11.62, 3.x before 3.7.18", or one "before" introducing a
    list, "before 1.123.96, 2.47.6, 2.48.3, and 3.2.2"), fixed_in is the
    highest bound (the current line's fix) and fixed_branches is the
    sorted list of every branch's fix, so the remediation can name
    each branch instead of only the highest. Taking only the first
    version of a list is unsafe: the remediation "upgrade to 1.123.96
    or later" would bless 2.47.5, which predates its branch's fix
    (2.47.6). When one branch names its lower bound ("Kestra 1.3.24
    before 2.0.0"), affected keeps it (">= 1.3.24, < 2.0.0"); with
    several branches the range is ambiguous and only the upper bound
    is kept.
    "through X" / "X and earlier" mean X is still vulnerable, so fixed_in
    stays unknown. Nothing is invented: no bound, no fixed_in.
    """
    desc = desc or ""
    cands = []
    for pat in FIXED_PATTERNS:
        cands.extend(_collect_versions(pat, desc))
    cands.extend(_collect_versions(BEFORE_RE, desc))
    fixed = _highest(cands)
    branches = _sort_versions(cands) or None
    if fixed:
        affected = f"< {fixed}"
        if branches and len(branches) == 1:
            m = INTRODUCED_BEFORE_RE.search(desc)
            if m and m.group(2) == fixed:
                affected = f">= {m.group(1)}, < {fixed}"
        return affected, fixed, branches
    m = THROUGH_RE.search(desc) or EARLIER_RE.search(desc)
    if m:
        intro = INTRODUCED_THROUGH_RE.search(desc)
        if intro and intro.group(2) == m.group(1):
            return f">= {intro.group(1)}, <= {m.group(1)}", None, None
        return f"<= {m.group(1)}", None, None
    return None, None, None


def _short(text, limit):
    """Truncate to at most limit chars at a word boundary, with …."""
    s = re.sub(r"\s+", " ", (text or "").strip())
    if len(s) <= limit:
        return s
    head = s[:limit]
    if " " in head:
        head = head.rsplit(" ", 1)[0].rstrip()
    return head + "\u2026"


def first_sentence(text, limit=140):
    s = re.sub(r"\s+", " ", (text or "").strip())
    if not s:
        return None
    head = re.split(r"\.\s+", s, maxsplit=1)[0].strip()
    return _short(head, limit) or None


def derive_remediation(fixed_in, kev, severity, workaround, links,
                       fixed_branches=None, fixed_after=None):
    """Remediation comes only from source data. Never invent a fix.
    When several release branches name a fix, the text names each
    branch: "Upgrade to 3.2.2 or later" alone would tell a 2.x user
    to move to 3.2.2 (or wrongly bless 2.47.0, which predates its
    branch's fix 2.47.6). fixed_after holds exclusive bounds from a
    GHSA ("> 3.0.41"): the fix is the first release after each."""
    if fixed_in or fixed_after:
        action = ("upgrade_urgent"
                  if (kev or severity == "CRITICAL") else "upgrade")
        top, exclusive = fix_threshold(fixed_in, fixed_after)
        if exclusive:
            text = f"Upgrade to a release after {top}."
        else:
            text = f"Upgrade to {top} or later."
        others = [b for b in (fixed_branches or []) if b != top]
        if others:
            text += f" Also fixed in {', '.join(others)}."
        # An older exclusive bound only covers its own release line:
        # "after 3.0.41" must not read as blessing 4.0.3.
        after = [b for b in (fixed_after or []) if b != top or not exclusive]
        for b in after:
            line = ".".join(re.split(r"[.+-]", b)[:2])
            text += (f" On the {line} line, a release after {b} "
                     "is also fixed.")
        return {"action": action,
                "text": text,
                "workaround": workaround,
                "links": links}
    if workaround:
        return {"action": "mitigate",
                "text": "No fix published yet; a workaround is available "
                        "from the source.",
                "workaround": workaround,
                "links": links}
    return {"action": "monitor",
            "text": "No fix published yet.",
            "workaround": None,
            "links": links}


def new_advisory(*, adv_id, aliases, source, confidence, severity, score,
                 kev, title, summary, affected, fixed_in, latest_release,
                 workaround, links, published, first_seen, references,
                 fixed_branches=None, fixed_after=None, range_open=False,
                 ranges_complete=False):
    adv = {
        "id": adv_id,
        "aliases": sorted(set(aliases or [])),
        "source": source,
        "confidence": confidence,
        "severity": severity,
        "score": score,
        "kev": bool(kev),
        "title": title,
        "summary": _short(summary, 300),
        "affected": affected,
        "fixed_in": fixed_in,
        "fixed_branches": fixed_branches,
        "latest_release": latest_release,
        "remediation": derive_remediation(fixed_in, kev, severity,
                                          workaround, links, fixed_branches,
                                          fixed_after),
        "published": published,
        "first_seen": first_seen,
        "last_seen": first_seen,
        "status": "open",
        "archived_at": None,
        "archive_reason": None,
        "references": {
            "nvd": references.get("nvd"),
            "ghsa": references.get("ghsa"),
            "kev": references.get("kev"),
        },
    }
    if fixed_after:
        # Only GHSA sets it; other records keep their old shape.
        adv["fixed_after"] = fixed_after
    if range_open:
        # GHSA only: a vulnerability row gave no range at all.
        adv["range_open"] = True
    if ranges_complete:
        # GHSA only: affected holds every row's range. Records stored by
        # the older converter kept only the first row, so they lack it
        # until the scan reaches their repo again.
        adv["ranges_complete"] = True
    return adv


def refresh_remediation(adv):
    links = adv["remediation"].get("links", []) if adv.get("remediation") else []
    adv["remediation"] = derive_remediation(
        adv.get("fixed_in"), adv.get("kev"), adv.get("severity"),
        adv.get("remediation", {}).get("workaround"), links,
        adv.get("fixed_branches"), adv.get("fixed_after"))


def en_description(cve):
    for d in cve.get("descriptions", []) or []:
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""


def ghsa_aliases_from_refs(refs):
    out = []
    for r in refs or []:
        url = r.get("url", "")
        m = re.search(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", url, re.I)
        if m:
            out.append(m.group(0).upper())
    return out


def cpe_products(cve):
    products = set()

    def walk(nodes):
        for node in nodes or []:
            for m in node.get("cpeMatch", []) or []:
                # A cpeMatch with vulnerable: false is a platform the
                # app runs on, not a vulnerable product; it must not
                # become a CPE hit for that platform's app. Child
                # nodes are still traversed (an affected product can
                # sit below a non-vulnerable platform node).
                if m.get("vulnerable", True) is False:
                    continue
                parts = m.get("criteria", "").split(":")
                if len(parts) >= 5:
                    products.add(norm(parts[4]))
            walk(node.get("children", []) or [])

    for cfg in cve.get("configurations", []) or []:
        walk(cfg.get("nodes", []) or [])
    return products


def plugin_guard_ok(term, desc_l):
    """Subject-guarded apps: the app must be the description's subject.

    Plugin CVEs also contain "WordPress before 6.x" ("Listdom plugin for
    WordPress before 6.5.0"), and kernel/driver CVEs mention "semaphore"
    as an OS primitive, so require the description to START with the app
    name (after an optional "The ")."""
    if term in SUBJECT_GUARD:
        return re.match(r"^(the\s+)?" + re.escape(term) +
                        r"\s+(before|through|\d)", desc_l) is not None
    return True


# ---------------------------------------------------------------- inventory

def load_inventory(releases_file, root):
    """Parse releases.yml. name/repo/app_reference copied verbatim."""
    if releases_file:
        text = Path(releases_file).read_text(encoding="utf-8")
    else:
        # The checked-out repo (the workflow always runs from one).
        # No remote fetch: the inventory comes from the repo itself,
        # never from a URL carrying an account name.
        local = root / "config" / "releases.yml"
        if not local.is_file():
            raise SystemExit(
                "no releases.yml: pass --releases-file, or run from a "
                "checkout of the repo")
        text = local.read_text(encoding="utf-8")
    data = yaml.safe_load(text) or {}
    apps = []
    for e in data.get("releases", []) or []:
        repo = (e.get("repo") or "").strip()
        owner, _, slug = repo.partition("/")
        apps.append({
            "name": e.get("name") or slug or repo,
            "repo": repo,
            "owner": owner or None,
            "repo_slug": slug or None,
            "app_reference": e.get("app_reference"),
            "topic_id": e.get("topic_id"),
            "category_id": e.get("category_id"),
            "tag_prefix": e.get("tag_prefix"),
            "include_prereleases": bool(e.get("include_prereleases", False)),
            "icon_app": e.get("icon_app"),
            "parent": e.get("parent"),
        })
    return apps


def app_key(a):
    """Map key for latest.json. app_reference when present; the full
    repo (owner/slug) is the fallback for the entries that have no
    app_reference in releases.yml (13 Pangolin-family sub-entries).
    The repo slug alone is not unique: alpha/agent and beta/agent
    would collide on "agent", share one entry, and apply one repo's
    release to the other's advisory. Platform entries for the same
    full repo (the fosrl/apple iOS/macOS pair) still share a key, as
    before. Changing the fallback migrates those keys (the next run's
    inventory_delta records the old slug keys removed and the full
    repo keys added); none of them has an advisory today, so nothing
    is archived by the migration."""
    return a.get("app_reference") or a.get("repo") or a.get("repo_slug")


def build_indexes(apps):
    """by_key: normalised repo slug / app_reference / name -> apps.
    terms: description words for the same three fields -> apps."""
    by_key, terms = {}, {}
    for a in apps:
        for raw in (a.get("repo_slug"), a.get("app_reference"), a.get("name")):
            if raw:
                by_key.setdefault(norm(raw), []).append(a)
        for raw in (a.get("repo_slug"), a.get("app_reference"), a.get("name")):
            if not raw:
                continue
            t = words(raw)
            if len(t) >= 3:
                terms.setdefault(t, []).append(a)
    return by_key, terms


# ------------------------------------------------------------------ sources

_NVD_KEY_REJECTED = False


# NVD answers 403 when the rolling rate limit is hit (5 requests / 30 s
# keyless), and 429/5xx or a dropped connection when it is overloaded.
# A daily run that aborts on one of these misses its window, so each
# request is retried with a backoff before the run gives up.
NVD_RETRY_STATUS = {403, 429, 500, 502, 503, 504}
NVD_RETRY_WAITS = (10, 30, 60)


def _nvd_get(headers, params):
    for wait in NVD_RETRY_WAITS + (None,):
        try:
            r = requests.get(NVD_URL, headers=headers, params=params,
                             timeout=120)
        except (requests.ConnectionError, requests.Timeout) as e:
            if wait is None:
                raise
            print(f"warning: NVD request failed ({type(e).__name__}); "
                  f"retrying in {wait}s")
            time.sleep(wait)
            continue
        if r.status_code in NVD_RETRY_STATUS and wait is not None:
            print(f"warning: NVD answered HTTP {r.status_code}; "
                  f"retrying in {wait}s")
            time.sleep(wait)
            continue
        return r


def _nvd_query(params, api_key):
    """One NVD query (publication or modification window), paginated.
    Returns the vulnerability items."""
    global _NVD_KEY_REJECTED
    if _NVD_KEY_REJECTED:
        api_key = None
    headers = dict(UA)
    if api_key:
        headers["apiKey"] = api_key
    out = []
    expected_total = None
    while True:
        r = _nvd_get(headers, params)
        if r.status_code == 404 and api_key:
            # NVD answers 404 (not 401/403) when the apiKey header holds a
            # key it does not accept: mistyped, revoked, or never
            # activated from the confirmation email. The key is optional,
            # so drop it for the rest of the run and continue keyless.
            print("warning: NVD rejected NVD_API_KEY (HTTP 404); "
                  "continuing without it. Check or re-create the secret.")
            _NVD_KEY_REJECTED = True
            api_key = None
            headers.pop("apiKey", None)
            time.sleep(7)
            continue
        r.raise_for_status()
        data = r.json()
        if not isinstance(data, dict):
            raise ValueError("invalid NVD page")
        total, index, page = (data.get(field) for field in
                              ("totalResults", "startIndex", "vulnerabilities"))
        if (type(total) is not int or total < 0 or type(index) is not int
                or index != params["startIndex"] or not isinstance(page, list)
                or index + len(page) > total):
            raise ValueError("invalid NVD pagination")
        if expected_total is not None and total != expected_total:
            raise ValueError("NVD result count changed during pagination")
        if not page and index < total:
            raise ValueError("incomplete NVD pagination")
        expected_total = total
        out.extend(page)
        if index + len(page) == total:
            break
        params["startIndex"] = len(out)
        time.sleep(0.5 if api_key else 7)
    return out


def fetch_nvd(start, end, api_key=None):
    params = {
        "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "resultsPerPage": 2000, "startIndex": 0,
    }
    return _nvd_query(params, api_key)


def fetch_nvd_modified(start, end, api_key=None):
    """NVD records MODIFIED in the window (lastModStartDate /
    lastModEndDate). The publication pull only sees a CVE on its
    publication day: a CVE NVD rejects the next day, or one that
    gains its first usable CPE after publication, is never re-fetched
    and stays open (or stays missed). Same shape as fetch_nvd."""
    params = {
        "lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "lastModEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "resultsPerPage": 2000, "startIndex": 0,
    }
    return _nvd_query(params, api_key)


def reconcile_nvd_modified(mod_vulns, pub_ids, tracked_ids, apps, by_key,
                           terms, run_date, ignore, incoming, review,
                           withdrawn_ids):
    """Reconcile NVD records modified in the run window against the
    publication pull. Returns the count reconciled (a rejection
    applied or a match admitted).

    Publication date and modification date stay distinct: a CVE
    published before the window but modified in it is evaluated here,
    not in the publication pull. A CVE already in the publication
    pull is skipped (it was evaluated there). A tracked CVE that NVD
    now marks Rejected is withdrawn; any other modified CVE is
    re-matched, so one that gains its first usable CPE (or a repo
    reference) after publication is admitted, and a tracked one whose
    match strengthened upgrades its confidence via merge_into."""
    reconciled = 0
    for item in mod_vulns or []:
        cve = item.get("cve", {})
        cid = cve.get("id")
        if not cid or cid in pub_ids:
            continue
        if cve.get("vulnStatus") == "Rejected":
            if cid in tracked_ids:
                withdrawn_ids.add(cid)
                reconciled += 1
            continue
        hits, mod_review, mod_rejected = match_nvd(
            [item], apps, by_key, terms, run_date, ignore)
        for (mcid, mkey), madv in hits.items():
            if (mcid, mkey) in incoming:
                merge_into(incoming[(mcid, mkey)], madv, run_date)
            else:
                incoming[(mcid, mkey)] = madv
            reconciled += 1
        for k, r in mod_review.items():
            review.setdefault(k, r)
        withdrawn_ids |= mod_rejected
    return reconciled


def fetch_kev():
    r = requests.get(KEV_URL, headers=UA, timeout=60)
    r.raise_for_status()
    payload = r.json()
    rows = payload.get("vulnerabilities") if isinstance(payload, dict) else None
    if not isinstance(rows, list) or not all(isinstance(row, dict) and "cveID" in row for row in rows):
        raise ValueError("invalid KEV catalogue")
    return rows


OSV_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
OSV_MODIFIED = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
    r"(?:T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.][0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2}))?"
)


def osv_modified_day(value):
    if not isinstance(value, str) or not OSV_MODIFIED.fullmatch(value):
        return None
    try:
        return datetime.fromisoformat(value).date().isoformat()
    except ValueError:
        return None


def valid_osv_batch_row(row):
    advisory_id = row.get("id") if isinstance(row, dict) else None
    return (isinstance(advisory_id, str) and OSV_ID.fullmatch(advisory_id)
            and osv_modified_day(row.get("modified")) is not None)


def query_osv(packages, timeout=120, coverage=None):
    """Collect completed package pages; failed batches cannot erase other packages."""
    coverage = {} if coverage is None else coverage
    coverage.update(batches=0, failed_batches=0, successful_packages=0, failed_packages=0)
    pending = [(package, None) for package in packages]
    pages, tokens, out = {}, {}, {}
    while pending:
        chunk, pending = pending[:1000], pending[1000:]
        queries = []
        for (_, eco, name), token in chunk:
            query = {"package": {"name": name, "ecosystem": eco}}
            if token:
                query["page_token"] = token
            queries.append(query)
        coverage["batches"] += 1
        try:
            response = requests.post(OSV_BATCH_URL, json={"queries": queries}, timeout=timeout)
            response.raise_for_status()
            payload = response.json()
            results = payload.get("results") if isinstance(payload, dict) else None
            if not isinstance(results, list) or len(results) != len(chunk):
                raise ValueError("invalid OSV result count")
        except (requests.RequestException, ValueError):
            coverage["failed_batches"] += 1
            coverage["failed_packages"] += len(chunk)
            for package, _ in chunk:
                pages.pop(package, None)
                tokens.pop(package, None)
            continue
        malformed = False
        for (package, _), result in zip(chunk, results, strict=True):
            advisories = result.get("vulns", []) if isinstance(result, dict) else None
            token = result.get("next_page_token") if isinstance(result, dict) else None
            prior_tokens = tokens.setdefault(package, set())
            if (not isinstance(advisories, list) or not all(valid_osv_batch_row(row) for row in advisories)
                    or (token is not None and (not isinstance(token, str) or len(token) > 4096))
                    or (token and (token in prior_tokens or len(prior_tokens) >= 20))):
                coverage["failed_packages"] += 1
                pages.pop(package, None)
                tokens.pop(package, None)
                malformed = True
                continue
            pages.setdefault(package, []).extend(advisories)
            if token:
                prior_tokens.add(token)
                pending.append((package, token))
            else:
                coverage["successful_packages"] += 1
                out.setdefault(package[0], []).extend(pages.pop(package))
                tokens.pop(package, None)
        if malformed:
            coverage["failed_batches"] += 1
    return out


def fetch_osv_vuln(vuln_id, timeout=60):
    """Full OSV record for one id. The batch endpoint returns only id
    and modified; the publication date, aliases, ranges and withdrawal
    status live here. Returns None on any failure (the caller then
    falls back to the batch record, which cannot admit a new advisory
    without a publication date)."""
    try:
        r = requests.get(f"https://api.osv.dev/v1/vulns/{vuln_id}",
                         headers=UA, timeout=timeout)
        if r.status_code != 200:
            return None
        return r.json()
    except Exception:
        return None


# GitHub REST requests made this run (GHSA scan + latest-release checks
# share the Actions token's 1,000/hour quota). The GHSA scan stops at
# its own budget, and earlier when the latest-release check would no
# longer fit: every app with an open advisory needs its version, or a
# fixed advisory stays open.
GH_API_REQUESTS = {"count": 0}
GHSA_REQUEST_BUDGET = 800
# Requests one latest-release lookup may cost (release, then tags).
LOOKUP_COST = 2
# Headroom for one more GHSA repo: advisory pages and a visibility check.
GHSA_REPO_HEADROOM = 10
# The Actions token's hourly REST quota. The latest-release check
# stops one request short of it (a tag fallback costs a second call).
GH_REQUEST_LIMIT = 1000


def _count_gh_request():
    GH_API_REQUESTS["count"] += 1


GHSA_PAGE_BUDGET = "page_budget"


def fetch_ghsa(owner, repo, token, timeout=30, max_pages=None):
    """Per-repo security advisories. Returns (list, error-or-None).

    404 means the repo has advisories disabled or does not exist: not an
    error, just no data. Any other failure is reported and GHSA is skipped
    for the rest of the run. Pages are followed via the Link header's
    rel="next" URL, not an offset page number: offset pagination can skip
    advisories when the list changes between page fetches. On a
    pagination failure the partial items are returned WITH the error, so
    the caller keeps what it got but does not advance past the repo.
    After max_pages pages it stops the same way with GHSA_PAGE_BUDGET,
    so the caller can keep requests for the latest-release lookups."""
    url = GHSA_URL.format(owner=owner, repo=repo)
    headers = {"Accept": "application/vnd.github+json",
               "Authorization": f"Bearer {token}", "User-Agent": UA["User-Agent"]}
    _count_gh_request()
    r = requests.get(url, headers=headers, params={"per_page": 100},
                     timeout=timeout)
    if r.status_code == 404:
        return [], None
    if r.status_code in (403, 429):
        return [], f"GHSA {r.status_code} for {owner}/{repo}"
    r.raise_for_status()
    items = r.json()
    next_url = _link_next(r.headers.get("Link"))
    pages = 1
    while next_url:
        if max_pages is not None and pages >= max_pages:
            return items, GHSA_PAGE_BUDGET
        pages += 1
        _count_gh_request()
        r = requests.get(next_url, headers=headers, timeout=timeout)
        if r.status_code != 200:
            return items, f"GHSA {r.status_code} for {owner}/{repo} (page)"
        batch = r.json()
        if not batch:
            break
        items.extend(batch)
        next_url = _link_next(r.headers.get("Link"))
    return items, None


def fetch_repo_private(owner, repo, token, timeout=30):
    """True when the repo is private, False when public, None when the
    check failed. A private repo's published advisories are not public,
    so they must not enter the public feed. (The workflow's
    GITHUB_TOKEN is scoped to its own repo, so a private catalogue
    repo 404s on the advisories call already; this covers a run with
    a broader token.)"""
    headers = {"Accept": "application/vnd.github+json",
               "Authorization": f"Bearer {token}", "User-Agent": UA["User-Agent"]}
    try:
        _count_gh_request()
        r = requests.get(REPO_URL.format(owner=owner, repo=repo),
                         headers=headers, timeout=timeout)
        if r.status_code == 404:
            return None
        r.raise_for_status()
        payload = r.json()
        private = payload.get("private") if isinstance(payload, dict) else None
        return private if type(private) is bool else None
    except Exception:
        return None


def _link_next(link_header):
    """The rel="next" URL from a GitHub Link header, or None."""
    if not link_header:
        return None
    for part in link_header.split(","):
        m = re.match(r'\s*<([^>]+)>\s*;\s*rel="next"', part)
        if m:
            return m.group(1)
    return None


def _release_version(tag, tag_prefix):
    """A release tag as a comparable version string: the configured
    tag_prefix stripped first (n8n tags its releases "n8n@3.4.1";
    leaving the prefix intact made the version comparison reject the
    tag and kept advisories fixed in 3.2.2 open), then a leading "v"."""
    if not tag:
        return None
    if tag_prefix and tag.startswith(tag_prefix):
        tag = tag[len(tag_prefix):]
    return tag.lstrip("vV")


def _latest_tag(owner, repo, include_prereleases, headers, tag_prefix,
                timeout):
    """Highest parseable version among the repo's most recent 100 tags,
    for repos that tag versions without publishing GitHub releases.
    Pre-release tags count only when the app tracks pre-releases.
    Returns (version, error)."""
    _count_gh_request()
    r = requests.get(TAGS_URL.format(owner=owner, repo=repo),
                     headers=headers, params={"per_page": 100},
                     timeout=timeout)
    if r.status_code == 404:
        return None, "repo_not_found"
    r.raise_for_status()
    best = None
    for item in r.json() or []:
        name = _release_version(item.get("name"), tag_prefix)
        parsed = parse_version(name)
        if parsed is None:
            continue
        if parsed[1] is not None and not include_prereleases:
            continue
        if best is None or version_cmp(name, best) == 1:
            best = name
    return (best, None) if best else (None, "no_version_tag")


def fetch_latest_release(owner, repo, include_prereleases, token,
                         tag_prefix=None, timeout=30):
    """(latest version, error). The version is None when unknown, and
    error is then a short reason the run file records.

    Used for fixed_in_latest archiving and stored on the app entry. The
    latest GitHub release comes first. A repo with no releases, or
    whose release tag does not parse as a version, falls back to its
    highest version tag. Any failure returns None and the caller leaves
    the advisory open (safe fallback)."""
    headers = {"Accept": "application/vnd.github+json",
               "Authorization": f"Bearer {token}", "User-Agent": UA["User-Agent"]}
    try:
        _count_gh_request()
        if include_prereleases:
            r = requests.get(RELEASES_LIST_URL.format(owner=owner, repo=repo),
                             headers=headers, params={"per_page": 1},
                             timeout=timeout)
            r.raise_for_status()
            items = r.json()
            tag = items[0].get("tag_name") if items else None
        else:
            r = requests.get(RELEASES_LATEST_URL.format(owner=owner, repo=repo),
                             headers=headers, timeout=timeout)
            if r.status_code == 404:
                tag = None
            else:
                r.raise_for_status()
                tag = r.json().get("tag_name")
        version = _release_version(tag, tag_prefix)
        if version and parse_version(version) is not None:
            return version, None
        found, err = _latest_tag(owner, repo, include_prereleases, headers,
                                 tag_prefix, timeout)
        if found:
            return found, None
        return None, "unparseable_tag" if version else err
    except requests.HTTPError as e:
        code = e.response.status_code if e.response is not None else "?"
        return None, f"http_{code}"
    except Exception as e:  # network error, bad JSON
        return None, type(e).__name__


# ------------------------------------------------------------------ matching

# Words that can precede a product name without being part of it
# ("The Traefik dashboard", "In Nextcloud"): a capitalised word that
# is one of these does not make the term a qualified product name.
QUALIFIED_STOPWORDS = {
    "the", "a", "an", "in", "on", "for", "with", "this", "that", "it",
    "its", "their", "his", "her", "of", "to", "by", "and", "or", "from",
    "at", "as", "is", "are", "was", "were", "be", "been", "has", "have",
    "had", "not", "no", "after", "before", "when", "while", "if",
}
# A term followed by one of these (and possessed by the subject
# product) is a component of that product, not the product itself.
COMPONENT_WORDS = {"integration", "component", "module", "extension",
                   "connector", "adapter"}


def _word_before(text, pos):
    """The word immediately before position pos in text (original
    case), or None when there is none or the previous token is a
    sentence terminator. Dotted tokens ("PluginUs.Net") count as one
    word."""
    i = pos - 1
    while i >= 0 and text[i] == " ":
        i -= 1
    if i < 0 or text[i] in ".!?:;\n":
        return None
    j = i
    while j >= 0 and (text[j].isalnum() or text[j] in "._-"):
        j -= 1
    return text[j + 1:i + 1]


def _words_after(desc_norm, pos, count=3):
    """The next `count` words of the normalised description after pos."""
    return re.findall(r"[a-z0-9]+", desc_norm[pos:])[:count]


def _combined_regex(terms):
    """One alternation regex over all terms, longest first so the longest
    term wins at a position. Terms are [a-z0-9 ] only, so no escaping
    surprises beyond re.escape."""
    ordered = sorted(terms, key=len, reverse=True)
    return re.compile(r"\b(?:" + "|".join(re.escape(t) for t in ordered) + r")\b")


def match_nvd(vulns, apps, by_key, terms, run_date, ignore):
    """Match NVD items against the inventory.

    Returns (hits, review, rejected_ids) where hits maps (cve_id, app_key)
    to a partial advisory dict, review maps (cve_id, app_key, reason) to a
    name-candidate dict, and rejected_ids holds CVEs withdrawn upstream
    (vulnStatus Rejected). Ignored (id, app) pairs never appear in either.
    """
    hits, review, rejected_ids = {}, {}, set()
    # Fast path for "owner/repo" mentions: one regex over all repo paths.
    repo_paths = [a["repo"].lower() for a in apps if a.get("repo")]
    repo_re = _combined_regex(repo_paths) if repo_paths else None
    app_by_repo = {}
    for a in apps:
        if a.get("repo"):
            app_by_repo.setdefault(a["repo"].lower(), []).append(a)
    match_terms = {t: v for t, v in terms.items() if t not in BLOCKLIST}
    term_re = _combined_regex(match_terms) if match_terms else None
    block_terms = {t: v for t, v in terms.items() if t in BLOCKLIST}
    block_re = _combined_regex(block_terms) if block_terms else None
    # Apps whose own name contains a dot (changedetection.io, rocket.chat,
    # draw.io): a dotted mention of them is the product, not a
    # domain/annotation. Map: app key -> lowercased dotted raw names.
    dotted_names = {}
    for a in apps:
        for raw in (a.get("name"), a.get("repo_slug"),
                    a.get("app_reference")):
            if raw and "." in raw:
                dotted_names.setdefault(app_key(a), set()).add(raw.lower())
    # Per-app term sets (for the qualified-name / hyphen guards below):
    # app key -> the app's own description terms.
    app_terms = {}
    for term, term_apps in match_terms.items():
        for a in term_apps:
            app_terms.setdefault(app_key(a), set()).add(term)

    def ignored(cid, key):
        return (cid, key) in ignore

    def add_hit(cid, app, confidence, cve, desc):
        key = app_key(app)
        if ignored(cid, key):
            return
        k = (cid, key)
        if k in hits:
            return
        sev, score = nvd_severity(cve)
        affected, fixed, branches = parse_fixed_affected(desc)
        aliases = ghsa_aliases_from_refs(cve.get("references", []))
        links = [f"https://nvd.nist.gov/vuln/detail/{cid}"]
        ghsa = next((a for a in aliases if a.startswith("GHSA-")), None)
        if ghsa:
            links.append(f"https://github.com/advisories/{ghsa.upper()}")
        refs = {"nvd": links[0],
                "ghsa": links[1] if ghsa else None,
                "kev": None}
        hits[k] = new_advisory(
            adv_id=cid, aliases=aliases, source="nvd", confidence=confidence,
            severity=sev, score=score, kev=False,
            title=first_sentence(desc) or cid,
            summary=desc, affected=affected, fixed_in=fixed,
            fixed_branches=branches,
            latest_release=None, workaround=None, links=links,
            published=(cve.get("published") or "")[:10],
            first_seen=run_date, references=refs)

    def add_review(cid, app, term, reason, cve, desc):
        key = app_key(app)
        if ignored(cid, key):
            return
        k = (cid, key, reason)
        if k in review:
            return
        review[k] = {
            "cve": cid, "app_reference": key, "app": app.get("name"),
            "repo": app.get("repo"), "term": term, "reason": reason,
            "published": (cve.get("published") or "")[:10],
            "summary": _short(desc, 200),
        }

    for item in vulns:
        cve = item["cve"]
        cid = cve["id"]
        if cve.get("vulnStatus") == "Rejected":
            # withdrawn upstream; the archiver handles open copies
            rejected_ids.add(cid)
            continue
        desc = en_description(cve)
        desc_l = desc.lower()
        # Hyphens AND dots become spaces, matching how terms are built
        # (words() turns "draw.io" into "draw io"). Without the dot, a
        # description naming draw.io directly never matched the term, so
        # the dotted-name exception never saw it. Positions stay aligned
        # (both replacements are one character for one), so the hyphen,
        # path and dotted guards below still index desc_l correctly.
        desc_norm = desc_l.replace("-", " ").replace(".", " ")

        # CPE product match -> confidence cpe.
        for p in cpe_products(cve):
            for a in by_key.get(p, []):
                add_hit(cid, a, "cpe", cve, desc)

        # "owner/repo" named in the description -> confidence repo.
        if repo_re:
            for m in repo_re.finditer(desc_l):
                for a in app_by_repo.get(m.group(0), []):
                    add_hit(cid, a, "repo", cve, desc)

        # Description term matches. First-term-wins: only the app(s)
        # named first count as the subject; later names are connectors,
        # components or passing mentions. Confidence is text: the
        # description names the product, it does not reference the repo.
        hit_spans = []
        if term_re:
            cands = []  # (pos, len, term, app)
            for m in term_re.finditer(desc_norm):
                term = m.group(0)
                term_end = m.start() + len(term)
                if term_end < len(desc_l) and desc_l[term_end] == "-":
                    for a in match_terms[term]:
                        add_review(cid, a, term, "hyphen_compound", cve, desc)
                    continue
                # Part of a path ("/api/gitea/test-connection"): a passing
                # mention inside a URL or file path, not the product.
                if m.start() > 0 and desc_l[m.start() - 1] == "/":
                    continue
                if any(mk in desc_l for mk in TERM_EXCLUDE.get(term, [])):
                    for a in match_terms[term]:
                        add_review(cid, a, term, "term_exclude", cve, desc)
                    continue
                if not plugin_guard_ok(term, desc_l):
                    for a in match_terms[term]:
                        add_review(cid, a, term, "subject_guard", cve, desc)
                    continue
                # Part of a dotted name (haproxy.router.openshift.io, or
                # a vendor domain like traefik.io): a passing mention
                # inside a domain/annotation, not the product. A trailing
                # full stop at the end of a sentence does not count.
                # Exception, per app: when the dotted name IS the app's
                # own name (changedetection.io, rocket.chat, draw.io),
                # the mention is the product.
                dotted = (term_end < len(desc_l) - 1
                          and desc_l[term_end] == "."
                          and desc_l[term_end + 1].isalnum())
                for a in match_terms[term]:
                    if dotted and not any(
                            desc_l[m.start():].startswith(dn)
                            for dn in dotted_names.get(app_key(a), ())):
                        add_review(cid, a, term, "dotted_name", cve, desc)
                        continue
                    own = app_terms.get(app_key(a), set())
                    # Second half of a hyphenated compound
                    # ("custom-homepage"): a passing mention of another
                    # product's feature, not the app. The app's own
                    # hyphenated name is exempt: the word before the
                    # hyphen is one of the app's own terms.
                    if m.start() > 0 and desc_l[m.start() - 1] == "-":
                        before = _word_before(desc_l, m.start() - 1)
                        if before is None or before.lower() not in own:
                            add_review(cid, a, term, "hyphen_compound",
                                       cve, desc)
                            continue
                    # Part of a longer product name ("Autodesk Fusion",
                    # "PluginUs.Net WOLF"): the term is qualified by a
                    # capitalised word that is not the app's own name,
                    # so the app is not the description's subject.
                    prev = _word_before(desc, m.start())
                    if (prev and prev[0].isupper()
                            and prev.lower() not in QUALIFIED_STOPWORDS
                            and prev.lower() not in own):
                        add_review(cid, a, term, "qualified_name",
                                   cve, desc)
                        continue
                    # A component of another product ("in its HedgeDoc
                    # case-notes integration"): the term is possessed
                    # by the subject product and followed by an
                    # integration/component word.
                    if prev and prev.lower() in ("its", "their"):
                        after = _words_after(desc_norm, term_end, 3)
                        if any(w in COMPONENT_WORDS for w in after):
                            add_review(cid, a, term, "component_mention",
                                       cve, desc)
                            continue
                    cands.append((m.start(), len(term), term, a))
            if cands:
                first = min(p for p, _, _, _ in cands)
                longest = max(n for p, n, _, _ in cands if p == first)
                for p, n, term, a in cands:
                    if p == first and n == longest:
                        add_hit(cid, a, "text", cve, desc)
                        hit_spans.append((p, p + n))
                    else:
                        add_review(cid, a, term, "passing_mention", cve, desc)

        # Blocklisted terms: never a hit, kept as reviewable candidates.
        # Matches inside a winning hit's span are the same term, not a
        # second candidate. (No hyphen-compound split here: for a generic
        # word, "server-side" and "server" are equally generic.)
        if block_re:
            for m in block_re.finditer(desc_norm):
                term = m.group(0)
                if any(s <= m.start() < e for s, e in hit_spans):
                    continue
                for a in block_terms[term]:
                    add_review(cid, a, term, "blocklist", cve, desc)

    return hits, review, rejected_ids


def osv_fixed_affected(record, package_name):
    """fixed_in / affected from an OSV record's ranges for our package."""
    fixed, introduced = [], []
    for aff in record.get("affected", []) or []:
        pkg = aff.get("package", {}) or {}
        if pkg.get("name") != package_name:
            continue
        for rng in aff.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if "fixed" in ev:
                    fixed.append(ev["fixed"])
                if "introduced" in ev:
                    introduced.append(ev["introduced"])
    fixed_v = _highest([f for f in fixed if f and f != "0"])
    if fixed_v:
        return f"< {fixed_v}", fixed_v
    if introduced:
        intro = min(introduced)
        return (f">= {intro}" if intro and intro != "0" else None), None
    return None, None


def osv_severity(record):
    sev = (record.get("database_specific", {}) or {}).get("severity")
    if sev and str(sev).upper() in SEV_ORDER:
        return str(sev).upper(), None
    # OSV severity entries carry a numeric score; use it. Returning
    # UNKNOWN for a vector-only entry is right, but dropping a present
    # score threw away the severity entirely.
    for s in record.get("severity", []) or []:
        score = s.get("score")
        if score is not None:
            try:
                return score_to_severity(float(score)), float(score)
            except (TypeError, ValueError):
                pass
    return "UNKNOWN", None


# -------------------------------------------------------------------- state

def load_json(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return default


# Every JSON file users or the workflow fetch stays below 6 MB. Pack
# archive/state and oversized run records into parts with headroom.
JSON_MAX_BYTES = 6_000_000
JSON_TARGET_BYTES = 2_500_000


def json_text(obj):
    return json.dumps(obj, indent=2, sort_keys=True) + "\n"


def json_size(obj):
    return len(json_text(obj).encode("utf-8"))


def json_nested_size(obj):
    """Size estimate for obj nested inside a larger pretty-printed doc:
    standalone size plus the extra indent on every line."""
    text = json_text(obj)
    return len(text.encode("utf-8")) + text.count("\n") * 8 + 200


def write_json(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json_text(obj)
    if len(text.encode("utf-8")) >= JSON_MAX_BYTES:
        raise ValueError(f"{path} would exceed the 6 MB JSON limit")
    path.write_text(text, encoding="utf-8")


def _entry_without_archived(entry):
    out = {k: v for k, v in entry.items() if k != "archived"}
    out["archived_count"] = len(entry.get("archived", []) or [])
    return out


def archive_state_docs(state, generated_at):
    """Split archived state into JSON docs below the size limit.

    latest.json stays the fresh, open-focused file users fetch. Full
    archived records live in security/archive/state-NNN.json parts;
    load_state merges them back for the next run. Sizes are estimated
    per entry/record (with headroom to the 6 MB hard limit) so packing
    stays linear instead of re-serializing a growing doc per record.
    """
    docs = []
    current = {"schema_version": 1, "generated_at": generated_at,
               "part": 1, "apps": {}, "removed_apps": {}}
    current_size = json_size(current)

    def flush():
        nonlocal current, current_size
        if current["apps"] or current["removed_apps"]:
            docs.append(current)
        current = {"schema_version": 1, "generated_at": generated_at,
                   "part": len(docs) + 1, "apps": {}, "removed_apps": {}}
        current_size = json_size(current)

    for section in ("apps", "removed_apps"):
        for key in sorted(state.get(section, {}) or {}):
            entry = state[section][key]
            archived = entry.get("archived", []) or []
            if not archived:
                continue
            meta = {k: v for k, v in entry.items()
                    if k not in ("open", "archived")}
            chunk_entry = dict(meta, archived=archived)
            entry_size = json_nested_size(chunk_entry) + len(key)
            if current_size + entry_size <= JSON_TARGET_BYTES:
                current[section][key] = chunk_entry
                current_size += entry_size
                continue
            if current["apps"] or current["removed_apps"]:
                flush()
            if current_size + entry_size <= JSON_TARGET_BYTES:
                current[section][key] = chunk_entry
                current_size += entry_size
                continue
            # One app's archive alone is too large: split its list.
            start = 0
            while start < len(archived):
                part_entry = dict(meta, archived=[])
                part_size = json_nested_size(part_entry) + len(key)
                while start < len(archived):
                    record_size = json_nested_size(archived[start])
                    if part_entry["archived"] and \
                            current_size + part_size + record_size > \
                            JSON_TARGET_BYTES:
                        break
                    part_entry["archived"].append(archived[start])
                    part_size += record_size
                    start += 1
                current[section][key] = part_entry
                current_size += part_size
                if start < len(archived):
                    flush()
    flush()
    for i, doc in enumerate(docs, 1):
        doc["part"] = i
    return docs


def latest_doc_from_state(state, generated_at, inventory_apps, summary):
    docs = archive_state_docs(state, generated_at)
    archive_files = [f"archive/state-{i:03d}.json"
                     for i in range(1, len(docs) + 1)]
    latest = {
        "schema_version": 1,
        "generated_at": generated_at,
        "inventory": {"source": "config/releases.yml",
                      "apps": inventory_apps},
        "summary": summary,
        "archive_files": archive_files,
        "apps": {k: _entry_without_archived(state["apps"][k])
                 for k in sorted(state["apps"])
                 if state["apps"][k].get("open")
                 or state["apps"][k].get("archived")},
        "removed_apps": {k: _entry_without_archived(
            state["removed_apps"][k])
            for k in sorted(state["removed_apps"])},
    }
    return latest, docs


def write_state(sec, latest_doc, archive_docs):
    sec = Path(sec)
    archive_dir = sec / "archive"
    archive_dir.mkdir(parents=True, exist_ok=True)
    keep = set()
    for i, doc in enumerate(archive_docs, 1):
        name = f"state-{i:03d}.json"
        keep.add(name)
        write_json(archive_dir / name, doc)
    write_json(sec / "latest.json", latest_doc)
    for old in archive_dir.glob("state-*.json"):
        if old.name not in keep:
            old.unlink()


def load_state(sec):
    # Verify and reconstruct the very bytes we will act on. In particular an
    # empty manifest is authoritative, and only a missing root is first boot.
    latest = validate_v1(Path(sec), reconstruct=True, allow_missing=True)
    if latest is None:
        return {"apps": {}, "removed_apps": {}}
    return {"apps": latest["apps"], "removed_apps": latest.get("removed_apps", {}),
            "source_coverage": latest.get("source_coverage") or {}}


def load_run_doc(sec, run_date):
    doc = load_json(Path(sec) / "runs" / f"{run_date}.json", None)
    if not doc:
        return None
    parts = doc.get("parts") or []
    if not parts:
        return doc
    merged = dict(doc)
    for field in ("new", "updated", "archived"):
        merged[field] = list(doc.get(field, []) or [])
    for rel in parts:
        part = load_json(Path(sec) / rel, None)
        if not isinstance(part, dict):
            raise ValueError(
                f"run part listed in {run_date}.json is missing or "
                f"malformed: {rel}; refusing to drop audit records")
        for field in ("new", "updated", "archived"):
            merged[field].extend(part.get(field, []) or [])
    return merged


def write_run_doc(sec, run_date, run_doc):
    sec = Path(sec)
    runs_dir = sec / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)
    part_pattern = f"{run_date}-part-*.json"
    if json_size(run_doc) <= JSON_TARGET_BYTES:
        write_json(runs_dir / f"{run_date}.json", run_doc)
        for old in runs_dir.glob(part_pattern):
            old.unlink()
        return []
    parts = []
    current = {"schema_version": 1, "date": run_date, "part": 1,
               "new": [], "updated": [], "archived": []}
    current_size = json_size(current)

    def flush():
        nonlocal current, current_size
        if current["new"] or current["updated"] or current["archived"]:
            parts.append(current)
        current = {"schema_version": 1, "date": run_date,
                   "part": len(parts) + 1,
                   "new": [], "updated": [], "archived": []}
        current_size = json_size(current)

    for field in ("new", "updated", "archived"):
        for record in run_doc.get(field, []) or []:
            record_size = json_nested_size(record)
            if current_size + record_size > JSON_TARGET_BYTES and (
                    current["new"] or current["updated"]
                    or current["archived"]):
                flush()
            current[field].append(record)
            current_size += record_size
    flush()
    part_files = []
    keep = set()
    for i, part in enumerate(parts, 1):
        part["part"] = i
        name = f"{run_date}-part-{i:03d}.json"
        keep.add(name)
        part_files.append(f"runs/{name}")
        write_json(runs_dir / name, part)
    manifest = dict(run_doc)
    manifest["new"] = []
    manifest["updated"] = []
    manifest["archived"] = []
    manifest["parts"] = part_files
    write_json(runs_dir / f"{run_date}.json", manifest)
    for old in runs_dir.glob(part_pattern):
        if old.name not in keep:
            old.unlink()
    return part_files


def apps_by_key_map(apps):
    """First inventory entry per key. Several entries can share a fallback
    key (same repo, platform splits without an app_reference, e.g. the
    fosrl/apple iOS/macOS pair): the entry then represents the repo, so
    its display name is the shared repo slug."""
    grouped = {}
    for a in apps:
        grouped.setdefault(app_key(a), []).append(a)
    out = {}
    for key, group in grouped.items():
        if len(group) == 1:
            out[key] = group[0]
        else:
            out[key] = dict(group[0],
                            name=group[0].get("repo_slug") or key)
    return out


# Confidence order (strongest evidence first). A merge never
# downgrades an advisory's confidence, but it upgrades it when a
# stronger source confirms the same (CVE, app): an NVD text hit that
# gains a repo-level OSV record, or a CVE that gains its first usable
# CPE after publication, is a repo/cpe hit, not a text one.
_CONF_ORDER = {"text": 1, "product": 2, "ghsa": 3, "repo": 4, "cpe": 5}


def merge_into(existing, incoming, run_date):
    """Merge an incoming advisory into an existing open one.

    Only fills unknowns and unions aliases/references/links; a known
    severity/score is never overwritten. fixed_in takes the higher of the
    two when both are set (multi-branch advisories name several fixed
    versions; the highest is the current line's fix), and
    fixed_branches is the union of both branch lists. Confidence only
    ever upgrades (see _CONF_ORDER). Returns True when any material
    field changed (latest_release refreshes and last_seen do not
    count)."""
    changed = False
    fix_changed = False

    def fill(field):
        nonlocal changed
        if existing.get(field) in (None, "UNKNOWN", "") and \
                incoming.get(field) not in (None, "UNKNOWN", ""):
            existing[field] = incoming[field]
            changed = True

    for f in ("severity", "score", "title", "summary"):
        fill(f)
    if incoming.get("fixed_in"):
        if not existing.get("fixed_in"):
            existing["fixed_in"] = incoming["fixed_in"]
            changed = True
            fix_changed = True
        elif existing["fixed_in"] != incoming["fixed_in"]:
            c = version_cmp(incoming["fixed_in"], existing["fixed_in"])
            if c == 1:
                existing["fixed_in"] = incoming["fixed_in"]
                changed = True
                fix_changed = True
    if incoming.get("fixed_branches"):
        merged = _sort_versions(
            list(existing.get("fixed_branches") or []) +
            list(incoming["fixed_branches"]))
        if merged != (existing.get("fixed_branches") or []):
            existing["fixed_branches"] = merged
            changed = True
    if incoming.get("fixed_after"):
        merged = _sort_versions(
            list(existing.get("fixed_after") or []) +
            list(incoming["fixed_after"]))
        if merged != (existing.get("fixed_after") or []):
            existing["fixed_after"] = merged
            changed = True
    if incoming.get("affected"):
        if not existing.get("affected"):
            existing["affected"] = incoming["affected"]
            changed = True
        elif fix_changed and existing.get("fixed_in"):
            # fixed_in was just raised: the affected bound moves with
            # it. A severity-only fill must not rewrite the range, and
            # a precise stored range (it carries a lower bound) keeps
            # that bound; only the upper bound moves.
            stored = existing.get("affected") or ""
            if "," in stored:
                lower = stored.split(",", 1)[0].strip()
                existing["affected"] = (f"{lower}, "
                                        f"< {existing['fixed_in']}")
            else:
                existing["affected"] = f"< {existing['fixed_in']}"
        elif (incoming.get("source") == existing.get("source") == "ghsa"
              and not existing.get("fixed_in")
              and not existing.get("fixed_after")
              and incoming["affected"] != existing["affected"]):
            # GitHub revised a range that names no fix: its current
            # range is the one the out-of-range check must judge.
            existing["affected"] = incoming["affected"]
            changed = True
    if incoming.get("source") == existing.get("source") == "ghsa" and \
            bool(incoming.get("range_open")) != bool(
                existing.get("range_open")):
        if incoming.get("range_open"):
            existing["range_open"] = True
        else:
            existing.pop("range_open", None)
        changed = True
    # Completeness belongs to the range actually stored: only a GHSA
    # record whose range now matches the incoming GHSA range takes it.
    if (incoming.get("ranges_complete")
            and not existing.get("ranges_complete")
            and incoming.get("source") == existing.get("source") == "ghsa"
            and existing.get("affected") == incoming.get("affected")):
        existing["ranges_complete"] = True
    if incoming.get("confidence") and _CONF_ORDER.get(
            incoming["confidence"], 0) > _CONF_ORDER.get(
            existing.get("confidence"), 0):
        existing["confidence"] = incoming["confidence"]
        changed = True
    old_aliases = set(existing.get("aliases", []) or [])
    new_aliases = old_aliases | set(incoming.get("aliases", []) or [])
    if new_aliases != old_aliases:
        existing["aliases"] = sorted(new_aliases)
        changed = True
    for k, v in (incoming.get("references") or {}).items():
        if v and not (existing.get("references") or {}).get(k):
            existing.setdefault("references", {})[k] = v
            changed = True
    old_links = (existing.get("remediation") or {}).get("links", []) or []
    new_links = list(old_links)
    for link in (incoming.get("remediation") or {}).get("links", []) or []:
        if link and link not in new_links:
            new_links.append(link)
    if new_links != old_links:
        existing.setdefault("remediation", {})["links"] = new_links
        changed = True
    if incoming.get("kev") and not existing.get("kev"):
        existing["kev"] = True
        changed = True
    if incoming.get("latest_release"):
        existing["latest_release"] = incoming["latest_release"]
    existing["last_seen"] = run_date
    if changed:
        refresh_remediation(existing)
    return changed


def recompute_entry(entry):
    entry["open_count"] = len(entry.get("open", []))
    best = None
    for a in entry.get("open", []):
        sev = a.get("severity", "UNKNOWN")
        if best is None or SEV_ORDER.get(sev, 0) > SEV_ORDER.get(best, 0):
            best = sev
    entry["max_severity"] = best
    entry["open"] = sorted(entry.get("open", []),
                           key=lambda a: (-SEV_ORDER.get(a.get("severity"), 0),
                                         a.get("id", "")))
    entry["archived"] = sorted(entry.get("archived", []),
                               key=lambda a: (a.get("archived_at") or "",
                                              a.get("id", "")),
                               reverse=True)


def _kev_current(entry, run_date):
    """True when a KEV entry was already in the catalogue on the run
    date. dateAdded is when CISA added it; flagging it earlier would
    assign later KEV membership to an earlier run (and inflate that
    run's historical KEV counts). A missing dateAdded is treated as
    current (the safe default for a malformed entry)."""
    added = (entry.get("dateAdded") or "")[:10]
    return not added or added <= run_date


def osv_to_advisory(rec, adv_id, ghsa_ids, cve_ids, package_name, run_date,
                    kev_by_id):
    affected, fixed = osv_fixed_affected(rec, package_name)
    aliases = sorted(set((rec.get("aliases", []) or []) +
                         ([rec["id"]] if rec.get("id") != adv_id else [])))
    links, refs = [], {"nvd": None, "ghsa": None, "kev": None}
    if cve_ids:
        refs["nvd"] = f"https://nvd.nist.gov/vuln/detail/{cve_ids[0]}"
        links.append(refs["nvd"])
    if ghsa_ids:
        refs["ghsa"] = f"https://github.com/advisories/{ghsa_ids[0].upper()}"
        links.append(refs["ghsa"])
    for r in rec.get("references", []) or []:
        if r.get("type") == "ADVISORY" and r.get("url") not in links:
            links.append(r["url"])
    kev = adv_id in kev_by_id and _kev_current(kev_by_id[adv_id],
                                               run_date)
    if kev:
        refs["kev"] = KEV_CATALOG_URL
        links.append(KEV_CATALOG_URL)
    sev, score = osv_severity(rec)
    return new_advisory(
        adv_id=adv_id, aliases=aliases, source="osv", confidence="repo",
        severity=sev, score=score, kev=kev,
        title=rec.get("summary") or adv_id,
        summary=rec.get("details") or rec.get("summary") or "",
        affected=affected, fixed_in=fixed,
        fixed_branches=[fixed] if fixed else None,
        latest_release=None,
        workaround=None, links=links,
        published=(rec.get("published") or "")[:10],
        first_seen=run_date, references=refs)


def osv_best_advisory(rec, adv_id, ghsa_ids, cve_ids, pkgs, run_date,
                      kev_by_id):
    """The advisory for an OSV record, using the best package for the
    repo. A repo can be queried under several package identities (the
    automatic Go lookup plus a curated osv-map.json entry); using only
    the first one can miss the curated package's fix. Build a
    candidate per package and take the one with a fixed version (the
    highest, if several); with no fix anywhere, the first candidate.
    The advisory is the same record either way -- only the
    affected/fixed_in fields depend on the package."""
    best = None
    for pkg in pkgs:
        cand = osv_to_advisory(rec, adv_id, ghsa_ids, cve_ids, pkg,
                               run_date, kev_by_id)
        if best is None:
            best = cand
        elif cand.get("fixed_in") and (
                not best.get("fixed_in") or
                version_cmp(cand["fixed_in"], best["fixed_in"]) == 1):
            best = cand
    return best


def ghsa_patched_versions(vuln):
    """Fixed versions of one GHSA vulnerability entry. The repository
    advisories API gives patched_versions as a string ("1.27.2",
    ">= 1.27.2", or several branches "1.2.3, 2.0.1"); the global API
    gives first_patched_version as a string or {"identifier": ...}.
    When neither is set, a range whose only upper bound is strict
    ("< 1.27.2", ">= 1.0, < 1.4") implies the fix; an inclusive bound
    ("<= 6.4") does not. Every value must parse as a whole version:
    a commit cutoff ("< 23adbb8") or any other text yields nothing."""
    fpv = vuln.get("first_patched_version")
    if isinstance(fpv, dict):
        fpv = fpv.get("identifier")
    raw = fpv or vuln.get("patched_versions") or ""
    if raw:
        # "> 3.0.41" is an exclusive bound, not a fix version: it stays
        # unparseable here and ghsa_patched_after picks it up.
        parts = [re.sub(r"^(?:>=|=)\s*", "", p.strip())
                 for p in str(raw).split(",")]
    else:
        rng = (vuln.get("vulnerable_version_range") or "").strip()
        m = re.fullmatch(r"(?:>=?\s*[^,\s]+\s*,\s*)?<\s*([^=\s][^,\s]*)", rng)
        parts = [m.group(1)] if m else []
    return [p for p in parts if p and parse_version(p) is not None]


def ghsa_patched_after(vuln):
    """Exclusive bounds in patched_versions ("> 3.0.41, > 4.0.3"): the
    fix is the first release after each. Kept apart from fixed_in,
    which is inclusive."""
    if vuln.get("first_patched_version"):
        return []
    out = []
    for p in str(vuln.get("patched_versions") or "").split(","):
        m = re.fullmatch(r">\s*([^=\s][^,\s]*)", p.strip())
        if m and parse_version(m.group(1)) is not None:
            out.append(m.group(1))
    return out


def _ghsa_package_key(vuln):
    """Normalised last path part of a GHSA package name, without a Go
    major suffix: "github.com/fosrl/pangolin/v2" -> "pangolin"."""
    name = ((vuln.get("package") or {}).get("name") or "").strip()
    parts = [p for p in re.split(r"[/:]", name.lower()) if p]
    if len(parts) > 1 and re.fullmatch(r"v\d+", parts[-1]):
        parts.pop()
    return norm(parts[-1]) if parts else ""


def _vulns_for_app(vulns, app):
    """A repository advisory can name several products (BigBlueButton
    and ScaleLite in one GHSA). Keep the entries whose package is the
    tracked app; when none match, or no app is given, keep them all."""
    if not app:
        return vulns
    names = {norm(x) for x in (app.get("repo_slug"), app.get("name"),
                               app.get("app_reference")) if x}
    names.discard("")
    mine = [v for v in vulns if _ghsa_package_key(v) in names]
    return mine or vulns


def take_ghsa(incoming, pair, ghsa_adv, run_date):
    """Add a GHSA record to this run's intake. When another source
    already gave the pair, the GHSA record becomes the base and the
    other is merged into it, so the run keeps GitHub's own range,
    range_open and ranges_complete together (merge_into never moves a
    range between sources)."""
    base = incoming.get(pair)
    if base is None:
        incoming[pair] = ghsa_adv
    elif base.get("source") == "ghsa":
        merge_into(base, ghsa_adv, run_date)
    else:
        merge_into(ghsa_adv, base, run_date)
        incoming[pair] = ghsa_adv


def ghsa_to_advisory(item, run_date, kev_by_id, app=None):
    ghsa_id = item.get("ghsa_id")
    cve_id = item.get("cve_id")
    adv_id = cve_id or ghsa_id
    patched, after, affected = [], [], None
    vulns = _vulns_for_app(item.get("vulnerabilities", []) or [], app)
    ranges, unbounded = [], False
    for v in vulns:
        vr = (v.get("vulnerable_version_range") or "").strip()
        patched.extend(ghsa_patched_versions(v))
        after.extend(ghsa_patched_after(v))
        if not vr:
            unbounded = True
        elif vr not in ranges:
            ranges.append(vr)
    # Every row's range is kept ("<= 1.0.0; = 1.5.0"), so the
    # out-of-range check sees each one; a row with no range (or no row
    # with one) makes the advisory open-ended, and merge_into carries
    # that onto a stored record whose old range would otherwise stand.
    affected = "; ".join(ranges) or None
    branches = _sort_versions(patched)
    after = _sort_versions(after)
    fixed = branches[-1] if branches else None
    sev = (item.get("severity") or "unknown").upper()
    if sev not in SEV_ORDER:
        sev = "UNKNOWN"
    score = (item.get("cvss") or {}).get("score")
    links, refs = [], {"nvd": None, "ghsa": None, "kev": None}
    if ghsa_id:
        refs["ghsa"] = f"https://github.com/advisories/{ghsa_id.upper()}"
        links.append(refs["ghsa"])
    if cve_id:
        refs["nvd"] = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
        links.append(refs["nvd"])
    kev = adv_id in kev_by_id and _kev_current(kev_by_id[adv_id],
                                               run_date)
    if kev:
        refs["kev"] = KEV_CATALOG_URL
        links.append(KEV_CATALOG_URL)
    return new_advisory(
        adv_id=adv_id, aliases=[ghsa_id] if (ghsa_id and cve_id) else [],
        source="ghsa", confidence="ghsa", severity=sev, score=score,
        kev=kev, title=item.get("summary") or adv_id,
        summary=item.get("description") or "",
        affected=affected, fixed_in=fixed,
        fixed_branches=branches or None,
        fixed_after=after or None,
        range_open=unbounded or not ranges,
        ranges_complete=True,
        latest_release=None,
        workaround=None, links=links,
        published=(item.get("published_at") or "")[:10],
        first_seen=run_date, references=refs)


def _same_material(a, b):
    """True when two advisory records agree on every field that would
    justify reopening an archived advisory. History fields (first_seen,
    last_seen, status, archived_*, latest_release, references, links)
    do not count: the archived copy keeps its own. Confidence does not
    count either: stronger evidence for the same advisory is not a
    reason to reopen an archived one."""
    for f in ("severity", "score", "title", "summary", "fixed_in",
              "affected", "kev", "range_open"):
        if a.get(f) != b.get(f):
            return False
    for f in ("fixed_branches", "fixed_after"):
        if (a.get(f) or []) != (b.get(f) or []):
            return False
    return set(a.get("aliases", []) or []) == set(b.get("aliases", []) or [])


def _should_reopen(archived, adv, key, ignore, withdrawn_ids):
    """True when an archived advisory returned by a source should come
    back to open. The _same_material guard must not block a reopen
    whose archive reason no longer applies: a maintainer un-ignoring
    an advisory (the ignore entry is gone) or an upstream withdrawal
    being lifted. Any other reason still needs a material change
    (new fixed version, severity, aliases)."""
    reason = archived.get("archive_reason")
    if reason == "ignored" and (adv["id"], key) not in ignore:
        return True
    if reason == "withdrawn" and adv["id"] not in withdrawn_ids:
        return True
    return not _same_material(archived, adv)


def compute_inventory_delta(sec, run_date, cur_keys):
    """(added, removed, implied) for this run.

    added/removed are the PERSISTED delta for this date: the net change
    from the inventory before that date (the run-file ledger replayed
    without this date's file). Replaying all persisted deltas in order
    reconstructs the current inventory, so a rerun recomputes the same
    net delta when nothing changed (the 24 Nov +1,148 survives a
    rerun, and a removal plus a same-date re-add net to no change).

    implied is the inventory the ledger currently implies for this
    date (the replay plus this date's OLD recorded delta): the live
    state was built from it. The live-state transitions are computed
    from implied, separately from the persisted delta: restore =
    cur - implied, remove = implied - cur. Without the split, an app
    removed and then restored on a same-date rerun lands in both
    added and removed: the feed restores its advisories and
    immediately re-archives them, and the next day restores both
    archive copies as duplicate open advisories."""
    prev_keys = set()
    runs_dir = sec / "runs"
    if runs_dir.is_dir():
        for f in sorted(runs_dir.glob("????-??-??.json")):
            if f.name == f"{run_date}.json":
                continue
            try:
                d = json.loads(f.read_text())
            except Exception:
                continue
            delta = d.get("inventory_delta", {}) or {}
            prev_keys |= set(delta.get("added", []) or [])
            prev_keys -= set(delta.get("removed", []) or [])
    old = load_json(sec / "runs" / f"{run_date}.json", None) or {}
    old_delta = old.get("inventory_delta", {}) or {}
    old_added = set(old_delta.get("added", []) or [])
    old_removed = set(old_delta.get("removed", []) or [])
    implied = (prev_keys | old_added) - old_removed
    added = sorted(set(cur_keys) - prev_keys)
    removed = sorted(prev_keys - set(cur_keys))
    return added, removed, implied


def merge_review(prev_matches, review, ignore):
    """Merge the cumulative review queue, dropping entries the
    maintainer has since added to ignore.json. Without the drop, a
    dismissed candidate stays in the queue forever: the merge carries
    old entries forward and add_review only filters new ones."""
    merged = {}
    for m in prev_matches or []:
        if (m.get("cve"), m.get("app_reference")) in ignore:
            continue
        merged[(m.get("cve"), m.get("app_reference"),
                m.get("reason"))] = m
    for r in review.values():
        if r.get("reason") == "blocklist":
            continue
        if (r.get("cve"), r.get("app_reference")) in ignore:
            continue
        merged.setdefault((r.get("cve"), r.get("app_reference"),
                           r.get("reason")), r)
    return sorted(merged.values(),
                  key=lambda r: (r["cve"], r["app_reference"], r["reason"]))


def enrich_osv(results, win_start, win_end, coverage=None):
    """Fetch full OSV records for batch results modified on or after
    the window start.

    The batch endpoint returns only id + modified, and the intake needs
    the publication date (plus aliases, ranges, withdrawal status) to
    admit a new advisory. Detail requests are deduplicated by id: the
    same advisory can appear for several packages. The gate is the
    window START, not the window: a record OSV publishes late in the
    day and edits after midnight (published 23:45, modified 01:00)
    must still be fetched by the run for the publication date, or it
    never enters the feed -- the next run only refreshes already-open
    entries for that publication date. Records modified before the
    window start are not fetched (nothing new about them this run);
    the caller falls back to the batch record, which cannot admit a
    new advisory without a publication date. The extra fetches are
    bounded: a record is fetched by at most the run for its
    publication date and the run for its modification date."""
    coverage = {} if coverage is None else coverage
    coverage.update(detail_attempted=0, detail_failed=0)
    details, attempted = {}, set()
    start_day = win_start.date().isoformat()
    for recs in results.values():
        for rec in recs:
            if not valid_osv_batch_row(rec):
                continue
            vid = rec["id"]
            if vid in attempted or osv_modified_day(rec["modified"]) < start_day:
                continue
            attempted.add(vid)
            coverage["detail_attempted"] += 1
            full = fetch_osv_vuln(vid)
            if (isinstance(full, dict) and full.get("id") == vid
                    and ("modified" not in full or osv_modified_day(full["modified"]) is not None)):
                details[vid] = full
            else:
                coverage["detail_failed"] += 1
    return details


# ---- advisories.ecosyste.ms (confirmation + advisories we lack) ----
# One lookup per inventory repo. The answer lists every advisory whose
# affected repository is that repo, from GHSA, OSV and the CVE list.
# It confirms a text-tier hit (the app was only named in a description)
# and supplies advisories no other source tied to the app; those enter
# as text tier so staff review them before they are public.
ECOSYSTEMS_LOOKUP_URL = "https://advisories.ecosyste.ms/api/v1/advisories/lookup"
ECOSYSTEMS_SOURCE = "ecosystems"
ECOSYSTEMS_CONFIRMED_BY = "ecosyste.ms"
ECOSYSTEMS_WORKERS = 4
# Stop well before the hourly quota (5,000 anonymous) so other jobs
# sharing the address keep working.
ECOSYSTEMS_MIN_REMAINING = 200
# A sustained outage must not hold the run past the runner's limit:
# lookups stop after this many seconds or this many failed answers in
# a row, and the run finishes with partial coverage.
ECOSYSTEMS_SCAN_SECONDS = 1800
ECOSYSTEMS_MAX_FAILS_IN_ROW = 20
ECOSYSTEMS_RETRY_WAITS = (5, 20)
ECOSYSTEMS_RETRY_STATUS = {429, 500, 502, 503, 504}
ECOSYSTEMS_MAX_RECORDS = 2000
FEED_ID = re.compile(
    r"\A(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|GO-\d{4}-\d{4,})\Z")


def feed_id(value):
    """The feed's advisory id form, or None. GHSA ids are lower-case
    after the prefix; CVE and GO ids upper-case."""
    if not isinstance(value, str):
        return None
    v = value.strip()
    if v[:5].upper() == "GHSA-":
        v = "GHSA-" + v[5:].lower()
    elif v[:4].upper() == "CVE-" or v[:3].upper() == "GO-":
        v = v.upper()
    return v if FEED_ID.match(v) else None


def ecosystems_repo_url(app):
    """https URL of the app's repo exactly as releases.yml spells it
    (the lookup is case- and slash-sensitive), or None."""
    repo = (app.get("repo") or "").strip().strip("/")
    if not app.get("owner") or not app.get("repo_slug") or not repo:
        return None
    if not re.fullmatch(r"[A-Za-z0-9._~/-]+", repo) or ".." in repo:
        return None
    if "." in repo.split("/", 1)[0]:
        return f"https://{repo}"
    return f"https://github.com/{repo}"


def ecosystems_request_parts():
    """Headers and extra params. The polite-pool contact address comes
    from the environment only, never from a file in this repo."""
    mailto = (os.environ.get("HHF_ECOSYSTEMS_MAILTO") or "").strip()
    if mailto and not re.fullmatch(r"[^@\s<>]+@[^@\s<>]+\.[A-Za-z]{2,}", mailto):
        mailto = ""
    agent = "hhf-cve-feed (+https://forum.hhf.technology)"
    if mailto:
        agent += f" mailto:{mailto}"
    return {"User-Agent": agent, "Accept": "application/json"}, (
        {"mailto": mailto} if mailto else {})


def _remaining(headers):
    try:
        return int((headers or {}).get("x-ratelimit-remaining"))
    except (TypeError, ValueError):
        return None


def fetch_ecosystems_advisories(repo_url, timeout=30):
    """Return (records, error, remaining). records is a list of dicts
    (possibly empty) only on HTTP 200 with a JSON list; any other
    answer is an error and confirms nothing."""
    headers, extra = ecosystems_request_parts()
    params = {"repository_url": repo_url, **extra}
    error, remaining = None, None
    for attempt in range(len(ECOSYSTEMS_RETRY_WAITS) + 1):
        if attempt:
            time.sleep(ECOSYSTEMS_RETRY_WAITS[attempt - 1])
        try:
            r = requests.get(ECOSYSTEMS_LOOKUP_URL, params=params,
                             headers=headers, timeout=timeout,
                             allow_redirects=False)
        except requests.RequestException:
            error = "transport"
            continue
        remaining = _remaining(getattr(r, "headers", None))
        if r.status_code in ECOSYSTEMS_RETRY_STATUS:
            error = f"http_{r.status_code}"
            if r.status_code == 429:
                break
            continue
        if r.status_code != 200:
            return None, f"http_{r.status_code}", remaining
        try:
            body = r.json()
        except ValueError:
            return None, "bad_json", remaining
        if not isinstance(body, list):
            return None, "bad_shape", remaining
        return ([x for x in body[:ECOSYSTEMS_MAX_RECORDS]
                 if isinstance(x, dict)], None, remaining)
    return None, error, remaining


def ecosystems_ids(record):
    """Every feed-form id a record carries (uuid + identifiers)."""
    ids = set()
    for value in [record.get("uuid")] + list(record.get("identifiers") or []):
        fid = feed_id(value)
        if fid:
            ids.add(fid)
    return ids


def _is_app_package(name, app):
    """True when a package name is the app's own: its repo path
    (github.com/owner/name, a Go /vN suffix allowed) or a name whose
    last segment is exactly the repo name. A sibling such as
    traefik/traefik-plugin-x is not Traefik."""
    slug = (app.get("repo_slug") or "").lower().strip("/")
    last = slug.rsplit("/", 1)[-1]
    if not last:
        return False
    name = name.lower().strip().rstrip("/")
    name = re.sub(r"/v\d+$", "", name)
    repo = (app.get("repo") or "").lower().strip().strip("/")
    paths = {repo, f"github.com/{repo}"} if repo else set()
    if name in paths:
        return True
    return re.split(r"[/:]", name)[-1] == last


def ecosystems_record_owned(record, app):
    """The record names the app's repo as THE affected repository: it
    is the only entry of affected_repository_urls. repository_url is
    not evidence: ecosyste.ms sets it from the first repository link
    among the references, and the lookup also returns records that
    merely reference the repo."""
    mine = _repo_key(ecosystems_repo_url(app)) if app else None
    if not mine:
        return False
    affected = {_repo_key(u) for u in
                (record.get("affected_repository_urls") or [])
                if isinstance(u, str)}
    return affected == {mine}


def _ecosystems_versions(record, app):
    """Ranges and patched versions from the packages that are the
    app's own (_is_app_package). A record whose packages are all
    another product's gives no range, so the app's release can never
    archive it by mistake."""
    ranges, patched = [], []
    for pkg in record.get("packages") or []:
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("package_name") or "")
        if not _is_app_package(name, app):
            continue
        for v in pkg.get("versions") or []:
            if not isinstance(v, dict):
                continue
            vr = str(v.get("vulnerable_version_range") or "").strip()
            if vr and vr not in ranges:
                ranges.append(vr[:200])
            fixed = str(v.get("first_patched_version") or "").strip()
            if fixed and parse_version(fixed) is not None:
                patched.append(fixed[:40])
    return ranges, _sort_versions(patched)


def ecosystems_to_advisory(record, app, run_date, kev_by_id):
    """A text-tier advisory for a record no other source tied to the
    app, or None when it has no usable id, is withdrawn, or is older
    than the historical window."""
    if record.get("withdrawn_at"):
        return None
    ids = ecosystems_ids(record)
    cves = sorted(i for i in ids if i.startswith("CVE-"))
    ghsas = sorted(i for i in ids if i.startswith("GHSA-"))
    others = sorted(ids - set(cves) - set(ghsas))
    ordered = cves + ghsas + others
    if not ordered:
        return None
    published = str(record.get("published_at") or "")[:10]
    try:
        age = (datetime.strptime(run_date, "%Y-%m-%d")
               - datetime.strptime(published, "%Y-%m-%d")).days
    except ValueError:
        return None
    if age > HISTORICAL_DAYS or age < -2:
        return None
    adv_id = ordered[0]
    sev = str(record.get("severity") or "unknown").upper()
    if sev not in SEV_ORDER:
        sev = "UNKNOWN"
    score = record.get("cvss_score")
    if not isinstance(score, (int, float)) or isinstance(score, bool) \
            or not 0 <= score <= 10:
        score = None
    ranges, branches = _ecosystems_versions(record, app)
    affected = "; ".join(ranges) or None
    if not branches and ecosystems_record_owned(record, app):
        # CVE-list records rarely carry package data; their text uses
        # the same "before X" wording the NVD path already reads. Only
        # for a record about the app's own repo: one that merely
        # references it may name another product's fix.
        text_affected, _fixed, text_branches = parse_fixed_affected(
            f"{record.get('title') or ''}. {record.get('description') or ''}")
        if text_branches:
            branches = text_branches
            affected = affected or text_affected
        elif not affected:
            affected = text_affected
    refs = {"nvd": None, "ghsa": None, "kev": None}
    links = []
    if cves:
        refs["nvd"] = f"https://nvd.nist.gov/vuln/detail/{cves[0]}"
        links.append(refs["nvd"])
    if ghsas:
        refs["ghsa"] = f"https://github.com/advisories/{ghsas[0].upper()}"
        links.append(refs["ghsa"])
    page = record.get("html_url")
    if isinstance(page, str) and page.startswith(
            "https://advisories.ecosyste.ms/advisories/"):
        links.append(page[:300])
    kev = adv_id in kev_by_id and _kev_current(kev_by_id[adv_id], run_date)
    if kev:
        refs["kev"] = KEV_CATALOG_URL
        links.append(KEV_CATALOG_URL)
    title = str(record.get("title") or "").strip() or adv_id
    return new_advisory(
        adv_id=adv_id, aliases=[i for i in ordered[1:]],
        source=ECOSYSTEMS_SOURCE, confidence="text", severity=sev,
        score=score, kev=kev, title=_short(title, 200),
        summary=str(record.get("description") or ""),
        affected=affected,
        fixed_in=branches[-1] if branches else None,
        fixed_branches=branches or None,
        latest_release=None, workaround=None, links=links,
        published=published, first_seen=run_date, references=refs)


def norm_ids(values):
    """Ids in the feed's form, so stored upper-case GHSA aliases
    (ghsa_aliases_from_refs) match ecosyste.ms ids. Unknown forms are
    kept as they are."""
    out = set()
    for v in values:
        if isinstance(v, str):
            out.add(feed_id(v) or v)
    return out


def known_ids(entry):
    """Ids and aliases of every advisory an app entry holds."""
    ids = set()
    for adv in (entry or {}).get("open", []) + (entry or {}).get("archived", []):
        ids |= norm_ids([adv.get("id")] + list(adv.get("aliases") or []))
    return ids


def scan_ecosystems(apps, run_date, fetch=None, workers=ECOSYSTEMS_WORKERS,
                    seconds=None, clock=time.monotonic):
    """Look up every inventory repo once. Returns (listed, errors,
    records): listed maps app key -> ids ecosyste.ms ties to the repo
    (only for repos that answered), records maps app key -> the raw
    records. A quota near its end stops further lookups."""
    fetch = fetch or fetch_ecosystems_advisories
    by_url = {}
    for a in apps:
        url = ecosystems_repo_url(a)
        if url:
            by_url.setdefault(url, []).append(a)
    urls = sorted(by_url)
    answers, errors = {}, {}
    stop = {"hit": None, "fails": 0}
    deadline = clock() + (ECOSYSTEMS_SCAN_SECONDS if seconds is None
                          else seconds)

    def one(url):
        if not stop["hit"] and clock() > deadline:
            stop["hit"] = "deadline"
        if stop["hit"]:
            return url, (None, stop["hit"], None)
        result = fetch(url)
        rem = result[2]
        if rem is not None and rem < ECOSYSTEMS_MIN_REMAINING:
            stop["hit"] = "budget"
        if result[1] in ("transport",) or str(result[1]).startswith("http_5"):
            stop["fails"] += 1
            if stop["fails"] >= ECOSYSTEMS_MAX_FAILS_IN_ROW:
                stop["hit"] = "outage"
        else:
            stop["fails"] = 0
        return url, result

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for url, (records, error, _rem) in pool.map(one, urls):
            if error:
                errors[url] = error
            else:
                answers[url] = records
    listed, records_by_key = {}, {}
    for url, records in answers.items():
        ids = set()
        for rec in records:
            if not rec.get("withdrawn_at"):
                ids |= ecosystems_ids(rec)
        for a in by_url[url]:
            key = app_key(a)
            listed.setdefault(key, set()).update(ids)
            records_by_key.setdefault(key, []).extend(records)
    return listed, errors, records_by_key, len(urls)


def add_ecosystems_advisories(records_by_key, by_key_app, state, incoming,
                              ignore, withdrawn_ids, run_date, kev_by_id):
    """Advisories only ecosyste.ms knows enter as text tier (staff
    review). Returns how many were added."""
    added = 0
    for key, records in sorted(records_by_key.items()):
        app = by_key_app.get(key)
        if not app:
            continue
        seen = known_ids(state["apps"].get(key))
        seen |= known_ids(state.get("removed_apps", {}).get(key))
        for (cid, ikey), adv in incoming.items():
            if ikey == key:
                seen |= norm_ids([cid] + list(adv.get("aliases") or []))
        for rec in records:
            ids = ecosystems_ids(rec)
            if not ids or ids & seen or ids & withdrawn_ids:
                continue
            if any((i, key) in ignore for i in ids):
                continue
            adv = ecosystems_to_advisory(rec, app, run_date, kev_by_id)
            if adv is None:
                continue
            incoming[(adv["id"], key)] = adv
            seen |= ids
            added += 1
    return added


def _repo_key(url):
    return url.strip().rstrip("/").lower() if isinstance(url, str) else None


def ecosystems_owned_ids(records_by_key, by_key_app):
    """Per app, the ids of records that name the app's repo as THE
    affected repository: repository_url is the repo, or it is the only
    entry of affected_repository_urls. The lookup also matches records
    that merely reference the repo (an uptime-kuma CVE lists dockge),
    so only these may promote a text hit to the public tier."""
    owned = {}
    for key, records in records_by_key.items():
        app = by_key_app.get(key)
        if not app or not ecosystems_repo_url(app):
            continue
        ids = set()
        for rec in records:
            if not rec.get("withdrawn_at") and ecosystems_record_owned(rec, app):
                ids |= ecosystems_ids(rec)
        owned[key] = ids
    return owned


def confirm_with_ecosystems(state, listed, run_date, owned=None):
    """Mark each open advisory of a looked-up app as listed or not by
    ecosyste.ms. A listed text-tier hit from another source becomes
    repo tier only when ecosyste.ms names the app's own repository as
    the affected one (owned); a reference-only listing stays text for
    staff. Apps whose lookup failed are left exactly as they were.
    Returns the advisories whose confidence changed."""
    upgraded = []
    owned = owned or {}
    for key, ids in listed.items():
        entry = state["apps"].get(key)
        if not entry:
            continue
        mine_owned = owned.get(key, set())
        for adv in entry.get("open", []):
            mine = norm_ids([adv.get("id")] + list(adv.get("aliases") or []))
            hit = bool(mine & ids)
            adv["ecosystems"] = "listed" if hit else "unlisted"
            if (hit and mine & mine_owned
                    and adv.get("confidence") == "text"
                    and adv.get("source") != ECOSYSTEMS_SOURCE):
                adv["confidence"] = "repo"
                adv["confirmed_by"] = ECOSYSTEMS_CONFIRMED_BY
                adv["last_seen"] = run_date
                e = dict(adv)
                e["app_reference"] = key
                upgraded.append(e)
    return upgraded


ECOSYSTEMS_REPOS_API = "https://repos.ecosyste.ms/api/v1"
ECOSYSTEMS_HOSTS = {"github.com": "GitHub", "gitlab.com": "GitLab.com",
                    "codeberg.org": "codeberg.org"}


def ecosystems_only(entry):
    """True when every open advisory of an app came only from
    ecosyste.ms (staff review). Those apps do not spend the GitHub
    token's latest-release budget."""
    open_ = (entry or {}).get("open", [])
    return bool(open_) and all(staff_only_ecosystems(a) for a in open_)


def staff_only_ecosystems(adv):
    """An advisory only ecosyste.ms reported and nothing has promoted
    since (a later GHSA record raises confidence but keeps source)."""
    return (adv.get("source") == ECOSYSTEMS_SOURCE
            and adv.get("confidence") == "text")


def fetch_ecosystems_latest(app, timeout=30):
    """(version, error) from repos.ecosyste.ms releases. Its release
    index lags GitHub by days to weeks, so the version may be older
    than the real latest. Used only to archive ecosyste.ms-only
    advisories as fixed: an older version can only archive fewer."""
    repo = (app.get("repo") or "").strip().strip("/")
    first = repo.split("/", 1)[0]
    if "." in first:
        host, name = first.lower(), repo.split("/", 1)[1] if "/" in repo else ""
    else:
        host, name = "github.com", repo
    host_name = ECOSYSTEMS_HOSTS.get(host)
    if not host_name or not name or not re.fullmatch(r"[A-Za-z0-9._~/-]+", name) \
            or ".." in name:
        return None, "unsupported_host"
    url = (f"{ECOSYSTEMS_REPOS_API}/hosts/{host_name}/repositories/"
           f"{requests.utils.quote(name, safe='')}/releases")
    headers, extra = ecosystems_request_parts()
    try:
        r = requests.get(url, params={"per_page": 20, "sort": "published_at",
                                      "order": "desc", **extra},
                         headers=headers, timeout=timeout,
                         allow_redirects=False)
    except requests.RequestException:
        return None, "transport"
    if r.status_code != 200:
        return None, f"http_{r.status_code}"
    try:
        items = r.json()
    except ValueError:
        return None, "bad_json"
    if not isinstance(items, list):
        return None, "bad_shape"
    best = None
    for item in items:
        if not isinstance(item, dict) or item.get("draft"):
            continue
        if item.get("prerelease") and not app.get("include_prereleases"):
            continue
        name_ = _release_version(str(item.get("tag_name") or ""),
                                 app.get("tag_prefix"))
        parsed = parse_version(name_)
        if parsed is None:
            continue
        if parsed[1] is not None and not app.get("include_prereleases"):
            continue
        if best is None or version_cmp(name_, best) == 1:
            best = name_
    return (best, None) if best else (None, "no_version")


def ghsa_repos_hash(repos):
    import hashlib
    return hashlib.sha256(
        "\n".join(f"{o}/{s}" for o, s in repos).encode()).hexdigest()[:16]


def load_ghsa_state(sec):
    return load_json(sec / "ghsa-state.json", {}) or {}


def save_ghsa_state(sec, state):
    write_json(sec / "ghsa-state.json", state)


def scan_ghsa(repos, token, apps_by_repo, ignore, incoming, kev_by_id,
              run_date, start_index, withdrawn_ids, lookup_keys=None):
    """Scan repos[start_index:] for GHSA advisories, resuming from a
    saved cursor. Returns (count, error, next_index, repos_scanned,
    budget_hit, private_skipped).

    The Actions token allows 1,000 REST requests/hour and the catalogue
    has 1,148 repos, so one run cannot cover the whole list: the scan
    stops at GHSA_REQUEST_BUDGET requests and the next run resumes from
    next_index (persisted in security/ghsa-state.json). On a quota error
    the scan stops cleanly WITHOUT advancing past the failing repo, so
    the next run retries it. A repo counts as scanned only when
    fetch_ghsa returns no error; partial items from a failed page are
    still merged (they are real advisories) but the cursor stays on
    that repo. Only published and withdrawn items are merged: a draft
    or closed advisory is unpublished and must not reach the public
    feed (the request carries no state filter because that would drop
    the withdrawn items the withdrawal branch needs). A private repo's
    published advisories are not public either, so a repo that returns
    items has its visibility checked first; a failed visibility check
    stops the scan like any other error (the cursor stays on the
    repo)."""
    ghsa_count = 0
    ghsa_error = None
    budget_hit = False
    private_skipped = 0
    # Apps whose latest release this run must look up after the scan.
    # The set grows as repos return advisories, and the scan stops while
    # their lookups still fit under GH_REQUEST_LIMIT.
    lookup_keys = set() if lookup_keys is None else lookup_keys
    idx = start_index
    while idx < len(repos):
        reserved = LOOKUP_COST * len(lookup_keys) + GHSA_REPO_HEADROOM
        if (GH_API_REQUESTS["count"] >= GHSA_REQUEST_BUDGET
                or GH_API_REQUESTS["count"] + reserved >= GH_REQUEST_LIMIT):
            budget_hit = True
            break
        owner, slug = repos[idx]
        # Pages this repo may use: what is left after the lookups it
        # could add and its visibility check.
        repo_keys = {app_key(a) for a in apps_by_repo.get(f"{owner}/{slug}", [])}
        max_pages = (GH_REQUEST_LIMIT - GH_API_REQUESTS["count"]
                     - LOOKUP_COST * len(lookup_keys | repo_keys) - 1)
        try:
            items, err = fetch_ghsa(owner, slug, token, max_pages=max_pages)
        except (requests.RequestException, ValueError):
            ghsa_error = "upstream_request_failed"
            break
        if items:
            private = fetch_repo_private(owner, slug, token)
            if private is None:
                ghsa_error = (f"GHSA visibility check failed for "
                              f"{owner}/{slug}")
                print(f"GHSA stopped: {ghsa_error}")
                break
            if private:
                # Private advisories are never public: skip the repo's
                # items and advance (there is nothing to retry).
                private_skipped += len(items)
                idx += 1
                continue
        for item in items:
            state = item.get("state")
            if state not in (None, "published", "withdrawn"):
                continue  # draft/closed: unpublished, not for the feed
            ghsa_count += 1
            ghsa_id = item.get("ghsa_id")
            cve_id = item.get("cve_id")
            adv_id = cve_id or ghsa_id
            if not adv_id:
                continue
            if item.get("withdrawn_at"):
                withdrawn_ids.add(adv_id)
                continue
            for a in apps_by_repo.get(f"{owner}/{slug}", []):
                ghsa_adv = ghsa_to_advisory(item, run_date, kev_by_id, a)
                key = app_key(a)
                if (adv_id, key) in ignore:
                    continue
                lookup_keys.add(key)
                take_ghsa(incoming, (adv_id, key), ghsa_adv, run_date)
        if err == GHSA_PAGE_BUDGET:
            # Out of pages for this run: keep the items, stay on the repo.
            budget_hit = True
            break
        if err:
            # The items above are already merged; the error only stops
            # the scan and keeps the cursor on this repo, so the next
            # run retries the remaining pages.
            ghsa_error = err
            print(f"GHSA stopped: {err}")
            break
        idx += 1
        if (idx - start_index) % 200 == 0:
            print(f"  ghsa: {idx}/{len(repos)} repos")
    return (ghsa_count, ghsa_error, idx, idx - start_index, budget_hit,
            private_skipped)



def source_status(previous, name, status, window, **counts):
    """Never move successful coverage backward on a replayed older window."""
    last_ok = previous.get(name, {}).get("last_successful_window")
    if status == "ok" and (not last_ok or last_ok["end"] <= window["end"]):
        last_ok = window
    return {"status": status, "last_successful_window": last_ok, **counts}


def ghsa_coverage(previous, cursor, repos_hash, eligible, start, end, run_date,
                  scanned, budget_hit, error, private_skipped):
    same_sweep = cursor.get("repos_hash") == repos_hash and start > 0
    stalled_before = cursor.get("stalled_runs", 0)
    # A sweep may remain at index zero for several failed runs before moving.
    if not start and cursor.get("repos_hash") == repos_hash and stalled_before > 0:
        same_sweep = True
    sweep_start = (cursor.get("sweep_started_on") or run_date) if same_sweep else run_date
    complete = not error and not budget_hit and end == eligible
    reason = ("visibility_check" if error and "visibility check" in error else
              "upstream_request" if error else "request_budget" if budget_hit else None)
    day_start = f"{run_date}T00:00:00Z"
    prior = previous.get("ghsa", {})
    last_progress = cursor.get("last_progress_at") or prior.get("last_progress_at")
    last_completed = (cursor.get("last_completed_sweep_at")
                      or prior.get("last_completed_sweep_at"))
    if not last_completed and (window := prior.get("last_successful_window")):
        # Legacy coverage stored an exclusive window end, not a completion day.
        last_completed = (datetime.fromisoformat(window["end"]) - timedelta(days=1)
                          ).strftime("%Y-%m-%dT%H:%M:%SZ")
    if end > start:
        last_progress = day_start
    if complete:
        last_completed = day_start

    stalled = 0
    if end == start and not complete and last_progress != day_start:
        stalled = (stalled_before if same_sweep else 0) + 1
        if same_sweep and stalled_before and cursor.get("scanned_at") == run_date:
            stalled = stalled_before  # a same-window retry is not another expected run
    stalled_since = ((cursor.get("stalled_since") if same_sweep else None) or run_date) if stalled else None
    cursor_date = datetime.strptime(stalled_since or run_date, "%Y-%m-%d").date()
    cursor_age_days = max(0, (datetime.strptime(run_date, "%Y-%m-%d").date() - cursor_date).days)
    result = source_status(
        previous, "ghsa", "ok" if complete else "failed" if error and not scanned else "partial",
        {"start": f"{sweep_start}T00:00:00Z",
         "end": f"{(datetime.strptime(run_date, '%Y-%m-%d').date() + timedelta(days=1)).isoformat()}T00:00:00Z"},
        eligible=eligible, completed=end, scanned=scanned, next_index=0 if complete else end,
        sweep_id=f"{repos_hash}:{sweep_start}", sweep_started_on=sweep_start,
        stalled_runs=stalled, stalled_since=stalled_since, cursor_age_days=cursor_age_days,
        last_progress_at=last_progress, last_completed_sweep_at=last_completed,
        reason=reason, private_advisories_skipped=private_skipped,
    )
    return result


def coverage_warnings(coverage, generated_at):
    """Safe operator codes; never conflate publisher coverage with consumer apply state."""
    now = datetime.fromisoformat(generated_at)
    warnings = []
    for name, data in coverage.items():
        window = data.get("last_successful_window")
        if data["status"] == "disabled":
            continue
        # GHSA spans multiple daily windows; lack of progress (not age of
        # the last completed sweep) is the signal that requires attention.
        if name != "ghsa" and window and now - datetime.fromisoformat(window["end"]) > timedelta(hours=36):
            warnings.append(f"{name}_window_stale")
        if data.get("stalled_runs", 0) >= 2:
            warnings.append(f"{name}_sweep_stalled")
    return warnings

def _kev_hits_for(vendor, prod, by_key):
    """(app, confidence) pairs for one KEV entry. The product names the
    vulnerable product: when it matches a catalogue app, a vendor match
    to a DIFFERENT app is the ecosystem/company, not the product, and
    gets no hit (e.g. vendor WordPress / product Elementor must not
    flag the WordPress core app). When only the vendor matches, that
    app gets a text hit (the v3.6 rule). Confidence is "product" when
    vendor and product match the same app, else "text". KEV hits never
    get "repo"."""
    vendor_apps = (by_key.get(vendor, []) if vendor
                   and vendor not in BLOCKLIST else [])
    prod_apps = (by_key.get(prod, []) if prod
                 and prod not in BLOCKLIST else [])
    both_keys = ({app_key(a) for a in vendor_apps}
                 & {app_key(a) for a in prod_apps})
    apps = prod_apps if prod_apps else vendor_apps
    out, seen = [], set()
    for a in apps:
        k = app_key(a)
        if k in seen:
            continue
        seen.add(k)
        out.append((a, "product" if k in both_keys else "text"))
    return out


# --------------------------------------------------------------------- main

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=None)
    ap.add_argument("--releases-file", default=None)
    ap.add_argument("--date", default=None)
    ap.add_argument("--from-file", default=None)
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--no-kev", action="store_true")
    ap.add_argument("--no-osv", action="store_true")
    ap.add_argument("--no-ghsa", action="store_true")
    ap.add_argument("--no-ecosystems", action="store_true")
    args = ap.parse_args()
    if os.environ.get("GITHUB_ACTIONS") == "true" and \
            not os.environ.get("GITHUB_TOKEN"):
        # Without a token the workflow would skip GHSA and the
        # latest-release check, so nothing archives as fixed_in_latest.
        # Fail loudly instead of committing a quietly degraded run.
        raise SystemExit("GITHUB_TOKEN is not set in the workflow: GHSA "
                         "and latest_release need it")

    root = Path(args.root) if args.root else Path(__file__).resolve().parents[2]
    sec = root / "security"
    today = datetime.now(timezone.utc).date()
    run_date = args.date or (today - timedelta(days=1)).isoformat()
    run_day = datetime.strptime(run_date, "%Y-%m-%d").date()
    win_start = datetime(run_day.year, run_day.month, run_day.day,
                         tzinfo=timezone.utc)
    win_end = win_start + timedelta(days=1)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(f"run date: {run_date}  window: {win_start.date()} -> {win_end.date()}")

    # ---- inventory (the only source) ----
    apps = load_inventory(args.releases_file, root)
    by_key, terms = build_indexes(apps)
    by_key_app = apps_by_key_map(apps)
    apps_by_repo = {}
    for a in apps:
        if a.get("repo"):
            apps_by_repo.setdefault(a["repo"], []).append(a)
    print(f"inventory: {len(apps)} entries, {len(by_key_app)} distinct keys")

    state = load_state(sec)
    previous_coverage = state.get("source_coverage", {})
    coverage_window = {"start": win_start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                       "end": win_end.strftime("%Y-%m-%dT%H:%M:%SZ")}
    # Previous inventory keys come from the run-file ledger (see
    # compute_inventory_delta): the union of all added keys minus all
    # removed keys across committed run files, excluding this date's
    # file. The persisted delta is the NET change for the date, while
    # the live-state transitions (restore/remove) are computed from
    # the inventory the ledger currently implies for the date -- an
    # app removed and restored on a same-date rerun must not land in
    # both lists. latest.json's apps map cannot reconstruct the
    # inventory -- it only holds apps with advisories. (Do not delete
    # run files: they are the inventory ledger as well as the audit
    # trail.)
    cur_keys = set(by_key_app)
    added, removed, implied = compute_inventory_delta(sec, run_date,
                                                      cur_keys)
    restore_keys = sorted(set(cur_keys) - implied)
    remove_keys = sorted(implied - set(cur_keys))
    print(f"inventory delta: +{len(added)} -{len(removed)}"
          + (f"  (restore {len(restore_keys)},"
             f" remove {len(remove_keys)})"
             if restore_keys or remove_keys else ""))

    # Apps that returned after being removed: restore the entry, and
    # advisories archived as app_removed return to open (new first_seen;
    # the old archive copy stays).
    restored_new = []
    for key in restore_keys:
        if key in state["removed_apps"]:
            entry = state["removed_apps"].pop(key)
            for old in list(entry.get("archived", [])):
                if old.get("archive_reason") == "app_removed":
                    copy = dict(old)
                    copy["status"] = "open"
                    copy["archived_at"] = None
                    copy["archive_reason"] = None
                    copy["first_seen"] = run_date
                    copy["last_seen"] = run_date
                    entry.setdefault("open", []).append(copy)
                    e = dict(copy)
                    e["app_reference"] = key
                    e["reopened"] = True
                    restored_new.append(e)
            state["apps"][key] = entry

    ignore = set()
    for row in load_json(sec / "ignore.json", []) or []:
        if isinstance(row, dict) and row.get("id") and row.get("app_reference"):
            ignore.add((row["id"], row["app_reference"]))
    print(f"ignore list: {len(ignore)} entries")

    # ---- NVD ----
    api_key = (os.environ.get("NVD_API_KEY") or "").strip() or None
    if args.from_file:
        vulns = json.loads(Path(args.from_file).read_text())
        vulns = [v for v in vulns
                 if win_start.date().isoformat()
                 <= (v["cve"].get("published") or "")[:10]
                 < win_end.date().isoformat()]
        print(f"NVD from file: {args.from_file} ({len(vulns)} in window)")
    else:
        vulns = fetch_nvd(win_start, win_end, api_key)
        print(f"NVD pulled: {len(vulns)} (api key: {'yes' if api_key and not _NVD_KEY_REJECTED else 'no'})")

    # ---- KEV ----
    kev_failed = False
    try:
        kev_list = [] if args.no_kev else fetch_kev()
    except (requests.RequestException, ValueError):
        kev_list = []
        kev_failed = True
        print("KEV pull failed; retaining existing KEV flags")
    kev_by_id = {v["cveID"]: v for v in kev_list}
    print(f"KEV entries: {len(kev_list)}")

    # ---- match NVD ----
    incoming, review, rejected_ids = match_nvd(vulns, apps, by_key, terms,
                                               run_date, ignore)
    withdrawn_ids = set(rejected_ids)
    print(f"NVD matches: {len(incoming)}  review candidates: {len(review)}")

    # ---- NVD modifications (live runs only) ----
    # A CVE NVD rejects after its publication day, or one that gains
    # its first usable CPE after publication, is invisible to the
    # publication pull. The modification pull (same window, by
    # lastMod date) reconciles those against the tracked ids. A
    # --from-file backfill skips it: the saved pull is the snapshot
    # being replayed, and the live modification query would make the
    # replay non-deterministic. On failure the run continues without
    # it (the publication pull is the primary source).
    nvd_modified_checked = 0
    nvd_modified_reconciled = 0
    nvd_modified_failed = False
    if not args.from_file:
        try:
            mod_vulns = fetch_nvd_modified(win_start, win_end, api_key)
            nvd_modified_checked = len(mod_vulns)
        except Exception as exc:
            print(f"NVD modification pull failed ({exc}); "
                  f"continuing without it")
            mod_vulns = []
            nvd_modified_failed = True
        if mod_vulns:
            pub_ids = {v["cve"]["id"] for v in vulns}
            tracked_ids = {a["id"] for e in state["apps"].values()
                           for a in e.get("open", []) + e.get("archived", [])}
            nvd_modified_reconciled = reconcile_nvd_modified(
                mod_vulns, pub_ids, tracked_ids, apps, by_key, terms,
                run_date, ignore, incoming, review, withdrawn_ids)
            print(f"NVD modified: {nvd_modified_checked} in window, "
                  f"{nvd_modified_reconciled} reconciled")

    # KEV flag on NVD hits, and KEV-direct hits. A KEV entry is only
    # flagged when it was already in the catalogue on the run date
    # (see _kev_current): flagging CVE-2026-125160 (added 30 Nov) in
    # the 24 Nov backfill run assigned later KEV membership to an
    # earlier run and inflated its historical KEV counts.
    for (cid, key), adv in list(incoming.items()):
        if cid in kev_by_id and _kev_current(kev_by_id[cid], run_date):
            adv["kev"] = True
            adv["references"]["kev"] = KEV_CATALOG_URL
            if KEV_CATALOG_URL not in adv["remediation"]["links"]:
                adv["remediation"]["links"].append(KEV_CATALOG_URL)
            refresh_remediation(adv)
    for v in kev_list:
        cid = v["cveID"]
        if not _kev_current(v, run_date):
            continue  # not in KEV yet on the run date
        vendor, prod = norm(v.get("vendorProject", "")), norm(v.get("product", ""))
        if (vendor, prod) in KEV_EXCLUDE:
            continue
        # KEV-direct: the v3.6 rule, validated in the dry run. Match on
        # the vendor OR the product, exact key, skipping blocklisted
        # generic keys (Core, Server, Windows, macOS).
        # Confidence: "product" when BOTH the vendor and the product
        # exactly match the same app in releases.yml; otherwise "text".
        # This keeps plugin CVEs out of the product tier: a WordPress
        # plugin entry names the vendor WordPress but a different
        # product, so it lands in text. KEV_EXCLUDE pairs above name a
        # different product entirely. KEV hits never get "repo".
        kev_hits = _kev_hits_for(vendor, prod, by_key)
        if kev_hits:
            for a, conf in kev_hits:
                key = app_key(a)
                if (cid, key) in ignore:
                    continue
                if (cid, key) in incoming:
                    continue
                date_added = (v.get("dateAdded") or "")[:10]
                links = [f"https://nvd.nist.gov/vuln/detail/{cid}",
                         KEV_CATALOG_URL]
                incoming[(cid, key)] = new_advisory(
                    adv_id=cid, aliases=[], source="kev", confidence=conf,
                    severity="UNKNOWN", score=None, kev=True,
                    title=v.get("vulnerabilityName") or cid,
                    summary=(f"Added to CISA KEV {date_added}: "
                             f"{v.get('vulnerabilityName', '')}"),
                    affected=None, fixed_in=None, latest_release=None,
                    workaround=None, links=links, published=date_added,
                    first_seen=run_date,
                    references={"nvd": links[0], "ghsa": None,
                                "kev": KEV_CATALOG_URL})
            continue
        # No non-blocklisted match: name candidates for blocklisted
        # vendor/product matches, listed only when the KEV entry was
        # added in this run's window. Without this, every daily run
        # would re-list the same stale entries.
        if vendor and vendor in by_key:
            matched, kev_reason = by_key[vendor], "blocklist"
        elif prod and prod in by_key:
            matched, kev_reason = by_key[prod], "blocklist"
        else:
            continue
        for a in matched:
            key = app_key(a)
            if (cid, key) in ignore:
                continue
            date_added = (v.get("dateAdded") or "")[:10]
            if not (win_start.date().isoformat() <= date_added
                    < win_end.date().isoformat()):
                continue
            k = (cid, key, kev_reason)
            if k not in review:
                review[k] = {
                    "cve": cid, "app_reference": key,
                    "app": a.get("name"), "repo": a.get("repo"),
                    "term": v.get("product") or v.get("vendorProject"),
                    "reason": kev_reason,
                    "published": date_added,
                    "summary": (f"KEV vendorProject "
                                f"'{v.get('vendorProject')}' / product "
                                f"'{v.get('product')}' matches only via "
                                f"a blocklisted term."),
                }

    # ---- OSV (Go packages only, plus the curated osv-map.json) ----
    osv_in_window = 0
    osv_queried = 0
    osv_coverage = {"batches": 0, "failed_batches": 0, "successful_packages": 0,
                    "failed_packages": 0, "detail_attempted": 0, "detail_failed": 0}
    updated_entries = []
    if not args.no_osv:
        packages = [(a["repo"], "Go", f"github.com/{a['repo']}")
                    for a in apps if a.get("repo")]
        for repo, m in (load_json(sec / "osv-map.json", {}) or {}).items():
            if isinstance(m, dict) and m.get("ecosystem") and m.get("package"):
                packages.append((repo, m["ecosystem"], m["package"]))
        packages = sorted(set(packages))
        osv_queried = len(packages)
        results = query_osv(packages, coverage=osv_coverage)
        # The batch endpoint returns only id + modified per advisory;
        # fetch the full record (published, aliases, ranges, withdrawn)
        # for results modified on or after the window start (a record
        # OSV edits after midnight must still be fetched by the run
        # for its publication date), deduplicated by id. Without it,
        # no new OSV advisory can enter the feed: the intake below
        # needs a publication date to admit one.
        details = enrich_osv(results, win_start, win_end, coverage=osv_coverage)
        for repo, recs in results.items():
            keys = {app_key(a) for a in apps_by_repo.get(repo, [])}
            for rec in recs:
                rec = details.get(rec.get("id"), rec)
                aliases = rec.get("aliases", []) or []
                cve_ids = [x for x in aliases if x.startswith("CVE-")]
                adv_id = cve_ids[0] if cve_ids else rec.get("id")
                ghsa_ids = [x for x in aliases if x.startswith("GHSA-")]
                if (rec.get("id") or "").startswith("GHSA-"):
                    ghsa_ids.append(rec["id"])
                if rec.get("withdrawn"):
                    withdrawn_ids.add(adv_id)
                    continue
                pub = (rec.get("published") or "")[:10]
                mod = (rec.get("modified") or "")[:10]
                in_window = (win_start.date().isoformat() <= pub
                             < win_end.date().isoformat())
                mod_in_window = (win_start.date().isoformat() <= mod
                                 < win_end.date().isoformat())
                for key in keys:
                    if (adv_id, key) in ignore:
                        continue
                    pkgs = [p[2] for p in packages if p[0] == repo] or \
                        [f"github.com/{repo}"]
                    if in_window:
                        osv_adv = osv_best_advisory(rec, adv_id, ghsa_ids,
                                                    cve_ids, pkgs, run_date,
                                                    kev_by_id)
                        if (adv_id, key) in incoming:
                            merge_into(incoming[(adv_id, key)], osv_adv,
                                     run_date)
                        else:
                            incoming[(adv_id, key)] = osv_adv
                        osv_in_window += 1
                    elif mod_in_window:
                        # Record changed after publication: refresh an
                        # already-open advisory (e.g. a fixed version was
                        # added later).
                        entry = state["apps"].get(key)
                        if not entry:
                            continue
                        existing = next((a for a in entry.get("open", [])
                                         if a["id"] == adv_id), None)
                        if existing is None:
                            continue
                        osv_adv = osv_best_advisory(rec, adv_id, ghsa_ids,
                                                    cve_ids, pkgs, run_date,
                                                    kev_by_id)
                        if merge_into(existing, osv_adv, run_date):
                            e = dict(existing)
                            e["app_reference"] = key
                            updated_entries.append(e)
        print(f"OSV queried: {osv_queried} packages, "
              f"{osv_in_window} records in window")

    # ---- advisories.ecosyste.ms ----
    # Live runs only: a --from-file replay must not depend on today's
    # answers from a third-party index. It runs before the GHSA scan so
    # the scan reserves latest-release lookups for the apps it adds, and
    # a GHSA record for the same advisory becomes the base (take_ghsa).
    eco_listed, eco_errors, eco_added, eco_repos = {}, {}, 0, 0
    eco_owned = {}
    eco_ran = not args.no_ecosystems and not args.from_file
    if eco_ran:
        eco_listed, eco_errors, eco_records, eco_repos = scan_ecosystems(
            apps, run_date)
        eco_owned = ecosystems_owned_ids(eco_records, by_key_app)
        eco_added = add_ecosystems_advisories(
            eco_records, by_key_app, state, incoming, ignore,
            withdrawn_ids, run_date, kev_by_id)
        print(f"ecosyste.ms: {eco_repos - len(eco_errors)}/{eco_repos} repos "
              f"answered, {eco_added} advisories only it knows "
              f"(text tier, staff review)"
              + (f", errors: {len(eco_errors)}" if eco_errors else ""))
    eco_source = source_status(
        previous_coverage, "ecosystems",
        "disabled" if not eco_ran else
        "failed" if eco_repos and len(eco_errors) == eco_repos else
        "partial" if eco_errors else "ok",
        coverage_window, repos=eco_repos, answered=eco_repos - len(eco_errors),
        added=eco_added,
        reason=("disabled" if args.no_ecosystems else "replay")
        if not eco_ran else None)

    # ---- GHSA (only with a token) ----
    # The scan resumes from security/ghsa-state.json: the Actions token
    # allows 1,000 REST requests/hour and the catalogue has 1,148 repos,
    # so one run cannot cover the whole list. The cursor (an index into
    # the sorted repo list) persists across runs and wraps to 0 once the
    # whole list has been covered; an inventory change resets it.
    token = os.environ.get("GITHUB_TOKEN") or None
    ghsa_checked, ghsa_error, ghsa_count = False, None, 0
    ghsa_repos_scanned, ghsa_next_index, ghsa_budget_hit = 0, 0, False
    ghsa_private_skipped = 0
    ghsa_source = source_status(previous_coverage, "ghsa", "disabled", coverage_window,
                                reason="disabled" if args.no_ghsa else "no_token")
    ghsa_state = load_ghsa_state(sec)
    latest_ghsa_day = ghsa_state.get("scanned_at")
    if latest_ghsa_day and run_date < latest_ghsa_day:
        # Historical backfills do not consume the live scan cursor or count
        # as another expected scan window; retain the live coverage report.
        ghsa_source = previous_coverage.get("ghsa", ghsa_source)
        ghsa_next_index = ghsa_state.get("next_index", 0)
        print(f"GHSA skipped: replay predates live scan window {latest_ghsa_day}")
    elif token and not args.no_ghsa:
        ghsa_checked = True
        repos = sorted({(a["owner"], a["repo_slug"]) for a in apps
                        if a.get("owner") and a.get("repo_slug")})
        state_hash = ghsa_repos_hash(repos)
        start_index = (ghsa_state.get("next_index", 0)
                       if ghsa_state.get("repos_hash") == state_hash else 0)
        if start_index >= len(repos):
            start_index = 0
        (ghsa_count, ghsa_error, ghsa_next_index, ghsa_repos_scanned,
         ghsa_budget_hit, ghsa_private_skipped) = scan_ghsa(
            repos, token, apps_by_repo, ignore, incoming, kev_by_id,
            run_date, start_index, withdrawn_ids,
            lookup_keys=(
                {k for k, e in state["apps"].items()
                 if (e.get("open")
                     and not (eco_ran and ecosystems_only(e)))
                 or has_historical(e)}
                | {key for (_, key), adv in incoming.items()
                   if not (eco_ran and staff_only_ecosystems(adv))}))
        ghsa_source = ghsa_coverage(
            previous_coverage, ghsa_state, state_hash, len(repos), start_index,
            ghsa_next_index, run_date, ghsa_repos_scanned, ghsa_budget_hit,
            ghsa_error, ghsa_private_skipped,
        )
        ghsa_next_index = ghsa_source["next_index"]
        save_ghsa_state(sec, {"next_index": ghsa_next_index, "repos_hash": state_hash,
                              "repos_total": len(repos), "scanned_at": run_date,
                              "sweep_started_on": ghsa_source["sweep_started_on"],
                              "stalled_runs": ghsa_source["stalled_runs"],
                              "stalled_since": ghsa_source["stalled_since"],
                              "last_progress_at": ghsa_source["last_progress_at"],
                              "last_completed_sweep_at": ghsa_source["last_completed_sweep_at"]})
        print(f"GHSA checked: {ghsa_repos_scanned}/{len(repos)} repos, "
              f"{ghsa_count} advisories"
              + (f", next index {ghsa_next_index}" if ghsa_budget_hit
                 else "") + (f", stopped: {ghsa_error}" if ghsa_error
                             else ""))
    elif not token:
        print("GHSA skipped: no GITHUB_TOKEN (populated by the first "
              "scheduled run)")

    # Pairs tracked (open or archived) before this run's intake: the
    # historical rule below applies only to advisories entering the feed
    # for the first time. One that returns with a material change stays
    # open until a version decides it.
    open_before = {(adv["id"], key) for key, entry in state["apps"].items()
                   for adv in entry.get("open", []) + entry.get("archived", [])}

    # ---- merge intake into state ----
    new_entries = list(restored_new)
    for (cid, key), adv in sorted(incoming.items()):
        app = by_key_app.get(key)
        entry = state["apps"].get(key)
        if entry is None:
            entry = {"app_reference": key,
                     "name": app["name"] if app else key,
                     "repo": app["repo"] if app else None,
                     "open_count": 0, "max_severity": None,
                     "open": [], "archived": []}
            state["apps"][key] = entry
        open_by_id = {a["id"]: a for a in entry.get("open", [])}
        if cid in open_by_id:
            if merge_into(open_by_id[cid], adv, run_date):
                e = dict(open_by_id[cid])
                e["app_reference"] = key
                updated_entries.append(e)
        else:
            archived = next((a for a in entry.get("archived", [])
                             if a["id"] == cid), None)
            if archived is not None and not _should_reopen(
                    archived, adv, key, ignore, withdrawn_ids):
                # Unchanged archived advisory, returned by the source:
                # reopening it would archive it again on the same run
                # and add a duplicate new+archived event to every day's
                # history. It stays archived; only a material change
                # (new fixed version, severity, aliases) -- or an
                # archive reason that no longer applies (un-ignored,
                # un-withdrawn) -- reopens it.
                continue
            reopened = archived is not None
            entry.setdefault("open", []).append(dict(adv))
            e = dict(adv)
            e["app_reference"] = key
            if reopened:
                e["reopened"] = True
            new_entries.append(e)

    # KEV post-pass: an open advisory that enters KEV later gets its flag
    # (it is not in today's NVD intake, so the merge above never sees it).
    # Only when the entry was already in KEV on the run date (thread 15).
    for key, entry in state["apps"].items():
        for adv in entry.get("open", []):
            if (adv["id"] in kev_by_id and not adv.get("kev")
                    and _kev_current(kev_by_id[adv["id"]], run_date)):
                adv["kev"] = True
                adv["references"]["kev"] = KEV_CATALOG_URL
                if KEV_CATALOG_URL not in adv["remediation"]["links"]:
                    adv["remediation"]["links"].append(KEV_CATALOG_URL)
                refresh_remediation(adv)
                adv["last_seen"] = run_date
                e = dict(adv)
                e["app_reference"] = key
                updated_entries.append(e)

    # ecosyste.ms confirmation: a text-tier hit it ties to the app's
    # repo becomes repo tier (public). Unlisted ones stay text (staff).
    eco_upgraded = confirm_with_ecosystems(state, eco_listed, run_date,
                                           eco_owned)
    updated_entries.extend(eco_upgraded)
    if eco_ran:
        print(f"ecosyste.ms confirmed {len(eco_upgraded)} text-tier hits")

    # ---- latest_release (token only) + archiving ----
    # Checked for every app with an open advisory, not only those with
    # a fixed_in: the app entry carries it so the forum can show how
    # far the app has moved on since a CVE without a fix was filed.
    # The GHSA scan stops early enough for these lookups to fit; this
    # check still stops short of the hourly quota and records the apps
    # it skipped.
    # fresh_versions holds only versions looked up successfully THIS
    # run; it alone decides fixed_in_latest. A stored latest_release
    # from an earlier run is display data: it may predate a fix learned
    # today, and an advisory archived on it would not reopen.
    latest_checked, latest_failed, fresh_versions = 0, [], {}
    if token:
        # Apps with a historical advisory are looked up too: once their
        # version is known, it decides whether those stay in Past.
        need = sorted(key for key, entry in state["apps"].items()
                      if entry.get("open") or has_historical(entry))
        # Apps with public-tier or historical advisories spend the
        # GitHub budget first; ecosyste.ms-only apps (staff review)
        # read their version from ecosyste.ms instead.
        need.sort(key=lambda k: (eco_ran and ecosystems_only(state["apps"][k])
                                 and not has_historical(state["apps"][k]), k))
        for key in need:
            app = by_key_app.get(key)
            entry = state["apps"][key]
            if not app or not app.get("owner") or not app.get("repo_slug"):
                continue
            if "." in app["owner"] or "/" in app["repo_slug"]:
                # A GitLab or Forgejo repo (codeberg.org/owner/name):
                # the GitHub API cannot answer for it.
                latest_failed.append({"app_reference": key,
                                      "error": "not_github"})
                entry["latest_release_error"] = "not_github"
                continue
            if (ecosystems_only(entry) and not has_historical(entry)
                    and eco_ran):
                continue
            if GH_API_REQUESTS["count"] >= GH_REQUEST_LIMIT - 1:
                latest_failed.append({"app_reference": key,
                                      "error": "budget"})
                entry["latest_release_error"] = "budget"
                continue
            tag, err = fetch_latest_release(
                app["owner"], app["repo_slug"],
                app.get("include_prereleases", False), token,
                app.get("tag_prefix"))
            latest_checked += 1
            if err or not tag:
                # Keep the last good version and its date; a tag that
                # does not parse is reported, never stored.
                latest_failed.append({"app_reference": key,
                                      "error": err or "no_version"})
                entry["latest_release_error"] = err or "no_version"
            else:
                fresh_versions[key] = tag
                entry.pop("latest_release_error", None)
                entry["latest_release"] = tag
                entry["latest_release_checked"] = run_date
                for adv in entry.get("open", []):
                    adv["latest_release"] = tag
        print(f"latest_release checked for {latest_checked} of "
              f"{len(need)} apps; {len(latest_failed)} unknown"
              + (": " + ", ".join(f"{f['app_reference']} ({f['error']})"
                                  for f in latest_failed[:20])
                 if latest_failed else ""))
    else:
        print("latest_release skipped: no GITHUB_TOKEN (safe fallback: "
              "advisories stay open)")

    # ecosyste.ms-only advisories are judged against ecosyste.ms's own
    # release index when GitHub gave no version this run. It lags, so
    # it can only archive fewer of them, never one still affected. It
    # is used for nothing else: display and Past stay on GitHub.
    eco_versions, eco_version_errors = {}, 0
    if eco_ran:
        wanted = [k for k, e in state["apps"].items()
                  if k not in fresh_versions and by_key_app.get(k)
                  and any(staff_only_ecosystems(a)
                          for a in e.get("open", []))]
        with ThreadPoolExecutor(max_workers=ECOSYSTEMS_WORKERS) as pool:
            for key, (version, err) in zip(wanted, pool.map(
                    lambda k: fetch_ecosystems_latest(by_key_app[k]), wanted)):
                if version:
                    eco_versions[key] = version
                else:
                    eco_version_errors += 1
        print(f"ecosyste.ms versions for {len(eco_versions)} of "
              f"{len(wanted)} apps with ecosyste.ms-only advisories")

    # Historical advisories were filed under Past only because the app's
    # version was unknown. Once a version is known, it decides: fixed
    # in it becomes fixed_in_latest, anything else reopens.
    for key, entry in state["apps"].items():
        relabel_historical(key, entry, ignore, withdrawn_ids)
    for key, version in fresh_versions.items():
        entry = state["apps"].get(key)
        if entry:
            new_entries.extend(settle_historical(key, entry, version,
                                                 run_date))

    archived_entries = []
    for key in remove_keys:
        if key in state["apps"]:
            entry = state["apps"].pop(key)
            for adv in entry.get("open", []):
                adv["status"] = "archived"
                adv["archived_at"] = run_date
                adv["archive_reason"] = "app_removed"
                entry.setdefault("archived", []).append(adv)
                e = dict(adv)
                e["app_reference"] = key
                archived_entries.append(e)
            entry["open"] = []
            state["removed_apps"][key] = entry
    for key, entry in list(state["apps"].items()):
        still_open = []
        for adv in entry.get("open", []):
            reason = None
            if (adv["id"], key) in ignore:
                reason = "ignored"
            elif adv["id"] in withdrawn_ids:
                reason = "withdrawn"
            elif fixed_by(adv, judged := (
                    fresh_versions.get(key)
                    or (eco_versions.get(key)
                        if staff_only_ecosystems(adv)
                        else None))) or \
                    above_affected_range(adv, judged, run_date):
                reason = "fixed_in_latest"
            elif is_historical(adv, key, open_before, fresh_versions,
                               run_date):
                reason = "historical"
            if reason:
                adv["status"] = "archived"
                adv["archived_at"] = run_date
                adv["archive_reason"] = reason
                entry.setdefault("archived", []).append(adv)
                e = dict(adv)
                e["app_reference"] = key
                archived_entries.append(e)
            else:
                still_open.append(adv)
        entry["open"] = still_open

    for entry in list(state["apps"].values()) + \
            list(state["removed_apps"].values()):
        recompute_entry(entry)

    # ---- outputs ----
    total_open = sum(len(e.get("open", []))
                     for e in state["apps"].values())
    total_archived = (sum(len(e.get("archived", []))
                          for e in state["apps"].values()) +
                      sum(len(e.get("archived", []))
                          for e in state["removed_apps"].values()))
    critical_open = sum(1 for e in state["apps"].values()
                        for a in e.get("open", [])
                        if a.get("severity") == "CRITICAL")
    kev_open = sum(1 for e in state["apps"].values()
                   for a in e.get("open", []) if a.get("kev"))
    by_conf = {}
    for e in new_entries:
        by_conf[e.get("confidence")] = by_conf.get(e.get("confidence"), 0) + 1
    kev_new = sum(1 for e in new_entries if e.get("kev"))

    by_reason = {}
    for r in review.values():
        by_reason[r.get("reason")] = by_reason.get(r.get("reason"), 0) + 1

    latest_doc, archive_docs = latest_doc_from_state(
        state, stamp, len(apps),
        {"open": total_open, "archived": total_archived,
         "new_today": len(new_entries),
         "critical_open": critical_open, "kev_open": kev_open})
    source_coverage = {
        "nvd": source_status(previous_coverage, "nvd",
                             "partial" if nvd_modified_failed or args.from_file else "ok",
                             coverage_window, published_records=len(vulns),
                             modified_records=nvd_modified_checked,
                             reason="replay" if args.from_file else
                             "modified_pull_failed" if nvd_modified_failed else None),
        "kev": source_status(previous_coverage, "kev",
                             "disabled" if args.no_kev else "failed" if kev_failed else "ok",
                             coverage_window, entries=len(kev_list)),
        "osv": source_status(previous_coverage, "osv",
                             "disabled" if args.no_osv else
                             "failed" if osv_coverage["failed_packages"] and not osv_coverage["successful_packages"]
                             else "partial" if osv_coverage["failed_packages"] or osv_coverage["detail_failed"]
                             else "ok",
                             coverage_window, attempted_packages=osv_queried,
                             **osv_coverage),
        "ghsa": ghsa_source,
        "ecosystems": eco_source,
    }
    latest_doc["source_coverage"] = source_coverage
    latest_doc["source_coverage_warnings"] = coverage_warnings(source_coverage, stamp)
    for warning in latest_doc["source_coverage_warnings"]:
        print(f"warning: CVE source coverage: {warning}")
    run_doc = {
        "schema_version": 1,
        "date": run_date,
        "source_coverage": source_coverage,
        "source_coverage_warnings": latest_doc["source_coverage_warnings"],
        "generated_at": stamp,
        "window": {"start": win_start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                   "end": win_end.strftime("%Y-%m-%dT%H:%M:%SZ")},
        "sources": {
            "nvd_pulled": len(vulns),
            # File name only: never record a local absolute path in a
            # file destined for a public repo.
            "nvd_file": Path(args.from_file).name if args.from_file else None,
            "nvd_modified_checked": nvd_modified_checked,
            "nvd_modified_reconciled": nvd_modified_reconciled,
            "kev_entries": len(kev_list),
            "osv_queried": osv_queried,
            "osv_records_in_window": osv_in_window,
            "ghsa_checked": ghsa_checked,
            "ghsa_advisories": ghsa_count,
            "ghsa_error": ghsa_error,
            "ghsa_repos_scanned": ghsa_repos_scanned,
            "ghsa_next_index": ghsa_next_index,
            "ghsa_budget_hit": ghsa_budget_hit,
            "ghsa_private_skipped": ghsa_private_skipped,
            "ecosystems_repos": eco_repos,
            "ecosystems_errors": len(eco_errors),
            "ecosystems_added": eco_added,
            "ecosystems_confirmed": len(eco_upgraded),
            "ecosystems_versions": len(eco_versions),
            "ecosystems_version_errors": eco_version_errors,
            "latest_release_checked": latest_checked,
            "latest_release_failed": latest_failed,
        },
        "inventory": {"source": "config/releases.yml", "apps": len(apps)},
        "inventory_delta": {"added": added, "removed": removed},
        "new": new_entries,
        "updated": updated_entries,
        "archived": archived_entries,
        "summary": {"new": len(new_entries),
                    "updated": len(updated_entries),
                    "archived": len(archived_entries),
                    "by_confidence": by_conf,
                    "kev_new": kev_new,
                    "name_matches_set_aside": len(review),
                    "name_matches_by_reason": by_reason},
        "state_after": {"open": total_open, "archived": total_archived,
                        "critical_open": critical_open,
                        "kev_open": kev_open},
    }
    # Re-running a date merges with the existing run file instead of
    # replacing it: the run file is the permanent record of what was
    # new that day, and the first scheduled run re-runs 2026-12-01
    # (the PR's live run covered only part of that day). The state,
    # not the run file, decides what is new, so the merge only ever
    # adds entries a previous execution of the same date recorded.
    prev_run = load_run_doc(sec, run_date)
    if prev_run:
        def _merge(old, new):
            seen = {(x.get("id"), x.get("app_reference")) for x in old}
            return old + [x for x in new
                          if (x.get("id"), x.get("app_reference")) not in seen]
        run_doc["new"] = _merge(prev_run.get("new", []), run_doc["new"])
        run_doc["updated"] = _merge(prev_run.get("updated", []),
                                    run_doc["updated"])
        run_doc["archived"] = _merge(prev_run.get("archived", []),
                                     run_doc["archived"])
        run_doc["summary"]["new"] = len(run_doc["new"])
        run_doc["summary"]["updated"] = len(run_doc["updated"])
        run_doc["summary"]["archived"] = len(run_doc["archived"])
        # by_confidence / kev_new describe the merged new list, not just
        # this execution (which may have added nothing).
        merged_conf = {}
        for e in run_doc["new"]:
            merged_conf[e.get("confidence")] = \
                merged_conf.get(e.get("confidence"), 0) + 1
        run_doc["summary"]["by_confidence"] = merged_conf
        run_doc["summary"]["kev_new"] = sum(
            1 for e in run_doc["new"] if e.get("kev"))
        # latest.json's new_today tracks the run date's record, not
        # just this execution (which may be a re-run that added nothing).
        latest_doc["summary"]["new_today"] = len(run_doc["new"])

    # The review file is a cumulative queue of plausible name-only
    # candidates (every reason except "blocklist"). Generic-term
    # blocklist matches (the words "server", "linux", "core" in CVE
    # text) are counted per day in the run files but not listed:
    # thousands of them are noise, not reviewable candidates.
    # Candidates the maintainer has since added to ignore.json are
    # dropped here, not carried forward.
    prev_review = load_json(sec / "review" / "name-matches.json", None) or {}
    review_doc = {
        "schema_version": 1,
        "generated_at": stamp,
        "date": run_date,
        "matches": merge_review(prev_review.get("matches", []), review,
                                ignore),
    }

    write_state(sec, latest_doc, archive_docs)
    write_run_doc(sec, run_date, run_doc)
    write_json(sec / "review" / "name-matches.json", review_doc)

    index_entries = []
    for f in sorted((sec / "runs").glob("????-??-??.json")):
        d = json.loads(f.read_text())
        index_entries.append({
            "date": d["date"], "file": f.name,
            "new": d["summary"]["new"],
            "updated": d["summary"]["updated"],
            "archived": d["summary"]["archived"],
            "open": d["state_after"]["open"],
            "kev_open": d["state_after"]["kev_open"],
        })
    write_json(sec / "runs" / "index.json",
               {"schema_version": 1, "generated_at": stamp,
                "runs": index_entries})

    print(f"new: {len(new_entries)} ({by_conf})  updated: "
          f"{len(updated_entries)}  archived: {len(archived_entries)}")
    print(f"state: open={total_open} archived={total_archived} "
          f"critical_open={critical_open} kev_open={kev_open}")
    print(f"review file: {len(review_doc['matches'])} name matches "
          f"queued ({len(review)} set aside this run)")
    print(f"wrote {sec / 'latest.json'}")
    print(f"wrote {sec / 'runs' / (run_date + '.json')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

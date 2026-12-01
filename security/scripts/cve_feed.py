#!/usr/bin/env python3
"""Daily CVE feed for the HHF App Catalogue.

Inventory: config/releases.yml is the ONLY source. app_reference, name and
repo are copied verbatim from it; nothing is normalised, guessed or
enriched. Apps added to or removed from releases.yml appear in that run's
inventory_delta.

Sources (all feed-pull, no per-app scraping):
  NVD   -- 24h publication window for the run date (keyless, or with the
           optional NVD_API_KEY env var when present).
  KEV   -- CISA Known Exploited Vulnerabilities catalogue (one file).
  OSV   -- batch query for Go packages only (github.com/{owner}/{repo},
           ecosystem Go), plus any curated mapping in security/osv-map.json.
  GHSA  -- per-repo /repos/{owner}/{repo}/security-advisories, only when
           GITHUB_TOKEN is set (the daily workflow provides it).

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
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
import yaml

UA = {"User-Agent": "Mozilla/5.0 (HHF CVE monitor; +https://forum.hhf.technology)"}
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
GHSA_URL = "https://api.github.com/repos/{owner}/{repo}/security-advisories"
RELEASES_LATEST_URL = "https://api.github.com/repos/{owner}/{repo}/releases/latest"
RELEASES_LIST_URL = "https://api.github.com/repos/{owner}/{repo}/releases"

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
    """Parse a version string into (core tuple, is_prerelease), or None.

    Safe fallback: anything that does not look like a dotted numeric
    version (optionally v-prefixed, optionally with a pre-release suffix)
    returns None, and the caller must leave the advisory open.
    """
    if not v or not isinstance(v, str):
        return None
    s = v.strip().lstrip("vV")
    core, sep, suffix = s.partition("-")
    if not sep:
        core, sep, suffix = s.partition("+")
    parts = core.split(".")
    if not 1 <= len(parts) <= 4 or not all(p.isdigit() for p in parts):
        return None
    nums = tuple(int(p) for p in parts)
    return (nums, bool(suffix))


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
    if prea == preb:
        return 0
    return -1 if prea else 1  # a pre-release sorts below its release


def version_gte(a, b):
    """True if a >= b, False if a < b, None if unsure (leave open)."""
    c = version_cmp(a, b)
    return None if c is None else c >= 0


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


def nvd_severity(cve):
    for key in ("cvssMetricV31", "cvssMetricV30"):
        for m in cve.get("metrics", {}).get(key, []) or []:
            d = m.get("cvssData", {})
            sev = d.get("baseSeverity")
            if sev and sev != "?":
                return sev.upper(), d.get("baseScore")
            return "UNKNOWN", d.get("baseScore")
    for m in cve.get("metrics", {}).get("cvssMetricV2", []) or []:
        d = m.get("cvssData", {})
        sev = d.get("baseSeverity")
        if sev and sev != "?":
            return sev.upper(), d.get("baseScore")
        return "UNKNOWN", d.get("baseScore")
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


def parse_fixed_affected(desc):
    """Derive (affected, fixed_in) from a free-text description.

    fixed_in is the first version NOT affected. NVD/CNA descriptions state
    it as "before X" / "prior to X" (X is the first fixed version) or
    explicitly as "fixed in X". When several branches are named
    ("before 2.11.62, 3.x before 3.7.18"), fixed_in is the highest bound
    (the current line's fix); older branches are visible in the summary.
    "through X" / "X and earlier" mean X is still vulnerable, so fixed_in
    stays unknown. Nothing is invented: no bound, no fixed_in.
    """
    desc = desc or ""
    cands = []
    for pat in FIXED_PATTERNS:
        cands.extend(m.group(1) for m in pat.finditer(desc))
    cands.extend(m.group(1) for m in BEFORE_RE.finditer(desc))
    fixed = _highest(cands)
    if fixed:
        return f"< {fixed}", fixed
    m = THROUGH_RE.search(desc) or EARLIER_RE.search(desc)
    if m:
        return f"<= {m.group(1)}", None
    return None, None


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


def derive_remediation(fixed_in, kev, severity, workaround, links):
    """Remediation comes only from source data. Never invent a fix."""
    if fixed_in:
        action = ("upgrade_urgent"
                  if (kev or severity == "CRITICAL") else "upgrade")
        return {"action": action,
                "text": f"Upgrade to {fixed_in} or later.",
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
                 workaround, links, published, first_seen, references):
    return {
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
        "latest_release": latest_release,
        "remediation": derive_remediation(fixed_in, kev, severity,
                                          workaround, links),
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


def refresh_remediation(adv):
    links = adv["remediation"].get("links", []) if adv.get("remediation") else []
    adv["remediation"] = derive_remediation(
        adv.get("fixed_in"), adv.get("kev"), adv.get("severity"),
        adv.get("remediation", {}).get("workaround"), links)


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
    """Map key for latest.json. app_reference when present; the repo slug
    is the documented fallback for the entries that have no app_reference
    in releases.yml (13 Pangolin-family sub-entries)."""
    return a.get("app_reference") or a.get("repo_slug") or a.get("repo")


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

def fetch_nvd(start, end, api_key=None):
    params = {
        "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "resultsPerPage": 2000, "startIndex": 0,
    }
    headers = dict(UA)
    if api_key:
        headers["apiKey"] = api_key
    out = []
    while True:
        r = requests.get(NVD_URL, headers=headers, params=params, timeout=120)
        r.raise_for_status()
        data = r.json()
        out.extend(data.get("vulnerabilities", []))
        if len(out) >= data.get("totalResults", 0) or not data.get("vulnerabilities"):
            break
        params["startIndex"] = len(out)
        time.sleep(0.5 if api_key else 7)
    return out


def fetch_kev():
    r = requests.get(KEV_URL, headers=UA, timeout=60)
    r.raise_for_status()
    return r.json().get("vulnerabilities", [])


def query_osv(packages, timeout=120):
    """OSV batch query. packages: list of (repo, ecosystem, package_name).
    Returns {repo: [vuln, ...]}. A package with no vulns returns []."""
    out = {}
    for i in range(0, len(packages), 1000):
        chunk = packages[i:i + 1000]
        body = {"queries": [{"package": {"name": name, "ecosystem": eco}}
                               for _, eco, name in chunk]}
        r = requests.post(OSV_BATCH_URL, json=body, timeout=timeout)
        r.raise_for_status()
        for (repo, _, _), res in zip(chunk, r.json().get("results", [])):
            out[repo] = res.get("vulns", []) or []
    return out


def fetch_ghsa(owner, repo, token, timeout=30):
    """Per-repo security advisories. Returns (list, error-or-None).

    404 means the repo has advisories disabled or does not exist: not an
    error, just no data. Any other failure is reported and GHSA is skipped
    for the rest of the run."""
    url = GHSA_URL.format(owner=owner, repo=repo)
    headers = {"Accept": "application/vnd.github+json",
               "Authorization": f"Bearer {token}", "User-Agent": UA["User-Agent"]}
    r = requests.get(url, headers=headers, params={"per_page": 100},
                     timeout=timeout)
    if r.status_code == 404:
        return [], None
    if r.status_code in (403, 429):
        return [], f"GHSA {r.status_code} for {owner}/{repo}"
    r.raise_for_status()
    items = r.json()
    page = 2
    while len(items) % 100 == 0 and items:
        r = requests.get(url, headers=headers,
                         params={"per_page": 100, "page": page}, timeout=timeout)
        if r.status_code != 200:
            break
        batch = r.json()
        if not batch:
            break
        items.extend(batch)
        page += 1
    return items, None


def fetch_latest_release(owner, repo, include_prereleases, token, timeout=30):
    """Latest release tag (leading 'v' stripped), or None when unknown.

    Only used to evaluate fixed_in_latest archiving. Returns None on any
    failure; the caller then leaves the advisory open (safe fallback)."""
    headers = {"Accept": "application/vnd.github+json",
               "Authorization": f"Bearer {token}", "User-Agent": UA["User-Agent"]}
    try:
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
                return None
            r.raise_for_status()
            tag = r.json().get("tag_name")
    except Exception:
        return None
    if not tag:
        return None
    return tag.lstrip("v")


# ------------------------------------------------------------------ matching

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
        affected, fixed = parse_fixed_affected(desc)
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
        desc_norm = desc_l.replace("-", " ")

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
        return str(sev).upper()
    for s in record.get("severity", []) or []:
        if s.get("type") in ("CVSS_V3", "CVSS_V4"):
            return "UNKNOWN"  # vector only; no numeric score in OSV
    return "UNKNOWN"


# -------------------------------------------------------------------- state

def load_json(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def write_json(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")


def load_state(sec):
    latest = load_json(sec / "latest.json", None)
    if not latest:
        return {"apps": {}, "removed_apps": {}}
    return {"apps": latest.get("apps", {}) or {},
            "removed_apps": latest.get("removed_apps", {}) or {}}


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


def merge_into(existing, incoming, run_date):
    """Merge an incoming advisory into an existing open one.

    Only fills unknowns and unions aliases/references/links; a known
    severity/score is never overwritten. fixed_in takes the higher of the
    two when both are set (multi-branch advisories name several fixed
    versions; the highest is the current line's fix). Returns True when
    any material field changed (latest_release refreshes and last_seen
    do not count)."""
    changed = False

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
        elif existing["fixed_in"] != incoming["fixed_in"]:
            c = version_cmp(incoming["fixed_in"], existing["fixed_in"])
            if c == 1:
                existing["fixed_in"] = incoming["fixed_in"]
                changed = True
    if incoming.get("affected"):
        if not existing.get("affected"):
            existing["affected"] = incoming["affected"]
            changed = True
        elif changed and existing.get("fixed_in"):
            # fixed_in was just raised: the affected bound moves with it,
            # unless the incoming range is a precise GHSA-style range.
            if "," not in incoming["affected"]:
                existing["affected"] = f"< {existing['fixed_in']}"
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
    kev = adv_id in kev_by_id
    if kev:
        refs["kev"] = KEV_CATALOG_URL
        links.append(KEV_CATALOG_URL)
    return new_advisory(
        adv_id=adv_id, aliases=aliases, source="osv", confidence="repo",
        severity=osv_severity(rec), score=None, kev=kev,
        title=rec.get("summary") or adv_id,
        summary=rec.get("details") or rec.get("summary") or "",
        affected=affected, fixed_in=fixed, latest_release=None,
        workaround=None, links=links,
        published=(rec.get("published") or "")[:10],
        first_seen=run_date, references=refs)


def ghsa_to_advisory(item, run_date, kev_by_id):
    ghsa_id = item.get("ghsa_id")
    cve_id = item.get("cve_id")
    adv_id = cve_id or ghsa_id
    fixed, affected = None, None
    for v in item.get("vulnerabilities", []) or []:
        fpv = v.get("first_patched_version")
        if fpv and (fixed is None or version_cmp(fpv, fixed) == 1):
            fixed = fpv
        vr = v.get("vulnerable_version_range")
        if vr and affected is None:
            affected = vr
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
    kev = adv_id in kev_by_id
    if kev:
        refs["kev"] = KEV_CATALOG_URL
        links.append(KEV_CATALOG_URL)
    return new_advisory(
        adv_id=adv_id, aliases=[ghsa_id] if (ghsa_id and cve_id) else [],
        source="ghsa", confidence="ghsa", severity=sev, score=score,
        kev=kev, title=item.get("summary") or adv_id,
        summary=item.get("description") or "",
        affected=affected, fixed_in=fixed, latest_release=None,
        workaround=None, links=links,
        published=(item.get("published_at") or "")[:10],
        first_seen=run_date, references=refs)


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
    args = ap.parse_args()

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
    # Previous inventory keys come from the run-file ledger: the union of
    # all added keys minus all removed keys across committed run files.
    # latest.json's apps map cannot reconstruct the inventory -- it only
    # holds apps with advisories. (Do not delete run files: they are the
    # inventory ledger as well as the audit trail.)
    prev_keys = set()
    runs_dir = sec / "runs"
    if runs_dir.is_dir():
        for f in sorted(runs_dir.glob("????-??-??.json")):
            try:
                d = json.loads(f.read_text())
            except Exception:
                continue
            delta = d.get("inventory_delta", {}) or {}
            prev_keys |= set(delta.get("added", []) or [])
            prev_keys -= set(delta.get("removed", []) or [])
    cur_keys = set(by_key_app)
    added = sorted(cur_keys - prev_keys)
    removed = sorted(prev_keys - cur_keys)
    print(f"inventory delta: +{len(added)} -{len(removed)}")

    # Apps that returned after being removed: restore the entry, and
    # advisories archived as app_removed return to open (new first_seen;
    # the old archive copy stays).
    restored_new = []
    for key in added:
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
    if args.from_file:
        vulns = json.loads(Path(args.from_file).read_text())
        vulns = [v for v in vulns
                 if win_start.date().isoformat()
                 <= (v["cve"].get("published") or "")[:10]
                 < win_end.date().isoformat()]
        print(f"NVD from file: {args.from_file} ({len(vulns)} in window)")
    else:
        api_key = os.environ.get("NVD_API_KEY") or None
        vulns = fetch_nvd(win_start, win_end, api_key)
        print(f"NVD pulled: {len(vulns)} (api key: {'yes' if api_key else 'no'})")

    # ---- KEV ----
    kev_list = [] if args.no_kev else fetch_kev()
    kev_by_id = {v["cveID"]: v for v in kev_list}
    print(f"KEV entries: {len(kev_list)}")

    # ---- match NVD ----
    incoming, review, rejected_ids = match_nvd(vulns, apps, by_key, terms,
                                               run_date, ignore)
    withdrawn_ids = set(rejected_ids)
    print(f"NVD matches: {len(incoming)}  review candidates: {len(review)}")

    # KEV flag on NVD hits, and KEV-direct hits.
    for (cid, key), adv in list(incoming.items()):
        if cid in kev_by_id:
            adv["kev"] = True
            adv["references"]["kev"] = KEV_CATALOG_URL
            if KEV_CATALOG_URL not in adv["remediation"]["links"]:
                adv["remediation"]["links"].append(KEV_CATALOG_URL)
            refresh_remediation(adv)
    for v in kev_list:
        cid = v["cveID"]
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
        vendor_apps = (by_key.get(vendor, []) if vendor
                       and vendor not in BLOCKLIST else [])
        prod_apps = (by_key.get(prod, []) if prod
                     and prod not in BLOCKLIST else [])
        both_keys = ({app_key(a) for a in vendor_apps}
                     & {app_key(a) for a in prod_apps})
        kev_hits = []
        seen_keys = set()
        for a in vendor_apps + prod_apps:
            k = app_key(a)
            if k in seen_keys:
                continue
            seen_keys.add(k)
            kev_hits.append((a, "product" if k in both_keys else "text"))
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
    updated_entries = []
    if not args.no_osv:
        packages = [(a["repo"], "Go", f"github.com/{a['repo']}")
                    for a in apps if a.get("repo")]
        for repo, m in (load_json(sec / "osv-map.json", {}) or {}).items():
            if isinstance(m, dict) and m.get("ecosystem") and m.get("package"):
                packages.append((repo, m["ecosystem"], m["package"]))
        packages = sorted(set(packages))
        osv_queried = len(packages)
        try:
            results = query_osv(packages)
        except Exception as exc:
            print(f"OSV query failed ({exc}); continuing without OSV")
            results = {}
        for repo, recs in results.items():
            keys = {app_key(a) for a in apps_by_repo.get(repo, [])}
            for rec in recs:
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
                    if in_window:
                        pkg = next((p[2] for p in packages if p[0] == repo),
                                   f"github.com/{repo}")
                        osv_adv = osv_to_advisory(rec, adv_id, ghsa_ids,
                                                  cve_ids, pkg, run_date,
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
                        pkg = next((p[2] for p in packages if p[0] == repo),
                                   f"github.com/{repo}")
                        osv_adv = osv_to_advisory(rec, adv_id, ghsa_ids,
                                                  cve_ids, pkg, run_date,
                                                  kev_by_id)
                        if merge_into(existing, osv_adv, run_date):
                            e = dict(existing)
                            e["app_reference"] = key
                            updated_entries.append(e)
        print(f"OSV queried: {osv_queried} packages, "
              f"{osv_in_window} records in window")

    # ---- GHSA (only with a token) ----
    token = os.environ.get("GITHUB_TOKEN") or None
    ghsa_checked, ghsa_error, ghsa_count = False, None, 0
    if token and not args.no_ghsa:
        ghsa_checked = True
        repos = sorted({(a["owner"], a["repo_slug"]) for a in apps
                        if a.get("owner") and a.get("repo_slug")})
        for idx, (owner, slug) in enumerate(repos):
            items, err = fetch_ghsa(owner, slug, token)
            if err:
                ghsa_error = err
                print(f"GHSA stopped: {err}")
                break
            ghsa_count += len(items)
            for item in items:
                ghsa_id = item.get("ghsa_id")
                cve_id = item.get("cve_id")
                adv_id = cve_id or ghsa_id
                if not adv_id:
                    continue
                if item.get("withdrawn_at"):
                    withdrawn_ids.add(adv_id)
                    continue
                ghsa_adv = ghsa_to_advisory(item, run_date, kev_by_id)
                for a in apps_by_repo.get(f"{owner}/{slug}", []):
                    key = app_key(a)
                    if (adv_id, key) in ignore:
                        continue
                    if (adv_id, key) in incoming:
                        merge_into(incoming[(adv_id, key)], ghsa_adv,
                                 run_date)
                    else:
                        incoming[(adv_id, key)] = ghsa_adv
            if (idx + 1) % 200 == 0:
                print(f"  ghsa: {idx + 1}/{len(repos)} repos")
        print(f"GHSA checked: {len(repos)} repos, {ghsa_count} advisories")
    elif not token:
        print("GHSA skipped: no GITHUB_TOKEN (populated by the first "
              "scheduled run)")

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
            reopened = any(a["id"] == cid
                           for a in entry.get("archived", []))
            entry.setdefault("open", []).append(dict(adv))
            e = dict(adv)
            e["app_reference"] = key
            if reopened:
                e["reopened"] = True
            new_entries.append(e)

    # KEV post-pass: an open advisory that enters KEV later gets its flag
    # (it is not in today's NVD intake, so the merge above never sees it).
    for key, entry in state["apps"].items():
        for adv in entry.get("open", []):
            if adv["id"] in kev_by_id and not adv.get("kev"):
                adv["kev"] = True
                adv["references"]["kev"] = KEV_CATALOG_URL
                if KEV_CATALOG_URL not in adv["remediation"]["links"]:
                    adv["remediation"]["links"].append(KEV_CATALOG_URL)
                refresh_remediation(adv)
                adv["last_seen"] = run_date
                e = dict(adv)
                e["app_reference"] = key
                updated_entries.append(e)

    # ---- latest_release (token only) + archiving ----
    if token:
        need = [key for key, entry in state["apps"].items()
                if any(a.get("fixed_in") for a in entry.get("open", []))]
        for key in need:
            app = by_key_app.get(key)
            if not app or not app.get("owner") or not app.get("repo_slug"):
                continue
            tag = fetch_latest_release(app["owner"], app["repo_slug"],
                                       app.get("include_prereleases", False),
                                       token)
            if tag:
                for adv in state["apps"][key].get("open", []):
                    adv["latest_release"] = tag
        print(f"latest_release fetched for {len(need)} apps")
    else:
        print("latest_release skipped: no GITHUB_TOKEN (safe fallback: "
              "advisories stay open)")

    archived_entries = []
    for key in removed:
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
            elif adv.get("fixed_in") and adv.get("latest_release"):
                if version_gte(adv["latest_release"],
                               adv["fixed_in"]) is True:
                    reason = "fixed_in_latest"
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

    latest_doc = {
        "schema_version": 1,
        "generated_at": stamp,
        "inventory": {"source": "config/releases.yml", "apps": len(apps)},
        "summary": {"open": total_open, "archived": total_archived,
                    "new_today": len(new_entries),
                    "critical_open": critical_open, "kev_open": kev_open},
        "apps": {k: state["apps"][k] for k in sorted(state["apps"])
                 if state["apps"][k].get("open")
                 or state["apps"][k].get("archived")},
        "removed_apps": {k: state["removed_apps"][k]
                         for k in sorted(state["removed_apps"])},
    }
    run_doc = {
        "schema_version": 1,
        "date": run_date,
        "generated_at": stamp,
        "window": {"start": win_start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                   "end": win_end.strftime("%Y-%m-%dT%H:%M:%SZ")},
        "sources": {
            "nvd_pulled": len(vulns),
            # File name only: never record a local absolute path in a
            # file destined for a public repo.
            "nvd_file": Path(args.from_file).name if args.from_file else None,
            "kev_entries": len(kev_list),
            "osv_queried": osv_queried,
            "osv_records_in_window": osv_in_window,
            "ghsa_checked": ghsa_checked,
            "ghsa_advisories": ghsa_count,
            "ghsa_error": ghsa_error,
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
    prev_run = load_json(sec / "runs" / f"{run_date}.json", None)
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
    prev_review = load_json(sec / "review" / "name-matches.json", None) or {}
    merged_review = {(m.get("cve"), m.get("app_reference"),
                      m.get("reason")): m
                     for m in prev_review.get("matches", [])}
    for r in review.values():
        if r.get("reason") == "blocklist":
            continue
        merged_review.setdefault((r.get("cve"), r.get("app_reference"),
                                  r.get("reason")), r)
    review_doc = {
        "schema_version": 1,
        "generated_at": stamp,
        "date": run_date,
        "matches": sorted(merged_review.values(),
                          key=lambda r: (r["cve"], r["app_reference"],
                                         r["reason"])),
    }

    write_json(sec / "latest.json", latest_doc)
    write_json(sec / "runs" / f"{run_date}.json", run_doc)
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

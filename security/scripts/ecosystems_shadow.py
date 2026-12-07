#!/usr/bin/env python3
"""Compare one ecosyste.ms update window with a read-only HHF run receipt."""
from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from urllib.parse import urlsplit

from cve_feed import app_key, load_inventory
from ecosystems_client import Client, MAX_BYTES, MAX_PAGES, PER_PAGE, Unavailable, decode, utc

ROOT = Path(__file__).resolve().parents[2]
ID = re.compile(r"(?:CVE-[0-9]{4}-[0-9]{4,}|GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}|GO-[0-9]{4}-[0-9]{4,})", re.I)
TOKEN = re.compile(r"[A-Za-z0-9_.-]{1,100}")
HOST_DEPTH = {"github.com": 2, "codeberg.org": 2, "akkoma.dev": 2,
              "gitea.baerentsen.space": 2, "forgejo.isvery.ninja": 2, "lavaforge.org": 2,
              "gitlab.com": 6, "framagit.org": 6}


def repo_id(value):
    if not isinstance(value, str) or len(value) > 640 or any(c.isspace() or ord(c) < 32 for c in value):
        return None
    if "://" not in value:
        pieces = value.split("/")
        value = "https://" + (value if pieces[0] in HOST_DEPTH else "github.com/" + value)
    try:
        u = urlsplit(value)
        if (u.scheme != "https" or u.hostname not in HOST_DEPTH or u.port not in (None, 443)
                or u.username is not None or u.password is not None or u.query or u.fragment):
            return None
    except ValueError:
        return None
    parts = u.path.removeprefix("/").removesuffix("/").removesuffix(".git").split("/")
    if not 2 <= len(parts) <= HOST_DEPTH[u.hostname] or not all(
            TOKEN.fullmatch(p) and p not in (".", "..", "-") for p in parts):
        return None
    return u.hostname + "/" + "/".join(parts).casefold()


def ids(primary, aliases):
    if not isinstance(aliases, list) or len(aliases) > 256:
        raise Unavailable("invalid_identifiers")
    return frozenset(v.upper() for v in [primary, *aliases]
                     if isinstance(v, str) and len(v) <= 64 and ID.fullmatch(v))


def shape(row):
    uuid = row.get("uuid")
    if not isinstance(uuid, str) or not TOKEN.fullmatch(uuid):
        raise Unavailable("invalid_uuid")
    updated = utc(row.get("updated_at"))
    withdrawn = row.get("withdrawn_at")
    if withdrawn is not None:
        utc(withdrawn)
    repos = row.get("affected_repository_urls", [])
    if not isinstance(repos, list) or len(repos) > 256:
        raise Unavailable("invalid_repository_evidence")
    # If explicit affected repos exist, do not assume the advisory's hosting
    # repository is affected. Never read descriptions or follow supplied links.
    matched = frozenset(filter(None, map(repo_id, repos or [row.get("repository_url")])))
    severity = row.get("severity")
    severity = severity.upper() if isinstance(severity, str) else "UNKNOWN"
    return (updated, uuid), (ids(uuid, row.get("identifiers", [])), matched,
                              severity if severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW"} else "UNKNOWN",
                              withdrawn is not None)


def collect(fetch, start, end):
    result, previous, seen = [], None, set()
    for page in range(1, MAX_PAGES + 1):
        rows = fetch(start, page)
        for row in rows:
            order, advisory = shape(row)
            if (previous is not None and order[0] < previous[0]) or order[1] in seen:
                raise Unavailable("unstable_pagination")
            previous = order
            seen.add(order[1])
            if order[0] < start:
                raise Unavailable("window_filter_mismatch")
            if order[0] >= end:
                return result
            result.append((order, advisory))
        if not rows:
            # Require an explicit terminal page rather than assuming the API
            # accepted the requested per_page or that a truncated page is final.
            return result
    raise Unavailable("incomplete_window")


def compare(rows, inventory, events):
    known = defaultdict(set)
    for app in inventory:
        identity = repo_id(app["repo"])
        if identity:
            known[identity].add(app_key(app))
    observed = defaultdict(set)
    for _, (aliases, repositories, _severity, withdrawn) in rows:
        for repo in repositories:
            for key in known.get(repo, ()):
                observed[key].update((i, withdrawn) for i in aliases)
    counts = defaultdict(int)
    legacy = defaultdict(set)
    for action, event in events:
        app = event["app_reference"]
        if action == "archived" and event.get("archive_reason") != "withdrawn":
            continue
        if event.get("source") == "kev":
            counts["direct_kev_events"] += 1
            continue
        aliases = ids(event.get("id"), event.get("aliases", []))
        withdrawn = action == "archived"
        legacy[app].update((i, withdrawn) for i in aliases)
        hit = any((i, withdrawn) in observed[app] for i in aliases)
        counts[f"{action}_{'seen' if hit else 'not_observed'}"] += 1
        if not hit and event.get("severity") in ("HIGH", "CRITICAL"):
            counts["high_critical_not_observed"] += 1
    for _, (aliases, repositories, severity, withdrawn) in rows:
        for app in set().union(*(known[r] for r in repositories)):
            if not aliases:
                counts["matched_repo_without_supported_identifier"] += 1
            elif not any((i, withdrawn) in legacy[app] for i in aliases):
                counts["ecosystems_only_observation"] += 1
                if severity in ("HIGH", "CRITICAL"):
                    counts["ecosystems_only_high_critical"] += 1
    return dict(sorted(counts.items()))


def read_json(path):
    with path.open("rb") as source:
        payload = source.read(6_500_001)
    if len(payload) > 6_500_000:
        raise Unavailable("receipt_too_large")
    doc = json.loads(payload)
    if not isinstance(doc, dict):
        raise Unavailable("invalid_receipt")
    return doc


def receipt_events(path):
    manifest = read_json(path)
    date, window = manifest.get("date"), manifest.get("window")
    if (manifest.get("schema_version") != 1 or not isinstance(date, str)
            or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", date) or not isinstance(window, dict)):
        raise Unavailable("invalid_receipt_window")
    start, end = utc(window.get("start")), utc(window.get("end"))
    if (start.strftime("%Y-%m-%d") != date or start.hour or start.minute
            or start.second or start.microsecond or end - start != timedelta(days=1)
            or end > datetime.now(timezone.utc)):
        raise Unavailable("unclosed_or_invalid_window")
    parts = manifest.get("parts", [])
    if not isinstance(parts, list) or len(parts) > 100:
        raise Unavailable("invalid_receipt_parts")
    totals = {"new": 0, "updated": 0, "archived": 0}
    events = []

    def add(doc):
        for action in totals:
            rows = doc.get(action)
            if not isinstance(rows, list):
                raise Unavailable("invalid_receipt_events")
            for event in rows:
                if not isinstance(event, dict) or not isinstance(event.get("app_reference"), str):
                    raise Unavailable("invalid_receipt_event")
                ids(event.get("id"), event.get("aliases", []))
                events.append((action, event))
            totals[action] += len(rows)
            if len(events) > 50_000:
                raise Unavailable("receipt_event_limit")

    add(manifest)
    if parts and events:
        raise Unavailable("mixed_split_receipt")
    for n, rel in enumerate(parts, 1):
        name = f"{date}-part-{n:03}.json"
        if rel != "runs/" + name:
            raise Unavailable("invalid_receipt_part_path")
        part = read_json(path.parent / name)
        if part.get("schema_version") != 1 or part.get("part") != n or part.get("date") != date:
            raise Unavailable("invalid_receipt_part")
        add(part)
    summary = manifest.get("summary")
    if not isinstance(summary, dict) or any(summary.get(k) != v for k, v in totals.items()):
        raise Unavailable("receipt_counts_mismatch")
    return events, start, end


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, required=True,
                        help="HHF run manifest; split files must be in the same directory")
    parser.add_argument("--releases-file", type=Path, default=ROOT / "config/releases.yml")
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--capture", type=Path, help="offline directory of 1.json, 2.json and so on")
    modes.add_argument("--state-db", type=Path, help="local private state outside the repository")
    args = parser.parse_args(argv)
    try:
        events, start, end = receipt_events(args.receipt)
        inventory = load_inventory(args.releases_file, ROOT)
        lookback = start - timedelta(hours=2)
        if args.capture:
            def fetch(start, page):
                with (args.capture / f"{page}.json").open("rb") as source:
                    return decode(source.read(MAX_BYTES + 1))
        else:
            if args.state_db.resolve().is_relative_to(ROOT.resolve()):
                raise Unavailable("state_must_be_outside_checkout")
            client = Client(args.state_db, contact=os.environ.get("HHF_ECOSYSTEMS_CONTACT"))
            fetch = client.page
        rows = collect(fetch, lookback, end)
        if not args.capture:
            # Repeat the bounded sweep to catch most mutation during offset
            # pagination. Matching sweeps do not prove the upstream index is current.
            if dict(collect(fetch, lookback, end)) != dict(rows):
                raise Unavailable("window_changed_during_scan")
        counts = compare(rows, inventory, events)
        if not args.capture:
            client.remember_completion(end.isoformat())
        print(json.dumps({"mode": "shadow", "status": "observed", "index_freshness": "unverified",
                          "window_end": end.isoformat(), "rows": len(rows), "legacy_events": counts},
                         sort_keys=True))
        return 0
    except Unavailable as exc:
        reason = str(exc)
    except (OSError, ValueError, RecursionError, sqlite3.Error):
        reason = "input_or_state_unavailable"
    print(json.dumps({"mode": "shadow", "status": "unavailable", "reason": reason}, sort_keys=True))
    return 2


if __name__ == "__main__":
    sys.exit(main())

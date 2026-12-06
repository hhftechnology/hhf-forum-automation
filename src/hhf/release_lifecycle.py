"""Authenticated catalogue policy and bounded discovery for hibernating release channels."""
from __future__ import annotations

import sys
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from .discourse import DeadlineReached, DiscourseError, ForumUnavailable
from .sources import releases

POLICY = "/hhf-apps/release-lifecycle/policy.json"
CANDIDATES = "/hhf-apps/release-lifecycle/candidates.json"
MAX_CHANNELS = 10_000
MAX_REPOS_PER_DISCOVERY = 25
DISCOVERY_INTERVAL = timedelta(hours=24)
RETRY_INTERVAL = timedelta(hours=1)
CANDIDATE_BATCH = 50


class PolicyUnavailable(RuntimeError):
    """No valid policy has ever been received and the server is not a legacy 404."""


def channel(entry):
    return entry["repo"].lower(), entry.get("tag_prefix") or ""


def _key(pair):
    # Prefixes can contain arbitrary separators, so use a length-delimited repo identity.
    return f"{len(pair[0])}:{pair[0]}{pair[1]}"


def moment(value):
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed.astimezone(timezone.utc) if parsed.tzinfo else None


def _stamp(value):
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _validate(data, entries, now, *, held_keys=()):
    if not isinstance(data, dict) or type(data.get("version")) is not int or data["version"] != 1:
        raise ValueError("invalid release lifecycle version")
    revision, enforcement, rows = (data.get(key) for key in ("revision", "enforcement", "channels"))
    if (type(revision) is not int or not 0 <= revision < 2**64 or
            type(enforcement) is not bool or not isinstance(rows, list) or len(rows) > MAX_CHANNELS):
        raise ValueError("invalid release lifecycle policy")

    known = {_key(channel(row)) for row in entries} | set(held_keys)
    result = {}
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("invalid release lifecycle channel")
        repo, prefix = row.get("repo"), row.get("tag_prefix")
        if (not releases.valid_repo(repo) or repo != repo.lower() or not isinstance(prefix, str) or
                len(prefix) > 80 or any(ord(c) < 32 for c in prefix) or type(row.get("hibernating")) is not bool):
            raise ValueError("invalid release lifecycle channel")
        pair = (repo, prefix)
        if pair in seen:
            raise ValueError("duplicate release lifecycle channel")
        seen.add(pair)
        key = _key(pair)
        if key not in known:
            # Never publish the private catalogue's unmapped inputs into the automation checkpoint.
            continue
        safe = {"hibernating": row["hibernating"]}
        for name in ("sleep_since", "resume_since"):
            value = row.get(name)
            if value is not None:
                date = moment(value)
                if date is None or date > now:
                    raise ValueError("invalid release lifecycle timestamp")
                safe[name] = _stamp(date)
        result[key] = safe
    return {"revision": revision, "enforcement": enforcement, "channels": result}


def refresh(client, entries, state, *, dry_run=False, now=None):
    """Remember validated policies. Previously held channels need an explicit release."""
    now = now or datetime.now(timezone.utc)
    lifecycle = state.setdefault("release_lifecycle", {})
    previous = lifecycle.get("policy")
    if dry_run or client is None:
        return lifecycle
    old_channels = previous.get("channels", {}) if previous else {}
    held_keys = {name for name, row in old_channels.items() if row["hibernating"]}
    try:
        data = client.request("GET", POLICY, follow_redirects=False)
        policy = _validate(data, entries, now, held_keys=held_keys)
    except (DiscourseError, ValueError) as error:
        if previous is None:
            if isinstance(error, DiscourseError) and error.status == 404:
                return lifecycle  # Older plugin, no policy has ever been accepted.
            raise PolicyUnavailable("Release lifecycle policy unavailable; no release actions ran") from None
        print("warning: release lifecycle policy unavailable; keeping the last accepted policy", file=sys.stderr)
        return lifecycle

    new_channels = policy["channels"]
    known = {_key(channel(row)) for row in entries}
    if policy["enforcement"]:
        for name, row in old_channels.items():
            if row["hibernating"] and name not in new_channels:
                new_channels[name] = row
    floors = lifecycle.setdefault("resume_floors", {})
    for name in known | held_keys:
        old = old_channels.get(name, {})
        row = new_channels.get(name, {})
        was_asleep = bool(previous and previous["enforcement"] and old.get("hibernating"))
        is_asleep = bool(policy["enforcement"] and row.get("hibernating"))
        if is_asleep:
            continue
        # Disable/rollback or a clean resume without a server timestamp: start with a silent floor now.
        explicit = row.get("resume_since")
        floor = explicit if policy["enforcement"] else None
        if was_asleep and (not floor or moment(floor) <= (moment(old.get("sleep_since")) or datetime.min.replace(tzinfo=timezone.utc))):
            floor = _stamp(now)
        if floor and (name not in floors or moment(floor) > moment(floors[name])):
            floors[name] = floor
    lifecycle["policy"] = policy
    return lifecycle


def sleeping(entry, lifecycle):
    policy = lifecycle.get("policy") or {}
    row = policy.get("channels", {}).get(_key(channel(entry)), {})
    return bool(policy.get("enforcement") and row.get("hibernating"))


def resume_floor(entry, lifecycle):
    return moment(lifecycle.get("resume_floors", {}).get(_key(channel(entry))))


def _as_candidate(repo, prefix, row, now):
    # Only the forge's immutable release object and actual publication time are allowed.
    identity = row.get("id")
    tag = row.get("tag")
    date = moment(row.get("verified_published_at"))
    if (type(identity) is not int or not 0 < identity < 2**63 or row.get("prerelease") or row.get("draft") or
            not isinstance(tag, str) or not 1 <= len(tag) <= 255 or not tag.startswith(prefix) or
            any(ord(c) < 32 for c in tag) or date is None or date > now or
            (now.date() - date.date()).days >= 365):
        return None
    return {
        "repo": repo,
        "tag_prefix": prefix,
        "release_id": str(identity),
        "tag": tag,
        "published_at": _stamp(date),
        "url": f"{releases.releases_url(repo)}/tag/{quote(tag, safe='')}",
    }


def discover(entries, lifecycle, client, *, fetch=None, now=None, deadline=None, checkpoint=None,
             interval=DISCOVERY_INTERVAL, limit=MAX_REPOS_PER_DISCOVERY, refresh_policy=None):
    """Send newest verified stable candidate per sleeping channel; delivery cannot publish releases."""
    now = now or datetime.now(timezone.utc)
    fetch = fetch or releases.discovery
    policy = lifecycle.get("policy") or {}
    if not policy.get("enforcement"):
        return
    by_repo = {}
    for entry in entries:
        if sleeping(entry, lifecycle):
            repo, prefix = channel(entry)
            if releases.forge(repo)[0] == "github":  # Requires both a release ID and a trusted publication time.
                by_repo.setdefault(repo, set()).add(prefix)

    cadence = lifecycle.setdefault("discovery", {})
    due = []
    for repo in by_repo:
        previous = cadence.get(repo, {})
        attempt = moment(previous.get("attempt"))
        success = moment(previous.get("success"))
        if (attempt is None or now - attempt >= RETRY_INTERVAL) and (success is None or now - success >= interval):
            due.append((attempt or datetime.min.replace(tzinfo=timezone.utc), repo))
    for _, repo in sorted(due)[:limit]:
        if deadline is not None and time.monotonic() >= deadline:
            break
        progress = cadence.setdefault(repo, {})
        progress["attempt"] = _stamp(now)
        try:
            rows = fetch(repo)
            candidates = []
            for prefix in sorted(by_repo[repo]):
                eligible = [fact for row in rows if (fact := _as_candidate(repo, prefix, row, now))]
                if eligible:
                    candidates.append(max(eligible, key=lambda fact: (moment(fact["published_at"]), int(fact["release_id"]))))
            for offset in range(0, len(candidates), CANDIDATE_BATCH):
                if deadline is not None and time.monotonic() >= deadline:
                    return
                payload = [row for row in candidates[offset:offset + CANDIDATE_BATCH] if sleeping(row, lifecycle)]
                if not payload:
                    continue
                try:
                    _submit(client, policy["revision"], payload)
                except DiscourseError as error:
                    if error.status != 409 or refresh_policy is None:
                        raise
                    refreshed = refresh_policy()
                    fresh = refreshed.get("policy") or {}
                    if fresh.get("revision") == policy["revision"]:
                        raise
                    policy = fresh
                    if checkpoint:
                        checkpoint()  # Persist newly learned holds before retrying.
                    payload = [row for row in payload if sleeping(row, refreshed)]
                    if payload:
                        _submit(client, policy["revision"], payload)
            progress["success"] = _stamp(now)
        except DeadlineReached:
            return  # Keep the attempt checkpoint and leave the remaining budget for polling.
        except DiscourseError as error:
            if isinstance(error, ForumUnavailable) or error.status in {401, 403} or error.status >= 500:
                raise
            print(f"warning: release discovery deferred for {repo}: {type(error).__name__}", file=sys.stderr)
        except releases.ReleaseFetchError as error:
            print(f"warning: release discovery deferred for {repo}: {type(error).__name__}", file=sys.stderr)
        finally:
            if checkpoint:
                checkpoint()


def _submit(client, revision, candidates):
    client.request("POST", CANDIDATES, retry=False, follow_redirects=False, json={
        "version": 1,
        "policy_revision": revision,
        "candidates": candidates,
    })

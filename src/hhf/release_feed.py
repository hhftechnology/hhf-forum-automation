"""Post new releases of watched repos (GitHub, or an allowlisted GitLab or Forgejo host; see
sources/releases.py) as replies in pinned, closed forum topics.

Config: config/releases.yml. State: state/releases.json ({"last": {key: last posted tag}}, see key()).
Auth for the forum comes from DISCOURSE_URL / DISCOURSE_API_KEY (the key's user must be staff/bot:
only staff can reply in closed topics).
"""
from __future__ import annotations

import argparse
from functools import lru_cache
import hashlib
import json
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urljoin, urlparse

import httpx
import yaml

from .discourse import (
    GROUP_MESSAGEABLE_BY_ADMINS,
    DeadlineReached,
    DiscourseClient,
    DiscourseError,
    ForumUnavailable,
)
from . import release_lifecycle
from .sources import releases
from .webhook import DeliveryError, configured, post_webhook

ROOT = Path(__file__).resolve().parents[2]
PARENT_NAME = "Project Releases"
FETCH = 100


MAX_BODY = 20000  # well under Discourse's default max_post_length (32000), so long changelogs never block a repo
MAX_NAME = 120  # upstream release names are untrusted; a heading never needs more
MAX_ICON_BYTES = 5_000_000
ICON_HOSTS = {
    "forum.hhf.technology", "r2.hhf.technology", "raw.githubusercontent.com", "github.com",
    "cdn.jsdelivr.net", "gitlab.com", "media.githubusercontent.com",
}


def load_json(path: Path) -> dict:
    """Missing file = empty state. A corrupt file raises: treating it as empty would silently re-baseline every repo."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"last": {}}


def save_json(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)  # atomic: a crash never leaves truncated JSON


# Character references Discourse's markdown decodes to "@" before it looks for mentions.
AT_ENTITY = re.compile(r"&(?:#0{0,5}64|#[xX]0{0,4}40|commat);")  # markdown-it: at most 7 decimal / 6 hex digits


def _no_mentions(text: str) -> str:
    """GitHub @handles would ping unrelated forum users or groups; a zero-width space stops mention parsing.
    `&#64;alice` and `&commat;alice` cook to "@alice" too, so those are turned into a literal "@" first."""
    # Every "@", whatever follows: "@&#97;lice" also cooks to "@alice".
    return AT_ENTITY.sub("@", text).replace("@", "@​")


def _safe_url(url) -> str:
    """The release link sits inside `](...)`: percent-encode anything that could end it early or start a
    mention after it (a tag may contain `)` or `@`). A tag in the path stays valid when encoded."""
    return re.sub(r"[\s()<>\[\]@\\`]", lambda m: "%{:02X}".format(ord(m.group())), str(url or ""))


def _safe_name(name) -> str:
    """Upstream release names are untrusted: one line, capped, with link and inline-markup characters escaped,
    so a name like `x](u) @group [y` can neither close the heading link early nor ping anyone."""
    name = " ".join(str(name or "").split())
    if len(name) > MAX_NAME:
        name = name[:MAX_NAME].rstrip() + "…"
    return _no_mentions(re.sub(r"([\\`*_\[\]()<>!|~])", r"\\\1", name))


def render(rel: dict) -> str:
    url = _safe_url(rel["url"])
    head = f"## [{rel['repo']} {_safe_name(rel['name'])}]({url})"
    if rel["prerelease"]:
        head += " (pre-release)"
    body = rel.get("body") or "_No release notes._"
    if len(body) > MAX_BODY:
        body = body[:MAX_BODY].rstrip() + f"\n\n…\n\n[Full release notes]({url})"
    return f"{head}\n\n{_no_mentions(body)}"


def key(e: dict) -> str:
    """State key: the repo, or repo#tag_prefix when several entries share a repo."""
    return f"{e['repo']}#{e['tag_prefix']}" if e.get("tag_prefix") else e["repo"]


def _sub(e: dict) -> str:
    return e.get("name") or e["repo"].split("/")[-1]


def _parent(e: dict) -> str:
    return e.get("parent") or PARENT_NAME


# Discourse refuses a title with fewer distinct characters than title_min_entropy (10 by
# default): "Title seems unclear, most of the words contain the same letters over and over?".
# "sonarr/sonarr releases" has 9, so such titles get " on GitHub" (or the repo's own forge).
TITLE_MIN_DISTINCT = 10


def _clear(title: str, repo: str | None = None) -> str:
    if len(set(title.strip())) >= TITLE_MIN_DISTINCT:
        return title
    return f"{title} on {releases.forge_name(repo) if repo and releases.valid_repo(repo) else 'GitHub'}"


def _channel(e: dict) -> str:
    """"<repo>"; a tag_prefix split adds the name ("fosrl/apple iOS") unless it only repeats the repo."""
    split = e.get("tag_prefix") and _sub(e).lower() != e["repo"].split("/")[-1].lower()
    return f"{e['repo']} {_sub(e)}" if split else e["repo"]


def _title(e: dict) -> str:
    return _clear(f"{_channel(e)} releases", e.get("repo"))


def _plain(text: str) -> str:
    """Letters, digits, hyphens and single spaces only: "8mb.local" -> "8mblocal"."""
    return " ".join(re.sub(r"[^A-Za-z0-9 -]", "", str(text)).split()).strip(" -")


def group_handle(reference: str, repo: str, tag_prefix: str | None, taken: dict, max_len: int = 36) -> str:
    """"releases-<app reference>" in lowercase letters, digits and hyphens; mirrors the catalogue
    plugin's ReleaseOnboarding.group_handle. A reference longer than the forum's name limit, or a
    name another channel holds, gets four hex characters of the channel digest instead."""
    channel = (repo.lower(), tag_prefix or "")
    digest = hashlib.sha256(f"{channel[0]}#{channel[1]}".encode()).hexdigest()
    room = min(max(max_len, 15), 60) - len("releases-")
    slug = re.sub(r"[^a-z0-9]+", "-", reference.lower()).strip("-")
    if not slug:
        return "releases-" + digest[:11]
    full = "releases-" + slug
    if len(slug) <= room and taken.get(full, channel) == channel:
        return full
    return "releases-" + slug[: room - 5].rstrip("-") + "-" + digest[:4]


def group_title(e: dict) -> str:
    """The release group's display name: the app's name, never the repo path.

    Channels under a product parent ("Pangolin Releases") carry the product too, so "Newt" reads
    "Pangolin Newt releases" and "Pangolin Node" stays "Pangolin Node releases"."""
    name = _plain(_sub(e)) or _plain(e["repo"].split("/")[-1].replace(".", "-")) or "Project"
    product = _plain(_parent(e))
    if product.casefold().endswith(" releases"):
        product = product[: -len(" releases")].strip()
    if _parent(e) != PARENT_NAME and product and not name.casefold().startswith(product.casefold()):
        name = f"{product} {name}"
    return f"{name} releases"


def _group(e: dict) -> str:
    groups = e.get("groups") or []
    return groups[0] if groups else "releases-" + re.sub(r"[^a-z0-9_-]", "-", str(_sub(e)).lower())[:11].strip("-")


def _channel_key(e: dict) -> tuple[str, str | None]:
    return e["repo"].lower(), e.get("tag_prefix")


def _validation_key(e: dict) -> str:
    return f"{e['repo'].lower()}#{e['tag_prefix']}" if e.get("tag_prefix") else e["repo"].lower()


def validate(entries: list[dict], *, require_icon: bool = True) -> None:
    if not isinstance(entries, list):
        raise ValueError("releases must be a list")
    seen: set[str] = set()
    groups: set[str] = set()
    channel_titles: set[tuple[str, str]] = set()
    category_names: set[tuple[str, str]] = set()
    for e in entries:
        if not isinstance(e, dict):
            raise ValueError("release entries must be objects")
        if not releases.valid_repo(e.get("repo")):
            raise ValueError(f"invalid release repo {e.get('repo')!r}")
        if e.get("name") is not None and (not isinstance(e["name"], str) or not e["name"].strip() or len(e["name"]) > 120):
            raise ValueError(f"invalid name in {key(e)}")
        if e.get("parent") is not None and (not isinstance(e["parent"], str) or not e["parent"].strip() or len(e["parent"]) > 120):
            raise ValueError(f"invalid parent in {key(e)}")
        if e.get("tag_prefix") is not None and (not isinstance(e["tag_prefix"], str) or len(e["tag_prefix"]) > 80):
            raise ValueError(f"invalid tag_prefix in {key(e)}")
        if "include_prereleases" in e and type(e["include_prereleases"]) is not bool:
            raise ValueError(f"include_prereleases must be a boolean in {key(e)}")
        if _validation_key(e) in seen:
            raise ValueError(f"duplicate release entry {key(e)}")
        seen.add(_validation_key(e))
        parent_key = _parent(e).strip().casefold()
        title_key = (parent_key, discussion_title(e).casefold())
        if title_key in channel_titles:
            raise ValueError(f"duplicate release channel title {discussion_title(e)!r} in {_parent(e)}")
        channel_titles.add(title_key)
        category_key = (parent_key, _sub(e).strip().casefold())
        if category_key in category_names:
            raise ValueError(f"duplicate release category {_sub(e)!r} in {_parent(e)}")
        category_names.add(category_key)
        channel_groups = e.get("groups") or [_group(e)]
        if not isinstance(channel_groups, list) or len(channel_groups) > 20:
            raise ValueError(f"invalid groups in {key(e)}")
        for g in channel_groups:
            if not isinstance(g, str) or not re.fullmatch(r"[a-z0-9_-]{1,60}", g):
                raise ValueError(f"invalid group name {g!r} in {key(e)}: use 1-60 chars of [a-z0-9_-]")
            if (not e.get("category_id") or not e.get("topic_id")) and not re.fullmatch(r"releases-[a-z0-9_-]+", g):
                raise ValueError(f"new release group {g!r} in {key(e)} must start with 'releases-' and a slug")
            if g in groups:
                raise ValueError(f"duplicate release group {g}")
            groups.add(g)
        for field in ("category_id", "topic_id", "discussion_topic_id"):
            value = e.get(field)
            if value is not None and (type(value) is not int or value <= 0):
                raise ValueError(f"invalid {field} in {key(e)}")
        if e.get("discussion_topic_id") and e.get("discussion_topic_id") == e.get("topic_id"):
            raise ValueError(f"release and discussion topic_id must differ in {key(e)}")
        if e.get("app_reference") is not None and (
            not isinstance(e["app_reference"], str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{1,63}", e["app_reference"])
        ):
            raise ValueError(f"invalid app_reference in {key(e)}")
        if e.get("icon_app") is not None and (
            not isinstance(e["icon_app"], str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{1,63}", e["icon_app"])
        ):
            raise ValueError(f"invalid icon_app in {key(e)}")
        if e.get("icon_url") is not None:
            if not isinstance(e["icon_url"], str):
                raise ValueError(f"icon_url must use a trusted HTTPS host in {key(e)}")
            _icon_url(e["icon_url"], key(e))
        if require_icon and (not e.get("category_id") or not e.get("topic_id")) and not (
            e.get("app_reference") or e.get("icon_url") or e.get("icon_app")
        ):
            raise ValueError(f"new release channel {key(e)} requires app_reference, icon_app or icon_url")


def _load_channels(path: Path) -> list[dict]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    if not isinstance(document, dict) or not isinstance(document.get("releases"), list):
        raise ValueError("release channel mapping must contain a releases list")
    validate(document["releases"], require_icon=False)
    return document["releases"]


def _configured_icon(entry: dict) -> tuple[str, str | None]:
    if entry.get("icon_url"):
        return "url", entry["icon_url"]
    return "catalogue", entry.get("app_reference") or entry.get("icon_app")


def _merge_channels(entries: list[dict], channels: list[dict]) -> None:
    by_key = {_channel_key(e): e for e in channels}
    for entry in entries:
        mapped = by_key.get(_channel_key(entry))
        if mapped:
            fields = ["category_id", "topic_id", "discussion_topic_id", "activated_at"]
            # A corrected config must be eligible immediately, but existing resources
            # still belong to the channel regardless of which icon it now requests.
            if _configured_icon(entry) == _configured_icon(mapped):
                fields.extend(("provisioning_error", "provisioning_retry"))
            for field in fields:
                if not entry.get(field) and mapped.get(field):
                    entry[field] = mapped[field]
            if not entry.get("groups") and mapped.get("groups"):
                entry["groups"] = mapped["groups"]


def _save_channels(path: Path, entries: list[dict], *, complete_only: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    for e in entries:
        if complete_only and not (e.get("category_id") and e.get("topic_id")):
            continue
        row = {k: e[k] for k in ("repo", "category_id", "topic_id", "name", "parent", "tag_prefix", "discussion_topic_id") if k in e}
        row["groups"] = e.get("groups") or [_group(e)]
        rows.append(row)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps({"releases": rows}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _rows(entry: dict, fetch) -> list[dict]:
    """Non-draft releases (newest first), pre-releases only when the entry opts in; tag_prefix narrows by tag."""
    prefix = entry.get("tag_prefix") or ""
    return [r for r in fetch(entry["repo"], per_page=FETCH)
            if r["tag"] and r["tag"].startswith(prefix) and (entry.get("include_prereleases") or not r["prerelease"])]


def moment(value) -> datetime | None:
    """An ISO 8601 time as an aware datetime ("Z", offsets and fractions alike), None if unreadable.
    Comparing strings would order "…:00Z" after "…:00.15+00:00" within the same second."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _parked(record, now=None) -> bool:
    when = moment(record.get("retry_after")) if isinstance(record, dict) else None
    return bool(when and when > (now or datetime.now(timezone.utc)))


def _park(record, reason: str) -> dict:
    record = record if isinstance(record, dict) else {}
    failures = min(int(record.get("failures") or 0) + 1, 6)
    delay = timedelta(hours=min(24, 2 ** (failures + 1)))
    return {"reason": reason, "failures": failures,
            "retry_after": (datetime.now(timezone.utc) + delay).isoformat()}


def seed_baselines(entries: list[dict], state: dict, *, fetch=None, cutoff=None) -> None:
    """Capture existing release identities before exposing a new subscription surface.

    For an already-exposed legacy activation, accept only verified publication evidence
    and leave later releases unseen so normal polling can deliver them.
    """
    fetch = fetch or releases.latest
    for e in entries:
        k = key(e)
        if releases.forge(e["repo"])[0] == "github" or k in state.get("tracking", {}) or k in state["last"]:
            continue
        try:
            rows = _rows(e, fetch)
        except releases.ReleaseFetchError as exc:
            print(f"warning: no activation baseline for {k}: {exc}", file=sys.stderr)
            continue
        if cutoff is not None:
            timestamps = [moment(row.get("verified_published_at")) for row in rows]
            if any(stamp is None for stamp in timestamps):
                print(f"warning: ambiguous publication dates for activation {k}", file=sys.stderr)
                continue
            rows = [row for row, stamp in zip(rows, timestamps) if stamp <= cutoff]
        state.setdefault("tracking", {})[k] = {"seen": [str(row.get("id", row["tag"])) for row in rows]}
        if rows:
            state["last"][k] = rows[0]["tag"]
        print(f"activation baseline {k}: {len(rows)} releases (not posted)")


def new_releases(rows: list[dict], last: str) -> list[dict]:
    """Releases newer than ``last``, oldest first."""
    tags = [r["tag"] for r in rows]
    if last not in tags:
        raise ValueError(f"release checkpoint {last!r} is missing; repair required")
    rows = rows[:tags.index(last)]
    return rows[::-1]


def post_url(result: dict) -> str:
    base = os.environ.get("DISCOURSE_URL", "").rstrip("/")
    return f"{base}/t/{result['topic_slug']}/{result['topic_id']}/{result['post_number']}"


def notify(repo: str, tag: str, groups: list[str], result: dict) -> None:
    """Tell the workflow to DM the groups. A failure only warns: the post exists and state advances."""
    try:
        post_webhook({"kind": "release", "repo": repo, "tag": tag, "url": post_url(result), "groups": groups})
    except Exception as exc:  # never print exc for non-DeliveryError: it could carry the URL
        detail = exc if isinstance(exc, DeliveryError) else type(exc).__name__
        print(f"warning: notify failed for {repo} {tag}: {detail}", file=sys.stderr)


# Repositories in a row whose forum calls time out before polling stops for this run.
FORUM_DOWN_AFTER = 3


def run(entries: list[dict], state: dict, client, *, dry_run: bool, fetch=None, checkpoint=None,
        budget: float = 600, lifecycle=None) -> int:
    """Post new releases, updating ``state`` in place. Returns the number of posts (planned if dry)."""
    fetch = fetch or releases.latest
    lifecycle = lifecycle or {}

    @lru_cache(maxsize=24)
    def repo_rows(repo, per_page):
        return fetch(repo, per_page=per_page)

    def canonical_fetch(repo, *, per_page):
        return repo_rows(repo.lower(), per_page)

    can_notify = configured("release")
    if not can_notify and any(e.get("groups") for e in entries):
        print("WORKFLOW_WEBHOOK_URL_RELEASE / WORKFLOW_WEBHOOK_TOKEN not set: no DMs will be sent")
    n = 0
    failed: list[str] = []
    cursor = state.get("polling", {}).get("next")
    start = next((i for i, entry in enumerate(entries) if key(entry) == cursor), 0)
    deadline = time.monotonic() + budget
    deferred = False
    silent = 0  # repositories in a row whose forum calls got no answer
    # The budget is checked between repositories and before each post; the client's own deadline
    # stops 429 retries from sleeping past it.
    for e in entries[start:]:
        repo = key(e)
        state["polling"] = {"next": repo, "pending": True}
        if time.monotonic() >= deadline:
            deferred = True
            print(f"polling deferred at {repo}; continuing next scheduled run")
            break
        if release_lifecycle.sleeping(e, lifecycle):
            continue
        if not e.get("topic_id"):
            print(f"skip {repo}: no topic_id (run --bootstrap)")
            continue
        last = state["last"].get(repo)
        problems = state.get("poll_failures", {})
        if _parked(problems.get(repo)):
            continue
        try:
            rows = _rows(e, canonical_fetch)
            floor = release_lifecycle.resume_floor(e, lifecycle)
            if floor is not None:
                floor = max(floor, moment(e.get("activated_at")) or floor)
            forge = releases.forge(e["repo"])[0] if floor is not None else None
            if forge == "github":
                published = lambda row: moment(row.get("published_at"))
            else:
                published = lambda row: moment(row.get("verified_published_at"))
            if problems.pop(repo, None) and not problems:
                state.pop("poll_failures", None)
            tracking = state.setdefault("tracking", {}).get(repo)
            identity = lambda row: str(row.get("id", row["tag"]))
            if tracking is None:
                if last is None:
                    activation = moment(e.get("activated_at"))
                    baseline = [] if floor is not None else [
                        row for row in rows if not activation or not moment(row.get("published_at"))
                        or moment(row["published_at"]) <= activation
                    ]
                    tracking = state["tracking"][repo] = {"seen": [identity(row) for row in baseline]}
                    if baseline:
                        print(f"baseline {repo}: {baseline[0]['tag']} (not posted)")
                        state["last"][repo] = baseline[0]["tag"]
                    if checkpoint and not dry_run:
                        checkpoint()
                else:
                    # Resume uses publication time, not a tag that may have aged out of the provider window.
                    pending = new_releases(rows, last) if floor is None else rows
                    pending_ids = {identity(row) for row in pending}
                    tracking = state["tracking"][repo] = {"seen": [identity(row) for row in rows if identity(row) not in pending_ids]}
            seen = set(tracking["seen"])
            if floor is not None:
                # The first successful fetch baselines ambiguous existing identities. On later
                # polls a new identity without a reliable date must not be suppressed forever.
                snapshot_needed = tracking.get("resume_snapshot_for") != floor.isoformat()
                baseline_ids = []
                for row in rows:
                    if identity(row) not in seen:
                        timestamp = published(row)
                        if (snapshot_needed if timestamp is None else timestamp <= floor):
                            baseline_ids.append(identity(row))
                if baseline_ids or snapshot_needed:
                    tracking["resume_snapshot_for"] = floor.isoformat()
                    tracking["seen"].extend(baseline_ids)
                    seen.update(baseline_ids)
                    if checkpoint and not dry_run:
                        checkpoint()
            pending = [row for row in rows if identity(row) not in seen]
            pending.reverse()
            if pending and all(moment(row.get("published_at")) for row in pending):
                pending.sort(key=lambda row: (moment(row["published_at"]) or _EPOCH, identity(row)))
            existing = client.release_urls(e["topic_id"]) if pending and not dry_run and hasattr(client, "release_urls") else set()
        except releases.ReleaseRateLimit:
            deferred = True
            print(f"{releases.forge_name(e['repo'])} rate limit at {repo}; continuing next scheduled run")
            break
        except DeadlineReached:
            deferred = True  # the cursor stays on this repository
            print(f"polling deferred inside {repo} (forum rate limit at the deadline); continuing next scheduled run")
            break
        except ForumUnavailable as exc:
            # Retried already; skip this repository (its releases stay unseen, so a later run posts
            # them). Several in a row means the forum is down: stop and resume here next run.
            print(f"error: {repo}: {exc}", file=sys.stderr)
            failed.append(repo)
            silent += 1
            if silent >= FORUM_DOWN_AFTER:
                deferred = True
                print(f"polling deferred at {repo}: the forum did not answer for {silent} repositories in a row")
                break
            continue
        except releases.ReleaseChannelUnavailable as exc:
            state.setdefault("poll_failures", {})[repo] = _park(problems.get(repo), exc.reason)
            print(f"warning: parked release polling for {repo}: {exc.reason}", file=sys.stderr)
            continue
        except DiscourseError as exc:
            if exc.status in {401, 403}:
                raise
            if exc.status == 429:
                deferred = True
                print(f"polling deferred at {repo} (forum rate limit); continuing next run")
                break
            print(f"error: {repo}: {_describe(exc)}", file=sys.stderr)
            failed.append(repo)
            continue
        except (releases.ReleaseFetchError, ValueError, RuntimeError) as exc:
            print(f"error: {repo}: {exc}", file=sys.stderr)
            failed.append(repo)
            continue
        answered = True  # False once a post in this repository gets no answer from the forum
        groups = e.get("groups") or []
        for rel in pending:
            if not dry_run and time.monotonic() >= deadline:
                # posts are checkpointed one by one, so the next run resumes this repo where it stopped
                deferred = True
                print(f"polling deferred inside {repo}; continuing next scheduled run")
                break
            print(f"post {repo} {rel['tag']} -> topic {e['topic_id']}")
            n += 1
            if dry_run and groups:
                print(f"  would DM groups: {', '.join(groups)}")
            if not dry_run:
                try:
                    posted = rel["url"] in existing or _safe_url(rel["url"]) in existing  # posts cook the encoded URL
                    result = None if posted else client.create_post(e["topic_id"], render(rel))
                except DeadlineReached:
                    deferred = True  # this release is not checkpointed, so the next run posts it
                    print(f"polling deferred inside {repo} (forum rate limit at the deadline); continuing next scheduled run")
                    break
                except Exception as exc:  # stop this repo (keeps release order), go on with the others
                    if isinstance(exc, DiscourseError) and exc.status in {401, 403}:
                        raise
                    if isinstance(exc, DiscourseError) and exc.status == 429:
                        deferred = True
                        print(f"polling deferred inside {repo} (forum rate limit); continuing next run")
                        break
                    print(f"error: posting {repo} {rel['tag']} failed: {type(exc).__name__}: {exc}", file=sys.stderr)
                    failed.append(repo)
                    answered = not isinstance(exc, ForumUnavailable)
                    break
                state["last"][repo] = rel["tag"]  # per post, so a mid-run failure never re-posts
                tracking["seen"].append(identity(rel))
                if checkpoint:
                    checkpoint()
                if result and groups and can_notify:
                    notify(e["repo"], rel["tag"], groups, result)
        if pending and not dry_run and not deferred:
            silent = 0 if answered else silent + 1
            if silent >= FORUM_DOWN_AFTER:
                deferred = True  # the cursor stays here, and the unposted release is not checkpointed
                print(f"polling deferred at {repo}: the forum did not answer for {silent} repositories in a row")
        if deferred:
            break
    if not deferred:
        state["polling"] = {"pending": False}
    if checkpoint and not dry_run:
        checkpoint()
    if failed:  # after all repos, so the job still fails visibly; main() saves state first
        raise RuntimeError(f"posting failed for: {', '.join(failed)}")
    return n


def topic_text(repo: str, groups: list[str]) -> str:
    text = f"New releases of [{repo}]({releases.releases_url(repo)}) are posted here automatically."
    if groups:
        links = " or ".join(f"[@{g}](/g/{g})" for g in groups)
        text += f"\n\nJoin {links} to get a DM and a bell for every release."
    return text


def discussion_text(repo: str, groups: list[str]) -> str:
    text = f"Discuss [{repo}]({releases.web_url(repo)}) and share how you use it."
    if groups:
        text += f"\n\nJoin [@{groups[0]}](/g/{groups[0]}) for release notifications."
    return text


def discussion_title(entry: dict) -> str:
    return _clear(f"{_channel(entry)} discussion", entry.get("repo"))


def _icon_url(url: str, entry_key: str) -> str:
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid icon URL in {entry_key}") from exc
    if (parsed.scheme != "https" or parsed.hostname not in ICON_HOSTS or port not in (None, 443)
            or parsed.username or parsed.password or parsed.fragment):
        raise ValueError(f"icon URL must use a trusted HTTPS host in {entry_key}")
    return url


def _forum_referer(client) -> dict:
    """The forum's origin as Referer for a catalogue icon. Signed icon URLs on r2-gate are only
    served to the forum (Sec-Fetch-Site same-site, or a forum Referer when that header is absent),
    so a script fetch with neither header gets a 403. The feed is the forum's own service."""
    parsed = urlparse(getattr(client, "base_url", "") or "")
    if parsed.scheme != "https" or not parsed.hostname:
        return {}
    return {"Referer": f"https://{parsed.netloc}/"}


class IconUnavailable(ValueError):
    """A per-channel icon problem; safe to retry later without blocking other channels."""

    def __init__(self, reason: str, description: str | None = None) -> None:
        super().__init__(description or reason)
        self.reason = reason


def _icon_redirect(source: str, location: str | None, entry_key: str) -> str | None:
    if not location:
        return None
    try:
        target = _icon_url(urljoin(source, location), entry_key)
        origin, destination = urlparse(source).hostname, urlparse(target).hostname
    except ValueError:
        return None
    if destination == origin or (origin == "github.com" and destination in {
        "raw.githubusercontent.com", "media.githubusercontent.com",
    }):
        return target
    return None


def _icon_bytes(entry: dict, client) -> tuple[str, bytes] | None:
    headers: dict = {}
    if entry.get("icon_url"):
        url = entry["icon_url"]
    elif entry.get("app_reference") or entry.get("icon_app"):
        reference = entry.get("app_reference") or entry["icon_app"]
        icon_url = client.get_app_icon(reference)
        if not icon_url:
            raise IconUnavailable("approved_icon_missing")
        url = icon_url
        headers = _forum_referer(client)
    else:
        return None
    try:
        _icon_url(url, key(entry))
    except ValueError as exc:
        raise IconUnavailable("icon_origin_invalid") from exc
    for hop in range(3):
        with httpx.stream("GET", url, headers=headers, timeout=15, follow_redirects=False) as response:
            if response.status_code in {301, 302, 303, 307, 308}:
                next_url = _icon_redirect(url, response.headers.get("location"), key(entry))
                if next_url is None or hop == 2:
                    raise IconUnavailable("icon_redirect_blocked")
                if urlparse(next_url).hostname != urlparse(url).hostname:
                    headers = {}  # no forum Referer or credentials on a cross-host public CDN hop
                url = next_url
                continue
            if response.status_code in {400, 403, 404, 410, 422}:
                raise IconUnavailable(f"icon_http_{response.status_code}")
            response.raise_for_status()
            length = response.headers.get("content-length")
            if length and int(length) > MAX_ICON_BYTES:
                raise IconUnavailable("icon_too_large", f"icon exceeds {MAX_ICON_BYTES} bytes")
            content_type = response.headers.get("content-type", "").split(";")[0]
            extensions = {"image/png": "png", "image/jpeg": "jpg", "image/webp": "webp", "image/gif": "gif"}
            if content_type not in extensions:
                raise IconUnavailable("icon_invalid_type")
            data = bytearray()
            for chunk in response.iter_bytes():
                if len(data) + len(chunk) > MAX_ICON_BYTES:
                    raise IconUnavailable("icon_too_large", f"icon exceeds {MAX_ICON_BYTES} bytes")
                data.extend(chunk)
            return f"{_group(entry)}.{extensions[content_type]}", bytes(data)


# The job times out after 15 minutes and a timed-out job commits no state, so provisioning, group
# repair and polling share this budget. It leaves room for setup, the commit, and the channel or
# repository in flight when the deadline passes (deadlines are checked between them).
JOB_BUDGET = 720
# Provisioning's share when the same run also polls, and the point by which group repair stops;
# the poll gets whatever is left.
PROVISION_SHARE = 360
REPAIR_UNTIL = 480
ACTIVATION_SHARE = 90
ACTIVATION_RETRY = timedelta(minutes=15)


def _has_checkpoint(entry, state):
    k = key(entry)
    return k in state.get("tracking", {}) or k in state["last"]


def _has_release_group(entry, get_group, deadline):
    for name in entry.get("groups") or [_group(entry)]:
        if time.monotonic() >= deadline:
            raise DeadlineReached(0, "GET", f"/groups/{name}.json", "activation budget exhausted")
        # A group can have been joinable earlier even if it is private now.
        if get_group(name) is not None:
            return True
    return False


def _initialize_pending(entries, state, *, deadline, limit, get_group, save_state, save_progress):
    """Save new baselines for the next run, or recover an already-exposed legacy track."""
    # Stable key order keeps rotation fair even if the config is reordered or the cursor's track is removed.
    ordered = sorted(entries, key=key)
    cursor = state.get("activation_cursor")
    start = next((i for i, entry in enumerate(ordered) if key(entry) > cursor), 0) if isinstance(cursor, str) else 0
    attempts = 0
    for entry in ordered[start:] + ordered[:start]:
        has_topic = bool(entry.get("topic_id"))
        # A public group is created before the category and topic. A saved category is already evidence
        # of possible exposure; configured group names alone are not.
        exposed = has_topic or bool(entry.get("category_id") or entry.get("discussion_topic_id"))
        if not _has_checkpoint(entry, state):
            if time.monotonic() >= deadline or attempts >= limit:
                break
            if _parked({"retry_after": entry.get("activation_retry_after")}):
                continue
            if not exposed and entry.get("activation_error") == "activation_history_ambiguous":
                continue  # A deleted group does not make its history safe to baseline.
            cutoff = moment(entry.get("activated_at"))
            forge = releases.forge(entry["repo"])[0]
            needs_review = exposed and (not has_topic or forge != "gitlab" or cutoff is None)
            if not needs_review:
                attempts += 1
                try:
                    needs_review = not exposed and _has_release_group(entry, get_group, deadline)
                except DiscourseError as exc:
                    if exc.status in {401, 403}:
                        raise
                    # Unknown is not absence. Use the normal retry path without fetching a baseline.
                    print(f"warning: group lookup deferred for {key(entry)} (HTTP {exc.status})", file=sys.stderr)
                else:
                    if not needs_review and time.monotonic() < deadline:
                        seed_baselines([entry], state, cutoff=cutoff if exposed else None,
                                       fetch=lambda repo, per_page: releases.latest(
                                           repo, per_page=per_page, deadline=deadline,
                                           **({"evidence": True} if exposed else {})))
                state["activation_cursor"] = key(entry)
                save_state()
            if needs_review:
                # No reliable way to tell old tags from releases published after exposure.
                if entry.get("activation_error") != "activation_history_ambiguous":
                    entry["activation_error"] = "activation_history_ambiguous"
                    save_progress()
                    print(f"warning: activation history requires review for {key(entry)}", file=sys.stderr)
                continue
            if not _has_checkpoint(entry, state):
                entry["activation_retry_after"] = (datetime.now(timezone.utc) + ACTIVATION_RETRY).isoformat()
                save_progress()
                continue
        entry.pop("activation_pending", None)
        entry.pop("activation_retry_after", None)
        entry.pop("activation_error", None)
        # Bootstrap saves the release topic before discussion and Watching are ready.
        if has_topic and moment(entry.get("activated_at")) is not None:
            entry.pop("provisioning", None)
        # A fresh track stays in provisioning and cannot expose forum resources until
        # another run loads this checkpoint from the previous run's committed state.
        save_progress()


class ProvisioningFailed(RuntimeError):
    def __init__(self, channels: list[str], *, deferred: bool = False) -> None:
        super().__init__(f"release provisioning failed for: {', '.join(channels)}")
        self.deferred = deferred


def bootstrap(entries: list[dict], client, *, dry_run: bool, limit: int = 50, progress=None,
              budget: float = 600) -> bool | None:
    """Idempotently provision incomplete channels and print IDs for review.

    New release categories are muted by default; joining a channel group turns on Watching.
    In dry-run, ``client`` is not used (may be None).
    """
    now = datetime.now(timezone.utc)
    entries = [e for e in entries if not e.get("activation_pending") and (
                   e.get("provisioning_error") == "icon_redirect_blocked" or
                   not _parked(e.get("provisioning_retry"), now)
               ) and
               not (e.get("category_id") and e.get("topic_id") and not e.get("provisioning"))][:limit]
    deadline = time.monotonic() + budget
    # The client also bounds its retry waits; the phase boundary here is between channels.
    if not entries:
        return
    if dry_run:
        for e in entries:
            name, pn = _sub(e), _parent(e)
            groups = e.get("groups") or [_group(e)]
            if e.get("category_id") and e.get("topic_id"):
                continue
            print(f"would ensure category {pn} (everyone read-only, staff create)")
            print(f"would ensure {pn}/{name} + closed pinned topic '{_title(e)}'")
            for g in groups:
                print(f"would ensure public group '{g}' ({group_title(e)}) and set it to Watching on {pn}/{name}")
            print(f"would create discussion topic in {pn}/{name}")
        print("would mute newly created categories by default")
        return
    cats = client.list_categories()
    existing_groups: dict[str, dict | None] = {}
    icons: dict[str, tuple[str, bytes] | None] = {}
    parents: dict[str, dict | None] = {
        pn: next((c for c in cats if c["name"] == pn and not c.get("parent_category_id")), None)
        for pn in dict.fromkeys(_parent(e) for e in entries)}
    watch: list[tuple[str, int]] = []
    failed = []
    deferred = False
    for e in entries:
        repo, name, pn = e["repo"], _sub(e), _parent(e)
        if time.monotonic() >= deadline:
            deferred = True
            print(f"provisioning deferred at {key(e)}; continuing next run")
            break
        try:
            e["provisioning"] = True
            groups = e.get("groups") or [_group(e)]
            title = _title(e)
            # Create groups first so the category can grant them create_post on creation.
            for g in groups:
                if g not in existing_groups:
                    existing_groups[g] = client.get_group(g)
                if not existing_groups[g] and key(e) not in icons:
                    try:
                        icons[key(e)] = _icon_bytes(e, client)
                    except IconUnavailable as exc:
                        if exc.reason != "icon_redirect_blocked":
                            raise
                        # Do not follow the redirect. Flair is optional and group repair
                        # can add it later when a trusted icon becomes available.
                        icons[key(e)] = None
                        print(f"warning: provisioning {key(e)} without flair: {exc.reason}", file=sys.stderr)
                if not existing_groups[g]:
                    icon = icons.get(key(e))
                    upload_id = client.upload_file(icon[0], icon[1], upload_type="group_flair")["id"] if icon else None
                    existing_groups[g] = client.ensure_group(g, group_title(e), flair_upload_id=upload_id)
            new_channel = not e.get("topic_id")
            unmapped_channel = not e.get("category_id") and new_channel
            parent = parents[pn]
            cat_id = e.get("category_id") or next(
                (c["id"] for c in cats if c["name"] == name and parent and c.get("parent_category_id") == parent["id"]), None)
            if not cat_id:
                if not parent:
                    parent = parents[pn] = client.create_category(pn)
                    cats.append(parent)
                try:
                    category = client.create_category(name, parent_category_id=parent["id"], create_post_groups=groups)
                except DiscourseError as exc:
                    # A run that timed out may have created it without recording it, and
                    # list_categories misses subcategories once a parent has hundreds of them.
                    category = exc.status == 422 and client.find_category(name, parent["id"])
                    if not category:
                        raise
                cat_id = category["id"]
                cats.append(category)
            e["category_id"] = cat_id
            if progress:
                progress()
            # Reapply after a partial create: this additive setting merge is idempotent.
            if unmapped_channel or e.get("provisioning"):
                client.mute_categories_by_default([parent["id"], cat_id])
            topic_id = e.get("topic_id") or client.find_topic_by_title(cat_id, title)
            if not topic_id:
                topic_id = client.create_topic(
                    title=title, category=cat_id, raw=topic_text(repo, groups))["topic_id"]
            if not e.get("topic_id"):
                client.set_topic_status(topic_id, "pinned", True)
                client.set_topic_status(topic_id, "closed", True)
            e["category_id"], e["topic_id"], e["groups"] = cat_id, topic_id, groups
            if progress:
                progress()
            # Newly provisioned channels get a separate open discussion topic; legacy channels stay as-is.
            if (new_channel or e.get("provisioning")) and not e.get("discussion_topic_id"):
                title = discussion_title(e)
                e["discussion_topic_id"] = client.find_topic_by_title(cat_id, title) or client.create_topic(
                    title=title, category=cat_id, raw=discussion_text(repo, groups))["topic_id"]
            for g in groups:
                client.watch_category_for_group(g, cat_id)
            e.pop("provisioning_error", None)
            e.pop("provisioning_retry", None)
            e.pop("provisioning", None)
            e.setdefault("activated_at", datetime.now(timezone.utc).isoformat())
            if progress:
                progress()
            print(f"{key(e)}: category_id: {cat_id}  topic_id: {topic_id}")
        except IconUnavailable as exc:
            e["provisioning"] = True
            e["provisioning_error"] = exc.reason
            e["provisioning_retry"] = _park(e.get("provisioning_retry"), exc.reason)
            if progress:
                progress()
            print(f"warning: parked provisioning {key(e)}: {exc}", file=sys.stderr)
        except DiscourseError as exc:
            e["provisioning"] = True
            if isinstance(exc, DeadlineReached) or exc.status == 429:
                if progress:
                    progress()
                print(f"provisioning deferred at {key(e)}; continuing next run")
                if failed:
                    raise ProvisioningFailed(failed, deferred=True) from exc
                return True
            if exc.status in {401, 403}:
                raise  # systemic authentication/configuration failure
            if exc.status == 422:
                e["provisioning_error"] = "forum_validation"
                e["provisioning_retry"] = _park(e.get("provisioning_retry"), "forum_validation")
                if progress:
                    progress()
                print(f"warning: parked provisioning {key(e)}: forum_validation", file=sys.stderr)
                continue
            e["provisioning_error"] = type(exc).__name__
            failed.append(key(e))
            if progress:
                progress()
            print(f"error: provisioning {key(e)}: {_describe(exc)}", file=sys.stderr)
        except Exception as exc:
            e["provisioning"] = True
            e["provisioning_error"] = type(exc).__name__
            failed.append(key(e))
            if progress:
                progress()
            print(f"error: provisioning {key(e)}: {_describe(exc)}", file=sys.stderr)
    if failed:
        raise ProvisioningFailed(failed, deferred=deferred)
    return True if deferred else None


GROUP_REPAIR_PAGES = 3


def repair_groups(entries: list[dict], client, *, dry_run: bool, deadline: float | None = None,
                  pagination: dict | None = None) -> list[str]:
    """Give every provisioned release group its app name, admin messaging (for the release DM) and,
    when it has none, its app icon.

    Groups made before the naming fix were titled "<owner/repo> releases" and the oldest ones have no
    flair. This lists the groups once (a few paged requests) and only writes the ones that differ, so it
    is cheap enough to run on every full release run. Returns the groups it could not repair."""
    if pagination is None or not hasattr(client, "release_group_page"):
        groups = {g["name"]: g for g in client.list_groups("releases-", deadline=deadline)}
        return _repair_group_rows(entries, client, groups, dry_run=dry_run, deadline=deadline)

    failed = []
    # Keep rate-limit sleep within the repair allocation, not the whole job's deadline.
    old_deadline = client.deadline
    if deadline is not None:
        client.deadline = min(old_deadline or deadline, deadline)
    try:
        for _ in range(GROUP_REPAIR_PAGES):
            if deadline is not None and time.monotonic() >= deadline:
                break
            page = pagination.get("next_page", 0)
            try:
                rows = client.release_group_page(page)
            except DiscourseError as exc:
                if isinstance(exc, DeadlineReached) or exc.status == 429:
                    raise DeadlineReached(exc.status, "GET", "/groups.json", "group repair throttled") from None
                raise
            groups = {g["name"]: g for g in rows if g.get("name", "").startswith("releases-")}
            names = sorted(g["name"] for g in rows if g.get("name"))
            page_id = hashlib.sha256("\0".join(names).encode()).hexdigest()
            if not names or page_id == pagination.get("page_id"):
                pagination.clear()  # done or origin repeated its last page
                break
            failed.extend(_repair_group_rows(entries, client, groups, dry_run=dry_run, deadline=deadline))
            if deadline is not None and time.monotonic() >= deadline:
                break  # replay this page next run; already-applied repairs are idempotent
            pagination.update({"next_page": page + 1, "page_id": page_id})
    finally:
        client.deadline = old_deadline
    return failed


def _repair_group_rows(entries: list[dict], client, groups: dict, *, dry_run: bool,
                       deadline: float | None = None) -> list[str]:
    failed = []
    icons: dict[str, tuple[str, bytes] | None] = {}
    for e in entries:
        if deadline is not None and time.monotonic() >= deadline:
            print("group repair deferred; continuing next full run")
            break
        if e.get("provisioning") or not e.get("topic_id"):
            continue
        for g in e.get("groups") or [_group(e)]:
            group = groups.get(g)
            if not group:
                continue
            changes: dict = {}
            if group.get("full_name") != group_title(e):
                changes["full_name"] = group_title(e)
            if group.get("messageable_level") == 0:
                changes["messageable_level"] = GROUP_MESSAGEABLE_BY_ADMINS  # "nobody" blocks the release DM
            needs_icon = not group.get("flair_url") and (e.get("icon_url") or e.get("app_reference") or e.get("icon_app"))
            if not changes and not needs_icon:
                continue
            if dry_run:
                print(f"would repair group {g}: {changes or ''}{' + icon' if needs_icon else ''}")
                continue
            try:
                if needs_icon:
                    try:
                        if key(e) not in icons:
                            icons[key(e)] = _icon_bytes(e, client)
                        icon = icons[key(e)]
                        if icon:
                            changes["flair_upload_id"] = client.upload_file(icon[0], icon[1], upload_type="group_flair")["id"]
                    except Exception as exc:  # the name and messaging fixes still go through
                        if isinstance(exc, DiscourseError) and (
                            isinstance(exc, (DeadlineReached, ForumUnavailable)) or
                            exc.status in {401, 403, 429} or exc.status >= 500
                        ):
                            raise  # keep the page checkpoint and expose systemic failures
                        failed.append(g)
                        print(f"error: icon for group {g}: {_describe(exc)}", file=sys.stderr)
                if changes:
                    client.update_group(group["id"], **changes)
                    print(f"repaired group {g}: {', '.join(changes)}")
            except DiscourseError as exc:
                if isinstance(exc, DeadlineReached) or exc.status == 429:
                    raise DeadlineReached(exc.status, exc.method, exc.path, "group repair throttled") from None
                if exc.status in {401, 403} or exc.status >= 500 or isinstance(exc, ForumUnavailable):
                    raise
                if g not in failed:
                    failed.append(g)
                print(f"error: repairing group {g}: {_describe(exc)}", file=sys.stderr)
            except Exception as exc:  # one bad group must not stop the other repairs
                if g not in failed:
                    failed.append(g)
                print(f"error: repairing group {g}: {_describe(exc)}", file=sys.stderr)
    return failed


def _describe(exc: Exception) -> str:
    """Class, HTTP status, request line and Discourse's validation message, for the run log."""
    response = getattr(exc, "response", None) if isinstance(exc, httpx.HTTPStatusError) else None
    status = (getattr(exc, "status", None) or getattr(exc, "status_code", None)
              or getattr(response, "status_code", None))
    text = f"{type(exc).__name__} {status}" if status else type(exc).__name__
    if getattr(exc, "path", None):
        text += f" on {exc.method} {exc.path}"
    elif response is not None:
        text += f" on {exc.request.method} {exc.request.url.host}"
    if getattr(exc, "errors", None):
        text += f": {exc.errors}"
    return text


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Post new upstream releases to the forum")
    ap.add_argument("--dry-run", action="store_true", help="print planned actions, write nothing")
    ap.add_argument("--bootstrap", action="store_true", help="provision missing channels and exit")
    ap.add_argument("--validate-only", action="store_true", help="validate config and saved mapping without credentials")
    ap.add_argument("--config", type=Path, default=ROOT / "config" / "releases.yml")
    ap.add_argument("--state", type=Path, default=ROOT / "state" / "releases.json")
    ap.add_argument("--channels", type=Path, default=ROOT / "state" / "release_channels.json")
    ap.add_argument("--provision-limit", type=int, default=50)
    ap.add_argument("--repair-groups", action="store_true",
                    help="only fix release group names and missing icons, then exit")
    ap.add_argument("--continue-poll", action="store_true", help="resume an unfinished polling cycle during provisioning runs")
    ap.add_argument("--lifecycle-policy", action="store_true",
                    default=os.environ.get("HHF_RELEASE_LIFECYCLE_POLICY") == "true",
                    help="enable the catalogue policy reader (already accepted policies always remain authoritative)")
    ap.add_argument("--sleeping-poll-hours", type=int, default=24,
                    help="minimum interval between lightweight successful polls for a sleeping repo")
    args = ap.parse_args(argv)
    if not 1 <= args.sleeping_poll_hours <= 168:
        ap.error("--sleeping-poll-hours must be between 1 and 168")
    if not 1 <= args.provision_limit <= 50:
        ap.error("--provision-limit must be between 1 and 50")

    entries = (yaml.safe_load(args.config.read_text(encoding="utf-8")) or {}).get("releases") or []
    published = _load_channels(args.channels)
    published_keys = {_channel_key(row) for row in published}
    _merge_channels(entries, published)
    progress_path = args.channels.with_name("release_provisioning.json")
    if progress_path.exists():
        progress_rows = json.loads(progress_path.read_text(encoding="utf-8"))["releases"]
        _merge_channels(entries, progress_rows)
        pending_keys = {_channel_key(row) for row in progress_rows if row.get("provisioning")}
        activation = {_channel_key(row): row for row in progress_rows if row.get("activation_pending")}
        for entry in entries:
            track = _channel_key(entry)
            if track in pending_keys:
                entry["provisioning"] = True
            if track in activation and track not in published_keys:
                entry["activation_pending"] = True
                for field in ("activation_retry_after", "activation_error"):
                    if value := activation[track].get(field):
                        entry[field] = value
    validate(entries)
    if args.validate_only:
        print(f"validated {len(entries)} release channels")
        return 0
    client = None if args.dry_run else DiscourseClient()
    started = time.monotonic()
    if client is not None:
        client.deadline = started + JOB_BUDGET
    state = load_json(args.state)
    state.setdefault("last", {})
    try:
        lifecycle = state.get("release_lifecycle", {})
        if args.lifecycle_policy or lifecycle.get("policy") is not None:
            lifecycle = release_lifecycle.refresh(client, entries, state, dry_run=args.dry_run)
    except release_lifecycle.PolicyUnavailable as error:
        print(error, file=sys.stderr)
        return 1
    if not args.dry_run:
        save_json(args.state, state)  # Persist the hold or resume before any mutation.
    active_entries = [entry for entry in entries if not release_lifecycle.sleeping(entry, lifecycle)]
    if args.repair_groups:
        if args.dry_run:
            print("dry run: group repair needs the forum; nothing done")
            return 0
        pagination = state.setdefault("group_repair", {})
        try:
            failed = repair_groups(active_entries, client, dry_run=False, deadline=started + REPAIR_UNTIL,
                                   pagination=pagination)
        except DeadlineReached:
            print("group repair deferred at the forum's rate limit; rerun to resume")
            return 0
        finally:
            save_json(args.state, state)
        if pagination:
            print(f"group repair paused after a bounded scan; rerun from page {pagination['next_page']}")
        else:
            print("group repair scan complete")
        return 1 if failed else 0
    def ready(entry):
        return entry.get("topic_id") and not entry.get("provisioning") and not entry.get("activation_pending")

    if not args.dry_run:
        for entry in active_entries:
            if _channel_key(entry) in published_keys or releases.forge(entry["repo"])[0] == "github":
                continue
            if entry.get("activation_pending") and not entry.get("topic_id") and _has_checkpoint(entry, state):
                # Recovery after the state file was saved but before the progress file.
                entry.pop("activation_pending")
                entry.pop("activation_retry_after", None)
                entry.pop("activation_error", None)
            elif not _has_checkpoint(entry, state) and not (
                entry.get("category_id") and ready(entry)
            ):
                entry["activation_pending"] = True
                entry["provisioning"] = True

    def progress():
        save_json(progress_path, {"releases": entries})
        _save_channels(args.channels, [entry for entry in entries if ready(entry)])

    def save_state():
        save_json(args.state, state)

    polls = not args.bootstrap or (args.continue_poll and state.get("polling", {}).get("pending"))
    provisioning_error = None
    provisioning_deferred = False
    job_deadline = client.deadline if client is not None else None
    provision_until = started + PROVISION_SHARE
    provision_budget = max(0.0, provision_until - time.monotonic()) if polls else 600
    if polls and client is not None:
        # A provisioning retry must not spend the time reserved for delivery.
        client.deadline = min(job_deadline, provision_until)
    try:
        if provision_budget or args.dry_run:
            provisioning_deferred = bootstrap(
                active_entries, client, dry_run=args.dry_run, limit=args.provision_limit,
                progress=None if args.dry_run else progress, budget=provision_budget,
            )
        else:
            print("provisioning deferred: provisioning budget exhausted; continuing next run")
            provisioning_deferred = True
    except DeadlineReached:  # e.g. during category discovery: nothing failed, the next run resumes
        print("provisioning deferred at its deadline; continuing next run")
        provisioning_deferred = True
    except ProvisioningFailed as exc:
        provisioning_error = exc
        provisioning_deferred = exc.deferred
    except RuntimeError as exc:
        provisioning_error = exc
    finally:
        if client is not None:
            client.deadline = job_deadline
        if not args.dry_run:
            progress()
    if isinstance(provisioning_error, DiscourseError) and provisioning_error.status in {401, 403}:
        raise provisioning_error
    job_until = started + JOB_BUDGET
    pending = [] if args.dry_run else [e for e in active_entries if e.get("activation_pending")]
    due_baseline = any(
        not _has_checkpoint(e, state) and not e.get("activation_error")
        and not _parked({"retry_after": e.get("activation_retry_after")})
        for e in pending
    )
    poll_until = job_until - ACTIVATION_SHARE if due_baseline else job_until

    def initialize_pending():
        if not pending:
            return
        deadline = min(job_until, time.monotonic() + ACTIVATION_SHARE)
        previous_deadline = client.deadline
        client.deadline = deadline
        try:
            _initialize_pending(pending, state, deadline=deadline, limit=args.provision_limit,
                                get_group=client.get_group, save_state=save_state, save_progress=progress)
        finally:
            client.deadline = previous_deadline

    if not polls:
        initialize_pending()
        if provisioning_error:
            raise provisioning_error
        return 0
    if not args.dry_run and not provisioning_deferred:
        # Full runs repair groups when possible, but after a provisioning deferral
        # the rest of the run goes to delivery rather than optional maintenance.
        try:
            repair_groups(active_entries, client, dry_run=False, deadline=started + REPAIR_UNTIL,
                          pagination=state.setdefault("group_repair", {}))
        except DeadlineReached:
            # Repair has its own shorter deadline and preserves its page cursor.
            # Let polling use the remainder of the job budget independently.
            print("group repair deferred at the forum's rate limit; proceeding to release polling")
            save_json(args.state, state)
        except DiscourseError as exc:
            save_json(args.state, state)
            if exc.status in {401, 403} or exc.status >= 500 or isinstance(exc, ForumUnavailable):
                raise
            print(f"error: repairing release groups: {_describe(exc)}", file=sys.stderr)
        except Exception as exc:
            print(f"error: repairing release groups: {_describe(exc)}", file=sys.stderr)
    active_repos = {entry["repo"].lower() for entry in active_entries if ready(entry)}
    mixed_repos = active_repos & {entry["repo"].lower() for entry in entries
                                  if release_lifecycle.sleeping(entry, lifecycle)}

    @lru_cache(maxsize=24)
    def active_fetch(repo, per_page):
        # A candidate conflict can refresh policy after startup. GitLab needs creation
        # time available even if the channel gained its resume floor during discovery.
        if repo in mixed_repos or releases.forge(repo)[0] == "gitlab":
            return releases.latest(repo, per_page=per_page, evidence=True)
        return releases.latest(repo, per_page=per_page)

    def discovery_fetch(repo):
        if repo in active_repos:
            return active_fetch(repo, FETCH)  # Reuse the normal fetch for a mixed repo.
        return releases.discovery(repo)

    discovery_error = None
    poll_error = None
    try:
        if not args.dry_run:
            try:
                discovery_entries = [entry for entry in entries if not entry.get("activation_pending")]
                release_lifecycle.discover(discovery_entries, lifecycle, client, fetch=discovery_fetch,
                                           deadline=min(time.monotonic() + 45, poll_until - 60),
                                           checkpoint=lambda: save_json(args.state, state),
                                           refresh_policy=lambda: release_lifecycle.refresh(client, entries, state),
                                           interval=timedelta(hours=args.sleeping_poll_hours))
            except DiscourseError as exc:
                discovery_error = exc
                print(f"error: release candidate delivery: {_describe(exc)}", file=sys.stderr)
        if pending:
            client.deadline = poll_until
        run([entry for entry in active_entries if ready(entry)], state, client,
            dry_run=args.dry_run, lifecycle=lifecycle, fetch=active_fetch,
            checkpoint=save_state, budget=max(0.0, poll_until - time.monotonic()))
    except DiscourseError:
        raise  # do not proceed after a systemic forum/authentication failure
    except RuntimeError as exc:
        poll_error = exc
    finally:  # keep tags of posts already made even if a later post fails
        if not args.dry_run:
            save_json(args.state, state)
    initialize_pending()
    if poll_error:
        raise poll_error
    if provisioning_error:
        raise provisioning_error
    if discovery_error:
        raise discovery_error
    return 0


if __name__ == "__main__":
    sys.exit(main())

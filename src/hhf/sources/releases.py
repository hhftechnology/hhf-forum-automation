"""Releases of a watched repository, newest first.

A repo is either "owner/name" (GitHub, REST /repos/{repo}/releases, GITHUB_TOKEN optional) or
"<host>/<path>" on one of the allowlisted GitLab or Forgejo/Gitea hosts below. The host list is
fixed on purpose: the feed only ever calls forges someone reviewed, never a host taken from data.
The catalogue plugin's ReleaseRepository keeps the same list.
"""
from __future__ import annotations

import os
import re
import time
from datetime import datetime, timezone
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import httpx

GITLAB_HOSTS = frozenset({"gitlab.com", "framagit.org"})
FORGEJO_HOSTS = frozenset({
    "codeberg.org", "akkoma.dev", "gitea.baerentsen.space", "forgejo.isvery.ninja", "lavaforge.org",
})

_SEGMENT = r"(?!\.{1,2}(?:/|$))[A-Za-z0-9_.-]{1,100}"
GITHUB_REPO = re.compile(r"[A-Za-z0-9-]{1,39}/[A-Za-z0-9_.-]{1,100}")
# GitLab nests groups (gitlab.com/group/subgroup/project); Forgejo is always owner/name.
GITLAB_PATH = re.compile(rf"{_SEGMENT}(?:/{_SEGMENT}){{1,5}}")
FORGEJO_PATH = re.compile(rf"{_SEGMENT}/{_SEGMENT}")


class ReleaseFetchError(RuntimeError):
    pass


class ReleaseRateLimit(ReleaseFetchError):
    pass


class ReleaseChannelUnavailable(ReleaseFetchError):
    """A stable per-channel upstream status, without including an untrusted URL or body."""

    def __init__(self, reason: str, description: str | None = None) -> None:
        super().__init__(description or reason)
        self.reason = reason


def forge(repo: str) -> tuple[str, str, str]:
    """(kind, host, path) for a valid repo; ValueError otherwise."""
    if not isinstance(repo, str):
        raise ValueError("repo must be a string")
    if GITHUB_REPO.fullmatch(repo):
        return "github", "github.com", repo
    host, _, path = repo.partition("/")
    if host in GITLAB_HOSTS and GITLAB_PATH.fullmatch(path):
        return "gitlab", host, path
    if host in FORGEJO_HOSTS and FORGEJO_PATH.fullmatch(path):
        return "forgejo", host, path
    raise ValueError(f"unsupported release repo {repo!r}")


def valid_repo(repo) -> bool:
    try:
        forge(repo)
        return True
    except ValueError:
        return False


def web_url(repo: str) -> str:
    _, host, path = forge(repo)
    return f"https://{host}/{path}"


def releases_url(repo: str) -> str:
    return web_url(repo) + ("/-/releases" if forge(repo)[0] == "gitlab" else "/releases")


def forge_name(repo: str) -> str:
    """"GitHub", "GitLab", "Codeberg", or the host of another allowlisted forge."""
    _, host, _ = forge(repo)
    return {"github.com": "GitHub", "gitlab.com": "GitLab", "codeberg.org": "Codeberg"}.get(host, host)


def _github_redirect(url: str, location: str | None) -> str | None:
    if not location or urlsplit(url).hostname != "api.github.com":
        return None
    try:
        target = urlsplit(urljoin(url, location))
        if (target.scheme != "https" or target.hostname != "api.github.com" or
                target.port not in (None, 443) or target.username or target.password or target.fragment):
            return None
    except ValueError:
        return None
    if not (re.fullmatch(r"/repositories/[1-9][0-9]*/releases", target.path) or
            target.path.startswith("/repos/") and target.path.endswith("/releases") and
            GITHUB_REPO.fullmatch(target.path[len("/repos/"):-len("/releases")])):
        return None
    # Only the original pagination parameters are authoritative, not the redirect query.
    return urlunsplit(("https", "api.github.com", target.path, "", ""))


def _request_window(deadline: float | None, wait: float = 0.0) -> float:
    if deadline is None:
        return 20.0
    remaining = deadline - time.monotonic() - wait
    if remaining <= 0:
        raise ReleaseFetchError("activation snapshot deadline reached")
    return min(20.0, remaining / 4)


def _get(url: str, params: dict, headers: dict, label: str, *, deadline: float | None = None) -> httpx.Response:
    # Provider adapters already construct URLs from reviewed hosts. Enforce this
    # again at the transport boundary before attaching provider credentials.
    try:
        endpoint = urlsplit(url)
        if (endpoint.scheme != "https" or
                endpoint.hostname not in ({"api.github.com"} | GITLAB_HOSTS | FORGEJO_HOSTS) or
                endpoint.port not in (None, 443) or endpoint.username or
                endpoint.password or endpoint.fragment):
            raise ReleaseChannelUnavailable("upstream_origin_invalid")
    except ValueError:
        raise ReleaseChannelUnavailable("upstream_origin_invalid") from None
    for attempt in range(5):
        try:
            for hop in range(3):
                timeout = _request_window(deadline)
                r = httpx.get(url, params=params, headers=headers, timeout=timeout, follow_redirects=False)
                if not r.is_redirect:
                    break
                target = _github_redirect(url, r.headers.get("location"))
                if target is None or hop == 2:
                    raise ReleaseChannelUnavailable("upstream_redirect_blocked")
                url = target
        except httpx.TransportError:
            if attempt >= 2:
                raise
            _request_window(deadline, wait=2 ** attempt)
            time.sleep(2 ** attempt)
            continue
        if r.status_code >= 500 and attempt < 2:
            # GitHub answers a release list with an occasional 502/504; one or two retries pass.
            _request_window(deadline, wait=2 ** attempt)
            time.sleep(2 ** attempt)
            continue
        limited = r.status_code == 429 or (r.status_code == 403 and
                  ("retry-after" in r.headers or r.headers.get("x-ratelimit-remaining") == "0"))
        if not limited:
            if r.status_code in {403, 404, 410, 451}:
                raise ReleaseChannelUnavailable(f"upstream_http_{r.status_code}")
            r.raise_for_status()
            return r
        if attempt == 4:
            break
        delay = max(float(r.headers.get("retry-after", 2 ** attempt)),
                    float(r.headers.get("x-ratelimit-reset", 0)) - time.time(), 0)
        if delay > 60:
            break
        _request_window(deadline, wait=delay)
        time.sleep(delay)
    raise ReleaseRateLimit(f"{label}; resume later")


def _utc(value) -> str | None:
    """UTC ISO 8601 with microseconds ("...T14:20:56.824000+00:00"): GitLab and Forgejo send other
    offsets, and the feed compares release times with activated_at (see release_feed.moment)."""
    if not isinstance(value, str) or not value:
        return None
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _list(r: httpx.Response) -> list:
    rows = r.json()
    if not isinstance(rows, list):
        raise ValueError("invalid release list")
    return rows


def _github(repo: str, per_page: int, *, max_pages: int | None = None,
            evidence: bool = False) -> list[dict]:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    result, page = [], 1
    while True:
        r = _get(f"https://api.github.com/repos/{repo}/releases", {"per_page": per_page, "page": page},
                 headers, f"GitHub rate limit for {repo}")
        result.extend({"repo": repo, "id": x["id"], "tag": x.get("tag_name"),
                       "name": x.get("name") or x.get("tag_name"), "url": x["html_url"],
                       "published_at": x.get("published_at"),
                       **({"verified_published_at": _utc(x.get("published_at"))} if evidence else {}),
                       "prerelease": bool(x.get("prerelease")),
                       "body": x.get("body") or ""} for x in _list(r) if not x.get("draft"))
        if (max_pages is not None and page >= max_pages) or not r.links.get("next"):
            return result
        page += 1


def _gitlab(repo: str, host: str, path: str, per_page: int, *, evidence: bool = False,
            deadline: float | None = None) -> list[dict]:
    # GitLab releases carry no id and no pre-release flag: the tag is the identity, and an
    # "upcoming" release (released_at in the future) is not out yet.
    url = f"https://{host}/api/v4/projects/{quote(path, safe='')}/releases"
    result, page = [], 1
    while True:
        r = _get(url, {"per_page": min(per_page, 100), "page": page, "order_by": "released_at", "sort": "desc"},
                 {"Accept": "application/json"}, f"{host} rate limit for {repo}", deadline=deadline)
        for x in _list(r):
            tag = x.get("tag_name")
            if x.get("upcoming_release") or not tag:
                continue
            link = (x.get("_links") or {}).get("self")
            if not (isinstance(link, str) and link.startswith(f"https://{host}/")):
                link = f"{releases_url(repo)}/{quote(tag, safe='')}"
            created_at = _utc(x.get("created_at"))
            released_at = _utc(x.get("released_at"))
            # A release cannot have been public before creation, even when backdated.
            verified_at = max(created_at, released_at or created_at) if created_at else None
            result.append({"repo": repo, "tag": tag, "name": x.get("name") or tag, "url": link,
                           "published_at": released_at or created_at, "prerelease": False,
                           **({"verified_published_at": verified_at} if evidence else {}),
                           "body": x.get("description") or ""})
        if not r.links.get("next"):
            return result
        page += 1


def _forgejo(repo: str, host: str, path: str, per_page: int, *, deadline: float | None = None) -> list[dict]:
    url = f"https://{host}/api/v1/repos/{path}/releases"
    result, page = [], 1
    while True:
        # Codeberg serves at most 50 items a page.
        r = _get(url, {"limit": min(per_page, 50), "page": page}, {"Accept": "application/json"},
                 f"{host} rate limit for {repo}", deadline=deadline)
        rows = _list(r)
        for x in rows:
            tag = x.get("tag_name")
            if x.get("draft") or not tag:
                continue
            link = x.get("html_url")
            if not (isinstance(link, str) and link.startswith(f"https://{host}/")):
                link = f"{releases_url(repo)}/tag/{quote(tag, safe='')}"
            result.append({"repo": repo, "id": x["id"], "tag": tag, "name": x.get("name") or tag, "url": link,
                           "published_at": _utc(x.get("published_at") or x.get("created_at")),
                           # Forgejo/Gitea may derive this date from an existing tag.
                           "prerelease": bool(x.get("prerelease")), "body": x.get("body") or ""})
        if not rows or not r.links.get("next"):
            return result
        page += 1


def latest(repo: str, per_page: int = 100, *, evidence: bool = False,
           deadline: float | None = None) -> list[dict]:
    """Read all release pages. Failure is distinct from a repository with no releases."""
    kind, host, path = forge(repo)
    try:
        if kind == "github":
            return _github(repo, per_page, evidence=evidence)
        if kind == "gitlab":
            return _gitlab(repo, host, path, per_page, evidence=evidence, deadline=deadline)
        return _forgejo(repo, host, path, per_page, deadline=deadline)
    except ReleaseRateLimit:
        raise
    except ReleaseChannelUnavailable as exc:
        raise ReleaseChannelUnavailable(exc.reason, f"{forge_name(repo)} releases unavailable for {repo}: {exc.reason}") from None
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
        status = exc.response.status_code if isinstance(exc, httpx.HTTPStatusError) else None
        detail = f"{type(exc).__name__} {status}" if status else type(exc).__name__
        raise ReleaseFetchError(f"{forge_name(repo)} releases unavailable for {repo}: {detail}") from None


def discovery(repo: str) -> list[dict]:
    """One provider page of verified release objects, never a tag-only scan."""
    kind, _, _ = forge(repo)
    try:
        if kind == "github":
            return _github(repo, 50, max_pages=1, evidence=True)
        # GitLab lacks an immutable release ID; Forgejo lacks a trusted publication time.
        return []
    except ReleaseRateLimit:
        raise
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
        raise ReleaseFetchError(f"{forge_name(repo)} discovery unavailable: {type(exc).__name__}") from None

from contextlib import contextmanager
from unittest.mock import Mock

import httpx
import pytest

from hhf import release_feed as feed
from hhf.discourse import DeadlineReached, DiscourseError
from hhf.sources import releases


def response(url, status, **kwargs):
    return httpx.Response(status, request=httpx.Request("GET", url), **kwargs)


def test_only_canonical_github_redirect_keeps_release_api_authentication(monkeypatch):
    calls = []

    def get(url, **kw):
        calls.append((url, kw))
        if len(calls) == 1:
            return response(url, 301, headers={
                "location": "https://api.github.com/repositories/123/releases?per_page=5",
            })
        return response(url, 200, json=[])
    monkeypatch.setattr(releases.httpx, "get", get)
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")

    assert releases.latest("o/r") == []
    assert [url for url, _ in calls] == ["https://api.github.com/repos/o/r/releases",
                                       "https://api.github.com/repositories/123/releases"]
    assert calls[1][1]["params"] == {"page": 1, "per_page": 100}
    assert all(kw["headers"]["Authorization"] == "Bearer test-token" for _, kw in calls)
    assert all(kw["follow_redirects"] is False for _, kw in calls)

    for target in ("https://example.org/repositories/123/releases",
                   "https://api.github.com/user", "https://user@api.github.com/repositories/123/releases"):
        get = Mock(return_value=response(calls[0][0], 301, headers={"location": target}))
        monkeypatch.setattr(releases.httpx, "get", get)
        with pytest.raises(releases.ReleaseChannelUnavailable, match="upstream_redirect_blocked"):
            releases.latest("o/r")
        assert get.call_count == 1


def test_catalogue_icon_redirects_to_public_raw_cdn_without_forum_header(monkeypatch):
    calls = []
    origin = "https://github.com/o/r/raw/refs/heads/main/icon.png"
    redirect = "https://raw.githubusercontent.com/o/r/refs/heads/main/icon.png"
    client = Mock(base_url="https://forum.hhf.technology")
    client.get_app_icon.return_value = origin

    @contextmanager
    def stream(method, url, **kwargs):
        calls.append((url, kwargs))
        if url == origin:
            yield response(url, 302, headers={"location": redirect})
        else:
            yield response(url, 200, headers={"content-type": "image/png"}, content=b"png")

    monkeypatch.setattr(feed.httpx, "stream", stream)
    assert feed._icon_bytes({"repo": "o/r", "app_reference": "r"}, client) == ("releases-r.png", b"png")
    assert calls[0][1]["headers"] == {"Referer": "https://forum.hhf.technology/"}
    assert calls[1][1]["headers"] == {}
    assert all(kw["follow_redirects"] is False for _, kw in calls)
    assert feed._icon_redirect(origin, "https://sample.invalid/o/r/icon.png", "o/r") is None


def test_parked_repo_does_not_advance_its_cursor_or_stop_other_channels(monkeypatch):
    client = Mock()
    client.release_urls.return_value = set()
    monkeypatch.setattr(feed, "configured", lambda kind: False)
    state = {"last": {"o/bad": "v1", "o/good": "v1"}}
    entries = [{"repo": "o/bad", "topic_id": 1}, {"repo": "o/good", "topic_id": 2}]

    def fetch(repo, **kwargs):
        if repo == "o/bad":
            raise releases.ReleaseChannelUnavailable("upstream_http_404")
        return [{"tag": tag, "id": i, "repo": repo, "url": f"https://github.com/{repo}/releases/tag/{tag}",
                 "prerelease": False, "name": tag, "body": ""} for i, tag in [(2, "v2"), (1, "v1")]]
    upstream = Mock(side_effect=fetch)

    assert feed.run(entries, state, client, dry_run=False, fetch=upstream) == 1
    assert state["last"] == {"o/bad": "v1", "o/good": "v2"}
    assert "o/bad" not in state["tracking"]
    assert state["poll_failures"]["o/bad"]["reason"] == "upstream_http_404"
    upstream.reset_mock()
    assert feed.run(entries, state, client, dry_run=False, fetch=upstream) == 0
    upstream.assert_called_once_with("o/good", per_page=feed.FETCH)


def test_group_repair_limits_pages_and_keeps_cursor_at_throttled_page():
    client = Mock(deadline=None)
    client.release_group_page.side_effect = lambda page: [{"name": f"releases-{page}"}]
    checkpoint = {}
    assert feed.repair_groups([], client, dry_run=False, pagination=checkpoint) == []
    assert checkpoint["next_page"] == feed.GROUP_REPAIR_PAGES
    assert [c.args[0] for c in client.release_group_page.call_args_list] == [0, 1, 2]

    client.release_group_page.side_effect = DiscourseError(429, "GET", "/groups.json")
    with pytest.raises(DeadlineReached):
        feed.repair_groups([], client, dry_run=False, pagination=checkpoint)
    assert checkpoint["next_page"] == 3
    assert client.release_group_page.call_args.args == (3,)


def test_forum_authentication_failure_is_not_parked_as_one_bad_channel(monkeypatch):
    client = Mock()
    client.release_urls.side_effect = DiscourseError(401, "GET", "/t/1.json")
    monkeypatch.setattr(feed, "configured", lambda kind: False)
    state = {"last": {}, "tracking": {"o/r": {"seen": []}}}
    rows = [{"repo": "o/r", "id": 1, "tag": "v1", "url": "https://github.com/o/r/releases/tag/v1",
             "prerelease": False, "name": "v1", "body": ""}]
    with pytest.raises(DiscourseError) as error:
        feed.run([{"repo": "o/r", "topic_id": 1}], state, client, dry_run=False, fetch=lambda *a, **kw: rows)
    assert error.value.status == 401
    assert state["tracking"]["o/r"]["seen"] == []
    assert "poll_failures" not in state

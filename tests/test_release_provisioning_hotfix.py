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


def test_polling_uses_remaining_budget_when_group_repair_throttles(tmp_path, monkeypatch):
    config = tmp_path / "releases.yml"
    state = tmp_path / "state.json"
    channels = tmp_path / "channels.json"
    config.write_text("releases:\n- {repo: o/r, category_id: 1, topic_id: 42}\n")
    state.write_text('{"group_repair":{"next_page":2},"polling":{"next":"o/r","pending":true}}')
    client = Mock(deadline=None)
    clock = [1000.0]
    monkeypatch.setattr(feed.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(feed, "DiscourseClient", lambda: client)
    monkeypatch.setattr(feed, "bootstrap", lambda *args, **kwargs: None)

    def repair(*args, **kwargs):
        clock[0] += feed.REPAIR_UNTIL
        raise DeadlineReached(429, "GET", "/groups.json", "group repair throttled")

    poll = Mock()
    monkeypatch.setattr(feed, "repair_groups", repair)
    monkeypatch.setattr(feed, "run", poll)
    assert feed.main(["--bootstrap", "--continue-poll", "--config", str(config),
                      "--state", str(state), "--channels", str(channels)]) == 0
    poll.assert_called_once()
    assert poll.call_args.kwargs["budget"] == feed.JOB_BUDGET - feed.REPAIR_UNTIL
    assert feed.load_json(state)["group_repair"] == {"next_page": 2}


@pytest.mark.parametrize("source_key", ["icon_url", "app_reference"])
def test_corrected_icon_discards_retry_without_losing_resource_ids(source_key):
    unchanged = {"repo": "o/r", source_key: "old"}
    corrected = {"repo": "o/r", source_key: "new"}
    saved = {
        **unchanged, "category_id": 12, "topic_id": 34, "provisioning_error": "icon_http_404",
        "provisioning_retry": {"retry_after": "2099-01-01T00:00:00+00:00"},
    }
    feed._merge_channels([unchanged], [saved])
    feed._merge_channels([corrected], [saved])
    assert "provisioning_retry" in unchanged
    assert "provisioning_retry" not in corrected and "provisioning_error" not in corrected
    assert (corrected["category_id"], corrected["topic_id"]) == (12, 34)


@pytest.mark.parametrize("status", [429, 401, 503])
def test_repair_does_not_advance_page_when_flair_upload_is_deferred_or_systemic(monkeypatch, status):
    client = Mock(deadline=None)
    group = {"id": 4, "name": "releases-r", "full_name": "r releases", "messageable_level": 1}
    client.release_group_page.return_value = [group]
    client.upload_file.side_effect = DiscourseError(status, "POST", "/uploads.json")
    monkeypatch.setattr(feed, "_icon_bytes", lambda *args: ("r.png", b"fixture"))
    pagination = {"next_page": 2, "page_id": "previous"}
    entry = {"repo": "o/r", "topic_id": 5, "app_reference": "r", "groups": [group["name"]]}
    with pytest.raises(DeadlineReached if status == 429 else DiscourseError):
        feed.repair_groups([entry], client, dry_run=False, pagination=pagination)
    assert pagination == {"next_page": 2, "page_id": "previous"}
    client.update_group.assert_not_called()


def test_forbidden_icon_asset_is_parked_as_a_channel_error(monkeypatch):
    source = "https://raw.githubusercontent.com/o/r/main/icon.png"
    client = Mock(base_url="https://forum.example")
    client.list_categories.return_value = []
    client.get_group.return_value = None
    client.get_app_icon.return_value = source

    @contextmanager
    def stream(method, url, **kwargs):
        yield response(url, 403)

    monkeypatch.setattr(feed.httpx, "stream", stream)
    entry = {"repo": "o/r", "app_reference": "r"}
    feed.bootstrap([entry], client, dry_run=False)
    assert entry["provisioning_error"] == "icon_http_403"
    assert entry["provisioning_retry"]["reason"] == "icon_http_403"
    client.ensure_group.assert_not_called()


@pytest.mark.parametrize("earlier_failure", [False, True])
def test_provisioning_deferral_continues_polling_and_preserves_earlier_failure(
    tmp_path, monkeypatch, earlier_failure,
):
    config, state, channels = (tmp_path / name for name in ("config.yml", "state.json", "channels.json"))
    config.write_text("releases:\n- {repo: o/bad, app_reference: bad}\n- {repo: o/slow, app_reference: slow}\n")
    client = Mock()
    client.list_categories.return_value = []
    client.get_group.return_value = None
    first = DiscourseError(500, "GET", "/icon") if earlier_failure else feed.IconUnavailable("icon_http_404")
    client.get_app_icon.side_effect = [first, DeadlineReached(429, "GET", "/icon")]
    monkeypatch.setattr(feed, "DiscourseClient", lambda: client)
    poll = Mock(wraps=feed.run)
    monkeypatch.setattr(feed, "run", poll)
    args = ["--config", str(config), "--state", str(state), "--channels", str(channels)]
    if earlier_failure:
        with pytest.raises(feed.ProvisioningFailed, match="o/bad"):
            feed.main(args)
    else:
        assert feed.main(args) == 0
    assert feed.load_json(state)["polling"] == {"pending": False}
    assert feed.load_json(tmp_path / "release_provisioning.json")["releases"][1]["provisioning"]
    poll.assert_called_once()
    assert poll.call_args.args[0] == []  # neither partial channel is ready for release posts


@pytest.mark.parametrize("throttled", [False, True])
def test_on_demand_group_repair_reports_incomplete_scan_and_saves_cursor(tmp_path, monkeypatch, capsys, throttled):
    config, state, channels = (tmp_path / name for name in ("config.yml", "state.json", "channels.json"))
    config.write_text("releases:\n- {repo: o/r, category_id: 1, topic_id: 42}\n")
    state.write_text('{"group_repair":{"next_page":2}}')
    monkeypatch.setattr(feed, "DiscourseClient", lambda: Mock(deadline=None))

    def repair(*args, pagination, **kwargs):
        if throttled:
            raise DeadlineReached(429, "GET", "/groups.json")
        pagination["next_page"] = 3
        return []

    monkeypatch.setattr(feed, "repair_groups", repair)
    assert feed.main(["--repair-groups", "--config", str(config), "--state", str(state),
                      "--channels", str(channels)]) == 0
    assert "rerun" in capsys.readouterr().out
    assert feed.load_json(state)["group_repair"]["next_page"] == (2 if throttled else 3)


def test_initial_release_request_requires_a_reviewed_origin(monkeypatch):
    get = Mock()
    monkeypatch.setattr(releases.httpx, "get", get)
    with pytest.raises(releases.ReleaseChannelUnavailable, match="upstream_origin_invalid"):
        releases._get("https://example.invalid/releases", {}, {}, "fixture")
    get.assert_not_called()


def test_blocked_icon_redirect_recovers_parked_channel_without_fetching_target(monkeypatch):
    client = Mock()
    client.list_categories.return_value = []
    client.get_group.return_value = None
    client.find_topic_by_title.return_value = None
    client.create_category.side_effect = [{"id": 1}, {"id": 2}]
    client.create_topic.side_effect = [{"topic_id": 3}, {"topic_id": 4}]
    origin = "https://github.com/o/r/raw/main/icon.png"
    calls = []

    @contextmanager
    def stream(method, url, **kwargs):
        calls.append(url)
        yield response(url, 302, headers={"location": "https://blocked.example/icon.png"})

    monkeypatch.setattr(feed.httpx, "stream", stream)
    entry = {
        "repo": "o/r", "icon_url": origin, "provisioning": True,
        "provisioning_error": "icon_redirect_blocked",
        "provisioning_retry": {"reason": "icon_redirect_blocked", "failures": 1,
                               "retry_after": "2099-01-01T00:00:00Z"},
    }
    feed.bootstrap([entry], client, dry_run=False)
    assert calls == [origin]
    client.upload_file.assert_not_called()
    assert client.ensure_group.call_args.kwargs["flair_upload_id"] is None
    assert (entry["category_id"], entry["topic_id"], entry["discussion_topic_id"]) == (2, 3, 4)
    assert not any(key in entry for key in ("provisioning", "provisioning_error", "provisioning_retry"))

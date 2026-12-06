from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest

from hhf import release_feed as feed, release_lifecycle as lifecycle
from hhf.discourse import DiscourseError
from hhf.sources import releases

NOW = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
ASLEEP = {"repo": "org/project", "tag_prefix": "old-", "topic_id": 1, "groups": ["old"]}
ACTIVE = {"repo": "org/project", "tag_prefix": "now-", "topic_id": 2, "groups": ["now"]}


def policy(*channels, revision=400, enforcement=True):
    return {"version": 1, "revision": revision, "enforcement": enforcement, "channels": [
        {**entry, "hibernating": asleep} for entry, asleep in channels
    ]}


def stamp(date):
    return date.isoformat()


def release(tag, ident, *, published=NOW - timedelta(hours=1), prerelease=False):
    return {"repo": "org/project", "id": ident, "tag": tag, "name": tag, "body": "",
            "url": f"https://github.com/org/project/releases/tag/{tag}", "prerelease": prerelease,
            "published_at": stamp(published), "verified_published_at": stamp(published)}


def test_policy_errors_retain_holds_even_if_legacy_404_or_channel_disappears():
    client = Mock()
    entries = [ASLEEP, ACTIVE]
    state = {}
    client.request.return_value = policy((ASLEEP, True), (ACTIVE, False))
    result = lifecycle.refresh(client, entries, state, now=NOW)
    client.request.assert_called_once_with("GET", lifecycle.POLICY, follow_redirects=False)
    assert lifecycle.sleeping(ASLEEP, result)
    assert not lifecycle.sleeping(ACTIVE, result)

    client.request.side_effect = DiscourseError(404, "GET", lifecycle.POLICY)
    assert lifecycle.sleeping(ASLEEP, lifecycle.refresh(client, entries, state, now=NOW))
    client.request.side_effect = None
    # Revision is an opaque token, so a numerically lower revision is valid.
    client.request.return_value = policy((ACTIVE, False), revision=1)
    result = lifecycle.refresh(client, entries, state, now=NOW)
    assert lifecycle.sleeping(ASLEEP, result)
    assert result["policy"]["revision"] == 1

    client.request.return_value = policy((ASLEEP, False), (ACTIVE, False), revision=2)
    result = lifecycle.refresh(client, entries, state, now=NOW)
    assert not lifecycle.sleeping(ASLEEP, result)
    assert lifecycle.resume_floor(ASLEEP, result) == NOW


def test_only_never_configured_legacy_404_allows_unmanaged_polling():
    client = Mock()
    client.request.side_effect = DiscourseError(404, "GET", lifecycle.POLICY)
    assert lifecycle.refresh(client, [ASLEEP], {}, now=NOW) == {}
    client.request.side_effect = DiscourseError(503, "GET", lifecycle.POLICY)
    with pytest.raises(lifecycle.PolicyUnavailable):
        lifecycle.refresh(client, [ASLEEP], {}, now=NOW)
    client.request.side_effect = None
    client.request.return_value = policy((ASLEEP, True), (ASLEEP, False))
    with pytest.raises(lifecycle.PolicyUnavailable):
        lifecycle.refresh(client, [ASLEEP], {}, now=NOW)


def test_sleeping_discovery_filters_candidates_but_never_posts_and_throttles_per_repo():
    client = Mock()
    entries = [ASLEEP, ACTIVE, {**ASLEEP, "tag_prefix": "alt-"}]
    client.request.return_value = policy((ASLEEP, True), (ACTIVE, False), (entries[-1], True))
    result = lifecycle.refresh(client, entries, {}, now=NOW)
    client.request.reset_mock()
    rows = [
        release("old-v2-rc", 11, prerelease=True),
        release("old-v2", 10),
        release("old-v1", 9, published=NOW - timedelta(days=365)),
        release("now-v2", 8),
        release("alt-v2", 7),
        {**release("old-fake", 12), "verified_published_at": None},
        {**release("old-tag-only", 13), "id": None},
    ]
    fetch = Mock(return_value=rows)
    lifecycle.discover(entries, result, client, fetch=fetch, now=NOW)
    fetch.assert_called_once_with("org/project")
    client.create_post.assert_not_called()
    method, path = client.request.call_args.args
    assert (method, path) == ("POST", lifecycle.CANDIDATES)
    payload = client.request.call_args.kwargs["json"]
    assert payload["policy_revision"] == 400
    assert [(row["tag_prefix"], row["release_id"]) for row in payload["candidates"]] == [
        ("alt-", "7"), ("old-", "10")
    ]
    lifecycle.discover(entries, result, client, fetch=fetch, now=NOW + timedelta(hours=23))
    assert fetch.call_count == 1


def test_candidate_conflict_refreshes_before_retry_and_does_not_publish():
    client = Mock()
    current = {}
    client.request.return_value = policy((ASLEEP, True))
    result = lifecycle.refresh(client, [ASLEEP], current, now=NOW)
    client.request.reset_mock()
    client.request.side_effect = [DiscourseError(409, "POST", lifecycle.CANDIDATES),
                                  policy((ASLEEP, False), revision=1, enforcement=True)]
    lifecycle.discover([ASLEEP], result, client, fetch=lambda _: [release("old-v2", 1)], now=NOW,
                       refresh_policy=lambda: lifecycle.refresh(client, [ASLEEP], current, now=NOW))
    assert [c.args[0] for c in client.request.call_args_list] == ["POST", "GET"]
    assert not lifecycle.sleeping(ASLEEP, result)
    client.create_post.assert_not_called()


def test_shared_repo_active_channel_posts_sleeping_channel_does_not_and_resume_has_no_backlog(monkeypatch):
    client = Mock()
    client.release_urls.return_value = set()
    monkeypatch.setattr(feed, "configured", lambda kind: False)
    state = {"last": {}, "tracking": {
        feed.key(ASLEEP): {"seen": []},
        feed.key(ACTIVE): {"seen": []},
    }}
    client.request.return_value = policy((ASLEEP, True), (ACTIVE, False))
    result = lifecycle.refresh(client, [ASLEEP, ACTIVE], state, now=NOW)
    rows = [release("old-v1", 2), release("now-v1", 3)]
    assert feed.run([ASLEEP, ACTIVE], state, client, dry_run=False, fetch=Mock(return_value=rows),
                    lifecycle=result) == 1
    assert [call.args[0] for call in client.create_post.call_args_list] == [2]

    client.request.return_value = policy((ASLEEP, False), (ACTIVE, False))
    result = lifecycle.refresh(client, [ASLEEP, ACTIVE], state, now=NOW)
    rows.append(release("old-v2", 4, published=NOW + timedelta(minutes=1)))
    client.create_post.reset_mock()
    fetch = Mock(return_value=rows)
    assert feed.run([ASLEEP, ACTIVE], state, client, dry_run=False, fetch=fetch, lifecycle=result) == 1
    fetch.assert_called_once_with("org/project", per_page=feed.FETCH)
    assert [call.args[0] for call in client.create_post.call_args_list] == [1]
    assert state["tracking"][feed.key(ASLEEP)]["seen"] == ["2", "4"]
    client.create_post.reset_mock()
    assert feed.run([ASLEEP, ACTIVE], state, client, dry_run=False, fetch=fetch, lifecycle=result) == 0
    client.create_post.assert_not_called()


def test_discovery_stops_after_one_github_page(monkeypatch):
    import httpx

    get = Mock(return_value=httpx.Response(200, json=[{
        "id": 1, "tag_name": "v1", "html_url": "https://github.com/org/project/releases/tag/v1",
        "published_at": "2026-12-05T00:00:00Z",
    }], headers={"Link": '<https://api.github.com/example?page=2>; rel="next"'}))
    monkeypatch.setattr(releases, "_get", get)
    evidence = releases.discovery("org/project")[0]["verified_published_at"]
    assert lifecycle.moment(evidence) == NOW.replace(hour=0)
    assert get.call_count == 1


def test_removing_configured_channel_does_not_clear_hold_or_accept_new_unmapped_rows():
    client = Mock()
    unknown = {**ASLEEP, "repo": "org/not-configured"}
    state = {}
    client.request.return_value = policy((ASLEEP, True))
    lifecycle.refresh(client, [ASLEEP], state, now=NOW)
    client.request.return_value = policy((unknown, True), revision=2)
    result = lifecycle.refresh(client, [], state, now=NOW)
    assert lifecycle.sleeping(ASLEEP, result)
    assert not lifecycle.sleeping(unknown, result)
    client.request.return_value = policy(revision=3)
    result = lifecycle.refresh(client, [ASLEEP], state, now=NOW)
    assert lifecycle.sleeping(ASLEEP, result)
    client.request.return_value = policy((ASLEEP, False), revision=4)
    result = lifecycle.refresh(client, [ASLEEP], state, now=NOW)
    assert not lifecycle.sleeping(ASLEEP, result)
    assert lifecycle.resume_floor(ASLEEP, result) == NOW


@pytest.mark.parametrize("repo", ["codeberg.org/org/project", "gitlab.com/org/project"])
def test_resume_snapshots_ambiguous_history_once_and_posts_late_backdated_identity(repo, monkeypatch):
    entry = {**ASLEEP, "repo": repo}
    client = Mock()
    client.release_urls.return_value = set()
    monkeypatch.setattr(feed, "configured", lambda kind: False)
    state = {"last": {}, "tracking": {feed.key(entry): {"seen": []}}}
    client.request.return_value = policy((entry, True))
    lifecycle.refresh(client, [entry], state, now=NOW)
    client.request.return_value = policy((entry, False))
    resumed = lifecycle.refresh(client, [entry], state, now=NOW)
    old = {**release("old-v1", 1), "repo": repo, "verified_published_at": None}
    late = {**release("old-v2", 2), "repo": repo, "verified_published_at": None}
    definitely_historical = {**release("old-v3", 3), "repo": repo}
    if repo.startswith("gitlab"):
        for row in (old, late, definitely_historical):
            row.pop("id")
    fetch = Mock(return_value=[old])
    assert feed.run([entry], state, client, dry_run=False, fetch=fetch, lifecycle=resumed) == 0
    client.create_post.assert_not_called()
    fetch.return_value = [late, definitely_historical, old]
    assert feed.run([entry], state, client, dry_run=False, fetch=fetch, lifecycle=resumed) == 1
    assert client.create_post.call_count == 1
    assert "old-v2" in client.create_post.call_args.args[1]
    assert feed.run([entry], state, client, dry_run=False, fetch=fetch, lifecycle=resumed) == 0


def test_gitlab_publication_evidence_uses_creation_for_backdated_release(monkeypatch):
    import httpx

    monkeypatch.setattr(releases, "_get", Mock(return_value=httpx.Response(200, json=[{
        "tag_name": "v1",
        "created_at": "2026-12-05T13:00:00Z",
        "released_at": "2026-12-01T00:00:00Z",
    }])))
    row = releases.latest("gitlab.com/org/project", evidence=True)[0]
    assert lifecycle.moment(row["verified_published_at"]) == NOW + timedelta(hours=1)
    assert lifecycle.moment(row["published_at"]) < NOW


def test_explicit_wake_is_processed_while_previously_held_channel_is_absent():
    client = Mock()
    state = {}
    wake_at = NOW + timedelta(hours=1)
    unknown = {**ASLEEP, "repo": "org/never-configured"}
    client.request.return_value = policy((ASLEEP, True))
    lifecycle.refresh(client, [ASLEEP], state, now=NOW)
    client.request.return_value = policy(
        ({**ASLEEP, "resume_since": stamp(wake_at)}, False),
        ({**unknown, "resume_since": stamp(wake_at)}, False),
        revision=2,
    )
    result = lifecycle.refresh(client, [], state, now=wake_at + timedelta(minutes=10))
    assert not lifecycle.sleeping(ASLEEP, result)
    assert lifecycle.resume_floor(ASLEEP, result) == wake_at
    assert lifecycle.resume_floor(unknown, result) is None

    client.request.return_value = policy(revision=3)
    result = lifecycle.refresh(client, [ASLEEP], state, now=wake_at + timedelta(hours=1))
    assert not lifecycle.sleeping(ASLEEP, result)
    assert lifecycle.resume_floor(ASLEEP, result) == wake_at


def test_first_poll_after_wake_honors_later_activation_time(monkeypatch):
    client = Mock()
    client.release_urls.return_value = set()
    monkeypatch.setattr(feed, "configured", lambda kind: False)
    entry = {**ASLEEP, "activated_at": stamp(NOW + timedelta(minutes=15))}
    state = {"last": {}}
    client.request.return_value = policy((entry, True))
    lifecycle.refresh(client, [entry], state, now=NOW - timedelta(hours=1))
    client.request.return_value = policy((entry, False))
    resumed = lifecycle.refresh(client, [entry], state, now=NOW)
    before = release("old-v1", 1, published=NOW + timedelta(minutes=10))
    after = release("old-v2", 2, published=NOW + timedelta(minutes=20))
    fetch = Mock(return_value=[after, before])
    assert feed.run([entry], state, client, dry_run=False, fetch=fetch, lifecycle=resumed) == 1
    assert client.create_post.call_count == 1
    assert "old-v2" in client.create_post.call_args.args[1]
    assert state["tracking"][feed.key(entry)]["seen"] == ["1", "2"]

    historical = release("old-preactivation", 3, published=NOW + timedelta(minutes=12))
    fetch.return_value = [after, historical, before]
    assert feed.run([entry], state, client, dry_run=False, fetch=fetch, lifecycle=resumed) == 0


@pytest.mark.parametrize("cached", [False, True])
def test_main_reads_policy_before_provisioning_or_polling(tmp_path, monkeypatch, cached):
    config, state, channels = (tmp_path / name for name in ("config.yml", "state.json", "channels.json"))
    config.write_text("""releases:
- {repo: org/project, tag_prefix: old-, name: Old, category_id: 1, topic_id: 1}
- {repo: org/project, tag_prefix: now-, name: Current, category_id: 2, topic_id: 2}
""")
    payload = policy((ASLEEP, True), (ACTIVE, False))
    client = Mock()
    client.request.return_value = payload
    if cached:
        seeded = {}
        lifecycle.refresh(client, [ASLEEP, ACTIVE], seeded, now=NOW)
        feed.save_json(state, seeded)
        client.request.reset_mock()
    monkeypatch.delenv("HHF_RELEASE_LIFECYCLE_POLICY", raising=False)
    monkeypatch.setattr(feed, "DiscourseClient", lambda: client)
    monkeypatch.setattr(feed, "repair_groups", Mock(return_value=[]))
    monkeypatch.setattr(lifecycle, "discover", Mock())
    monkeypatch.setattr(feed, "run", Mock(return_value=0))

    def bootstrap(entries, *_args, **_kwargs):
        client.request.assert_called_once_with("GET", lifecycle.POLICY, follow_redirects=False)
        assert [entry["tag_prefix"] for entry in entries] == ["now-"]
        assert lifecycle.sleeping(ASLEEP, feed.load_json(state)["release_lifecycle"])

    monkeypatch.setattr(feed, "bootstrap", bootstrap)
    args = ["--config", str(config), "--state", str(state), "--channels", str(channels)]
    assert feed.main(args if cached else [*args, "--lifecycle-policy"]) == 0
    assert [entry["tag_prefix"] for entry in feed.run.call_args.args[0]] == ["now-"]


@pytest.mark.parametrize("status", [401, 403, 503, 0])
def test_discovery_reports_systemic_forum_failure_and_checkpoints_attempt(status):
    from hhf.discourse import ForumUnavailable

    client = Mock()
    client.request.return_value = policy((ASLEEP, True))
    result = lifecycle.refresh(client, [ASLEEP], {}, now=NOW)
    error_class = ForumUnavailable if status == 0 else DiscourseError
    client.request.side_effect = error_class(status, "POST", lifecycle.CANDIDATES)
    checkpoint = Mock()
    with pytest.raises(error_class):
        lifecycle.discover([ASLEEP], result, client, fetch=lambda _: [release("old-v2", 1)],
                           now=NOW, checkpoint=checkpoint)
    checkpoint.assert_called_once()
    progress = result["discovery"]["org/project"]
    assert lifecycle.moment(progress["attempt"]) == NOW
    assert "success" not in progress
    client.create_post.assert_not_called()


def test_forgejo_tag_date_is_not_evidence_and_does_not_suppress_late_release(monkeypatch):
    import httpx

    entry = {**ASLEEP, "repo": "codeberg.org/org/project"}
    client = Mock()
    client.release_urls.return_value = set()
    state = {"last": {}}
    client.request.return_value = policy((entry, True))
    lifecycle.refresh(client, [entry], state, now=NOW)
    client.request.return_value = policy((entry, False))
    resumed = lifecycle.refresh(client, [entry], state, now=NOW)
    old = {"id": 1, "tag_name": "old-v1", "published_at": stamp(NOW - timedelta(days=450))}
    late = {**old, "id": 2, "tag_name": "old-v2"}
    get = Mock(side_effect=[httpx.Response(200, json=rows) for rows in ([old], [late, old])])
    monkeypatch.setattr(releases, "_get", get)
    monkeypatch.setattr(feed, "configured", lambda _: False)
    assert releases.discovery(entry["repo"]) == []
    get.assert_not_called()
    assert feed.run([entry], state, client, dry_run=False, lifecycle=resumed) == 0
    assert feed.run([entry], state, client, dry_run=False, lifecycle=resumed) == 1
    assert "old-v2" in client.create_post.call_args.args[1]


def test_candidate_endpoint_failure_preserves_active_release_and_fails_run(tmp_path, monkeypatch):
    config, state, channels = (tmp_path / name for name in ("config.yml", "state.json", "channels.json"))
    config.write_text("""releases:
- {repo: org/project, tag_prefix: old-, name: Old, category_id: 1, topic_id: 1}
- {repo: org/project, tag_prefix: now-, name: Current, category_id: 2, topic_id: 2}
""")
    feed.save_json(state, {"last": {}, "tracking": {feed.key(ACTIVE): {"seen": []}}})
    client = Mock()
    client.release_urls.return_value = set()
    client.request.side_effect = [policy((ASLEEP, True), (ACTIVE, False)),
                                  DiscourseError(503, "POST", lifecycle.CANDIDATES)]
    monkeypatch.setattr(feed, "DiscourseClient", lambda: client)
    monkeypatch.setattr(feed, "repair_groups", Mock(return_value=[]))
    monkeypatch.setattr(feed, "configured", lambda _: False)
    now = datetime.now(timezone.utc)
    monkeypatch.setattr(releases, "latest", Mock(return_value=[
        release("old-v2", 1, published=now - timedelta(minutes=5)),
        release("now-v2", 2, published=now - timedelta(minutes=5)),
    ]))

    with pytest.raises(DiscourseError) as error:
        feed.main(["--lifecycle-policy", "--config", str(config), "--state", str(state),
                   "--channels", str(channels)])
    assert error.value.status == 503
    client.create_post.assert_called_once()
    assert client.create_post.call_args.args[0] == 2
    assert feed.load_json(state)["tracking"][feed.key(ACTIVE)]["seen"] == ["2"]


def test_gitlab_release_kept_when_discovery_conflict_refreshes_resume_floor(tmp_path, monkeypatch):
    config, state, channels = (tmp_path / name for name in ("config.yml", "state.json", "channels.json"))
    config.write_text("""releases:
- {repo: org/project, tag_prefix: old-, name: Old, category_id: 1, topic_id: 1}
- {repo: gitlab.com/org/project, name: GitLab, category_id: 2, topic_id: 2}
""")
    gitlab = {"repo": "gitlab.com/org/project", "tag_prefix": "", "topic_id": 2}
    now = datetime.now(timezone.utc)
    floor = now - timedelta(hours=1)
    feed.save_json(state, {"last": {}, "tracking": {feed.key(gitlab): {"seen": []}}})
    client = Mock()
    client.release_urls.return_value = set()
    client.request.side_effect = [
        policy((ASLEEP, True), (gitlab, False)),
        DiscourseError(409, "POST", lifecycle.CANDIDATES),
        policy((ASLEEP, False), ({**gitlab, "resume_since": stamp(floor)}, False), revision=401),
    ]
    monkeypatch.setattr(feed, "DiscourseClient", lambda: client)
    monkeypatch.setattr(feed, "repair_groups", Mock(return_value=[]))
    monkeypatch.setattr(feed, "configured", lambda _: False)
    monkeypatch.setattr(releases, "discovery", lambda _: [
        release("old-v2", 1, published=now - timedelta(minutes=5)),
    ])

    def latest(repo, *, per_page, evidence=False):
        assert repo == gitlab["repo"]
        row = {**release("v2", 2, published=floor - timedelta(days=1)), "repo": repo}
        row.pop("id")
        row.pop("verified_published_at")
        if evidence:
            row["verified_published_at"] = stamp(now - timedelta(minutes=5))
        return [row]

    monkeypatch.setattr(releases, "latest", latest)
    assert feed.main(["--lifecycle-policy", "--config", str(config), "--state", str(state),
                      "--channels", str(channels)]) == 0
    client.create_post.assert_called_once()
    assert client.create_post.call_args.args[0] == 2
    assert feed.load_json(state)["tracking"][feed.key(gitlab)]["seen"] == ["v2"]

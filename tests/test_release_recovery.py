import json
from datetime import datetime, timezone

import httpx
import pytest

from hhf import release_feed as rf
from hhf.discourse import DiscourseClient, DiscourseError
from hhf.sources import releases
from test_release_feed import ENTRY, FakeClient, fetcher, rel


def test_complete_catchup_and_checkpoint_each_post():
    state = {"last": {"o/r": "v1"}}
    client = FakeClient()
    checkpoints = []
    rf.run([ENTRY], state, client, dry_run=False,
           fetch=fetcher([rel(f"v{i}") for i in range(26, 0, -1)]),
           checkpoint=lambda: checkpoints.append(state["last"]["o/r"]))
    assert len(client.posts) == 25 and checkpoints == [f"v{i}" for i in range(2, 27)] + ["v26"]
    assert rf.run([ENTRY], state, client, dry_run=False, fetch=fetcher([rel("v26")])) == 0


def test_empty_repository_activation_posts_its_first_future_release():
    client, state = FakeClient(), {"last": {}}
    rf.run([ENTRY], state, client, dry_run=False, fetch=fetcher([]))
    assert state["tracking"]["o/r"] == {"seen": []}
    rf.run([ENTRY], state, client, dry_run=False, fetch=fetcher([rel("v1")]))
    assert len(client.posts) == 1


def test_missing_legacy_checkpoint_is_visible_and_does_not_advance():
    client, state = FakeClient(), {"last": {"o/r": "missing"}}
    with pytest.raises(RuntimeError):
        rf.run([ENTRY], state, client, dry_run=False, fetch=fetcher([rel("v2")]))
    assert state["last"]["o/r"] == "missing" and not client.posts


def test_existing_forum_release_repairs_state_without_posting_again():
    client, state = FakeClient(), {"last": {"o/r": "v1"}}
    client.release_urls = lambda topic: {rel("v2")["url"]}
    rf.run([ENTRY], state, client, dry_run=False, fetch=fetcher([rel("v2"), rel("v1")]))
    assert state["last"]["o/r"] == "v2" and not client.posts


def test_source_pages_all_results_and_does_not_expose_token(monkeypatch):
    calls = []
    def get(url, **kwargs):
        calls.append(kwargs["params"]["page"])
        page = calls[-1]
        headers = {"link": '<https://api.github.com/repos/o/r/releases?page=2>; rel="next"'} if page == 1 else {}
        return httpx.Response(200, json=[{"id": page, "tag_name": f"v{page}", "html_url": f"https://github.com/o/r/releases/tag/v{page}"}],
                              headers=headers, request=httpx.Request("GET", url))
    monkeypatch.setattr(releases.httpx, "get", get)
    assert len(releases.latest("o/r")) == 2 and calls == [1, 2]
    monkeypatch.setattr(releases.httpx, "get", lambda url, **kwargs: httpx.Response(500, request=httpx.Request("GET", url)))
    with pytest.raises(releases.ReleaseFetchError, match="unavailable"):
        releases.latest("o/r")


def test_partial_channels_are_not_published(tmp_path):
    path = tmp_path / "channels.json"
    rf._save_channels(path, [{"repo": "o/r", "category_id": 1}, {"repo": "o/s", "category_id": 2, "topic_id": 3}])
    assert [row["repo"] for row in json.loads(path.read_text())["releases"]] == ["o/s"]


def test_large_provisioning_batch_is_bounded_without_side_effects(capsys):
    entries = [{"repo": f"o/r{i}", "app_reference": f"app-{i}"} for i in range(2000)]
    rf.bootstrap(entries, None, dry_run=True)
    assert capsys.readouterr().out.count("would create discussion") == 50
    assert all("topic_id" not in entry for entry in entries)


def test_existing_release_feed_runs_even_when_new_channel_provisioning_fails(tmp_path, monkeypatch):
    config, state, channels = tmp_path / "c.yml", tmp_path / "s.json", tmp_path / "channels.json"
    config.write_text("releases:\n- {repo: o/r, category_id: 1, topic_id: 42}\n")
    state.write_text(json.dumps({"last": {"o/r": "v1"}}))
    client = FakeClient()
    monkeypatch.setattr(rf, "DiscourseClient", lambda: client)
    monkeypatch.setattr(rf, "bootstrap", lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("provisioning failed")))
    monkeypatch.setattr(rf.releases, "latest", fetcher([rel("v2"), rel("v1")]))
    with pytest.raises(RuntimeError, match="provisioning failed"):
        rf.main(["--config", str(config), "--state", str(state), "--channels", str(channels)])
    assert len(client.posts) == 1 and json.loads(state.read_text())["last"]["o/r"] == "v2"


def test_first_poll_catches_releases_published_after_channel_activation():
    entry = {**ENTRY, "activated_at": "2026-11-19T10:00:00+00:00"}
    old = {**rel("v1"), "published_at": "2026-11-18T00:00:00+00:00"}
    new = {**rel("v2"), "published_at": "2026-11-19T11:00:00+00:00"}
    client, state = FakeClient(), {"last": {}}
    rf.run([entry], state, client, dry_run=False, fetch=fetcher([new, old]))
    assert len(client.posts) == 1 and "v2" in client.posts[0][1]


def test_2000_channels_resume_in_50_channel_batches(monkeypatch):
    class Client:
        def __init__(self):
            self.categories, self.groups, self.topics, self.watching = [], {}, {}, set()
        def list_categories(self): return list(self.categories)
        def find_category(self, name, parent_category_id): return None
        def get_group(self, name): return self.groups.get(name)
        def upload_file(self, *args, **kwargs): return {"id": 1}
        def ensure_group(self, name, title, **kwargs):
            self.groups[name] = {"id": len(self.groups) + 1}
            return self.groups[name]
        def create_category(self, name, parent_category_id=None, **kwargs):
            row = {"id": len(self.categories) + 1, "name": name, "parent_category_id": parent_category_id}
            self.categories.append(row)
            return row
        def mute_categories_by_default(self, ids): pass
        def find_topic_by_title(self, category_id, title): return self.topics.get((category_id, title))
        def create_topic(self, *, category, title, raw):
            assert (category, title) not in self.topics
            self.topics[(category, title)] = len(self.topics) + 1
            return {"topic_id": self.topics[(category, title)]}
        def set_topic_status(self, *args): pass
        def watch_category_for_group(self, group, category): self.watching.add((group, category))
    monkeypatch.setattr(rf, "_icon_bytes", lambda entry, client: ("icon.png", b"fixture"))
    entries = [{"repo": f"example/app-{i}", "app_reference": f"app-{i}"} for i in range(2000)]
    client = Client()
    for completed in range(50, 2001, 50):
        rf.bootstrap(entries, client, dry_run=False)
        assert sum(bool(entry.get("topic_id")) for entry in entries) == completed
    rf.bootstrap(entries, client, dry_run=False)
    assert len(client.categories) == 2001 and len(client.groups) == 2000
    assert len(client.topics) == 4000 and len(client.watching) == 2000


def test_polling_budget_preserves_a_resumable_cursor():
    client, state = FakeClient(), {"last": {"o/r": "v1"}}
    rf.run([ENTRY], state, client, dry_run=False, budget=0, fetch=fetcher([rel("v2"), rel("v1")]))
    assert state["polling"] == {"next": "o/r", "pending": True} and not client.posts
    rf.run([ENTRY], state, client, dry_run=False, fetch=fetcher([rel("v2"), rel("v1")]))
    assert state["polling"] == {"pending": False} and len(client.posts) == 1


def test_rate_limit_defers_without_advancing_release_state():
    client, state = FakeClient(), {"last": {"o/r": "v1"}}
    def limited(*args, **kwargs): raise releases.ReleaseRateLimit("deferred")
    rf.run([ENTRY], state, client, dry_run=False, fetch=limited)
    assert state["last"]["o/r"] == "v1" and state["polling"]["pending"]
    assert not client.posts


def test_category_discovery_continues_beyond_49_pages():
    def handler(request):
        page = int(request.url.params["page"])
        rows = [{"id": page}] if page <= 75 else []
        return httpx.Response(200, json={"category_list": {"categories": rows}})
    client = DiscourseClient("https://forum.example", "fixture", transport=httpx.MockTransport(handler))
    assert len(client.list_categories()) == 75


def test_retry_recognizes_release_links_after_native_heading_anchors():
    def handler(request):
        if request.url.path == "/t/42.json":
            return httpx.Response(200, json={"post_stream": {"stream": [1]}})
        return httpx.Response(200, json={"post_stream": {"posts": [{"cooked":
            '<h2><a name="heading" href="#heading"></a><strong><a href=\'https://github.com/o/r/releases/tag/v2\'>v2</a></strong></h2>'
            '<p><a href="https://github.com/o/r/releases/tag/mentioned-only">notes</a></p>'}]}})
    client = DiscourseClient("https://forum.example", "fixture", transport=httpx.MockTransport(handler))
    urls = client.release_urls(42)
    assert "https://github.com/o/r/releases/tag/v2" in urls
    assert "https://github.com/o/r/releases/tag/mentioned-only" not in urls


def test_provisioning_and_polling_share_one_job_budget(tmp_path, monkeypatch):
    # A continuation run used to provision for 600s and then poll for another 600s, overrunning the
    # 15-minute job timeout; a timed-out job commits nothing, so every such run was lost.
    config, state, channels = tmp_path / "c.yml", tmp_path / "s.json", tmp_path / "channels.json"
    config.write_text("releases:\n- {repo: o/r, category_id: 1, topic_id: 42}\n")
    state.write_text(json.dumps({"last": {"o/r": "v1"}, "polling": {"next": "o/r", "pending": True}}))
    clock, budgets = [1000.0], {}
    monkeypatch.setattr(rf.time, "monotonic", lambda: clock[0])
    def provision(*args, budget, **kwargs):
        budgets["provision"] = budget
        clock[0] += budget  # provisioning uses its whole share
    def poll(*args, budget, **kwargs):
        budgets["poll"] = budget
        return 0
    monkeypatch.setattr(rf, "DiscourseClient", lambda: FakeClient())
    monkeypatch.setattr(rf, "bootstrap", provision)
    monkeypatch.setattr(rf, "repair_groups", lambda *args, **kwargs: clock.__setitem__(0, clock[0] + 60) or [])
    monkeypatch.setattr(rf, "run", poll)
    rf.main(["--bootstrap", "--continue-poll", "--config", str(config), "--state", str(state), "--channels", str(channels)])
    assert budgets == {"provision": rf.PROVISION_SHARE, "poll": rf.JOB_BUDGET - rf.PROVISION_SHARE - 60}
    assert sum(budgets.values()) + 60 <= rf.JOB_BUDGET < 15 * 60


@pytest.mark.parametrize("resume", [False, True])
def test_deferred_provisioning_does_not_starve_existing_releases(tmp_path, monkeypatch, resume):
    from hhf.discourse import DeadlineReached

    config, state, channels = tmp_path / "releases.yml", tmp_path / "state.json", tmp_path / "channels.json"
    config.write_text("releases:\n- {repo: o/r, category_id: 1, topic_id: 42}\n- {repo: o/new, app_reference: new-app}\n")
    initial_state = {"last": {"o/r": "v1"}}
    if resume:
        initial_state["polling"] = {"next": "o/r", "pending": True}
    state.write_text(json.dumps(initial_state))
    client, clock, provision_deadlines = FakeClient(), [1000.0], []
    monkeypatch.setattr(rf.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(rf, "DiscourseClient", lambda: client)
    monkeypatch.setattr(rf.releases, "latest", fetcher([rel("v2"), rel("v1")]))
    monkeypatch.setattr(rf, "configured", lambda *_: False)
    monkeypatch.setattr(rf, "repair_groups", lambda *_args, **_kwargs: pytest.fail("deferred provisioning must leave polling room"))

    def provision(entries, worker, *, budget, limit, progress, **kwargs):
        assert budget == rf.PROVISION_SHARE
        assert limit == 7
        entries[1].update(category_id=2, provisioning=True)
        progress()
        clock[0] += budget
        provision_deadlines.append(worker.deadline)
        raise DeadlineReached(429, "GET", "/categories.json", "fixture")

    monkeypatch.setattr(rf, "bootstrap", provision)
    args = ["--config", str(config), "--state", str(state), "--channels", str(channels), "--provision-limit", "7"]
    if resume:
        args += ["--bootstrap", "--continue-poll"]
    assert rf.main(args) == 0
    assert client.deadline == 1000.0 + rf.JOB_BUDGET
    assert len(client.posts) == 1 and client.posts[0][0] == 42
    assert provision_deadlines == [1000.0 + rf.PROVISION_SHARE]
    saved = rf.load_json(state)
    assert saved["last"] == {"o/r": "v2"} and saved["polling"] == {"pending": False}
    assert [row["topic_id"] for row in rf.load_json(channels)["releases"]] == [42]
    completed, partial = rf.load_json(tmp_path / "release_provisioning.json")["releases"]
    assert completed["topic_id"] == 42 and partial["category_id"] == 2
    assert partial["provisioning"] is True and "topic_id" not in partial


def test_provision_only_run_keeps_the_full_provisioning_budget(tmp_path, monkeypatch):
    config, state, channels = tmp_path / "c.yml", tmp_path / "s.json", tmp_path / "channels.json"
    config.write_text("releases:\n- {repo: o/r, category_id: 1, topic_id: 42}\n")
    state.write_text(json.dumps({"last": {"o/r": "v1"}}))
    budgets = []
    monkeypatch.setattr(rf, "DiscourseClient", lambda: FakeClient())
    monkeypatch.setattr(rf, "bootstrap", lambda *args, budget, **kwargs: budgets.append(budget))
    monkeypatch.setattr(rf, "run", lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("no poll")))
    assert rf.main(["--bootstrap", "--continue-poll", "--config", str(config), "--state", str(state), "--channels", str(channels)]) == 0
    assert budgets == [600]


def test_polling_defers_inside_a_repository_and_resumes_without_reposting(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(rf.time, "monotonic", lambda: clock[0])
    client, state = FakeClient(), {"last": {"o/r": "v1"}}
    posts = client.create_post
    def slow_post(*args, **kwargs):
        clock[0] += 100  # each post takes 100s against a 150s budget
        return posts(*args, **kwargs)
    client.create_post = slow_post
    releases_ = fetcher([rel("v4"), rel("v3"), rel("v2"), rel("v1")])
    rf.run([ENTRY], state, client, dry_run=False, budget=150, fetch=releases_)
    assert len(client.posts) == 2 and state["last"]["o/r"] == "v3"
    assert state["polling"] == {"next": "o/r", "pending": True}
    rf.run([ENTRY], state, client, dry_run=False, budget=150, fetch=releases_)
    assert len(client.posts) == 3 and state["last"]["o/r"] == "v4" and state["polling"] == {"pending": False}


def test_forum_deadline_defers_polling_and_keeps_the_cursor():
    from hhf.discourse import DeadlineReached
    entries = [ENTRY, {**ENTRY, "repo": "o/s", "topic_id": 43}]
    client, state = FakeClient(), {"last": {"o/r": "v1", "o/s": "v1"}}
    posts, calls = client.create_post, []
    def limited(topic_id, raw):
        calls.append(topic_id)
        if len(calls) == 2:
            raise DeadlineReached(429, "POST", "/posts.json", "")
        return posts(topic_id, raw)
    client.create_post = limited
    rf.run(entries, state, client, dry_run=False, fetch=fetcher([rel("v3"), rel("v2"), rel("v1")]))
    assert len(client.posts) == 1 and state["last"]["o/r"] == "v2"
    assert state["polling"] == {"next": "o/r", "pending": True}  # not advanced to o/s, not cleared
    client.create_post = posts
    rf.run(entries, state, client, dry_run=False, fetch=fetcher([rel("v3"), rel("v2"), rel("v1")]))
    assert [p[1].count("v3") > 0 for p in client.posts].count(True) == 2  # v3 for o/r, then o/s
    assert state["last"] == {"o/r": "v3", "o/s": "v3"} and len(client.posts) == 4


def test_release_history_scan_stops_at_the_client_deadline(monkeypatch):
    from hhf.discourse import DeadlineReached
    calls = []
    def handler(req):
        calls.append(req.url.path)
        return httpx.Response(200, json={"post_stream": {"stream": list(range(50))}})
    client = DiscourseClient("https://forum.example", "k", transport=httpx.MockTransport(handler))
    monkeypatch.setattr("hhf.discourse.time.monotonic", lambda: 100.0)
    client.deadline = 50.0
    with pytest.raises(DeadlineReached):
        client.release_urls(7)
    assert calls == ["/t/7.json"]


def test_deadline_during_category_discovery_is_not_a_failed_run(tmp_path, monkeypatch):
    from hhf.discourse import DeadlineReached
    config, state, channels = tmp_path / "c.yml", tmp_path / "s.json", tmp_path / "channels.json"
    config.write_text("releases:\n- {repo: o/new, app_reference: new-app}\n")
    state.write_text(json.dumps({"last": {}}))
    class Client(FakeClient):
        def list_categories(self):
            raise DeadlineReached(429, "GET", "/categories.json", "")
    monkeypatch.setattr(rf, "DiscourseClient", Client)
    assert rf.main(["--bootstrap", "--config", str(config), "--state", str(state), "--channels", str(channels)]) == 0


def test_category_left_by_a_timed_out_run_is_found_and_reused(monkeypatch):
    # /categories.json stops listing subcategories once a parent has hundreds, so a category a
    # timed-out run created (but never recorded) is missing from list_categories. Creating it
    # again fails with "Category Name has already been taken".
    class Client:
        def __init__(self):
            self.categories = [{"id": 1, "name": rf.PARENT_NAME, "parent_category_id": None},
                               {"id": 2, "name": "app", "parent_category_id": 1}]
            self.topics, self.created = {}, []
        def list_categories(self): return [c for c in self.categories if not c["parent_category_id"]]
        def find_category(self, name, parent_category_id):
            return next((c for c in self.categories if c["name"] == name and c["parent_category_id"] == parent_category_id), None)
        def get_group(self, name): return {"id": 5}
        def create_category(self, name, **kwargs):
            raise DiscourseError(422, "POST", "/categories.json", '{"errors": ["Category Name has already been taken"]}')
        def mute_categories_by_default(self, ids): pass
        def find_topic_by_title(self, category_id, title): return self.topics.get((category_id, title))
        def create_topic(self, *, category, title, raw):
            self.topics[(category, title)] = len(self.topics) + 10
            return {"topic_id": self.topics[(category, title)]}
        def set_topic_status(self, *args): pass
        def watch_category_for_group(self, group, category): pass
    entry = {"repo": "example/app", "app_reference": "app", "provisioning": True}
    rf.bootstrap([entry], Client(), dry_run=False)
    assert entry["category_id"] == 2 and entry["topic_id"] and entry["discussion_topic_id"]
    other = {"repo": "example/gone", "app_reference": "gone"}
    rf.bootstrap([other], Client(), dry_run=False)
    assert other.get("category_id") is None
    assert other["provisioning_error"] == "forum_validation"
    assert other["provisioning_retry"]["retry_after"]
    assert entry["category_id"] == 2 and entry.get("topic_id") and "provisioning" not in entry


def test_find_category_matches_exact_name_under_the_parent():
    from urllib.parse import parse_qs
    seen = []
    pages = {"1": [{"id": 3, "name": "Mumble Server", "parent_category_id": 129},
                   {"id": 4, "name": "Mumble", "parent_category_id": 7}],
             "2": [{"id": 5, "name": "Mumble", "parent_category_id": 129}]}
    def handler(req):
        form = {k: v[0] for k, v in parse_qs(req.content.decode()).items()}
        seen.append((req.method, req.url.path, form))
        return httpx.Response(200, json={"categories": pages.get(form["page"], [])})
    client = DiscourseClient("https://forum.example", "k", transport=httpx.MockTransport(handler))
    assert client.find_category("Mumble", 129)["id"] == 5  # exact match on the second page
    method, path, form = seen[0]
    assert (method, path) == ("POST", "/categories/search.json")
    assert form["term"] == "Mumble" and form["parent_category_id"] == "129"
    seen.clear()
    assert client.find_category("Other", 129) is None and len(seen) == 3  # stops at an empty page


def test_find_topic_by_title_accepts_discourse_capitalisation():
    topics = [{"id": 6776, "title": "Mumble-voip/mumble releases"}, {"id": 6777, "title": "Mumble-voip/mumble discussion"}]
    client = DiscourseClient("https://forum.example", "k", transport=httpx.MockTransport(
        lambda req: httpx.Response(200, json={"topic_list": {"topics": topics}})))
    assert client.find_topic_by_title(747, "mumble-voip/mumble releases") == 6776
    assert client.find_topic_by_title(747, "mumble-voip/mumble discussion") == 6777
    topics.append({"id": 9, "title": "MUMBLE-VOIP/MUMBLE RELEASES"})  # ambiguous: no guess
    assert client.find_topic_by_title(747, "mumble-voip/mumble releases") is None


def test_existing_posts_survive_nineteen_slow_activation_snapshots(tmp_path, monkeypatch):
    config, state, channels = (tmp_path / name for name in ("config.yml", "state.json", "channels.json"))
    fresh = [f"codeberg.org/o/new-{i}" for i in range(19)]
    config.write_text("releases:\n- {repo: o/r, category_id: 1, topic_id: 42}\n" + "".join(
        f"- {{repo: {repo}, app_reference: new-{i}}}\n" for i, repo in enumerate(fresh)
    ))
    state.write_text(json.dumps({"last": {"o/r": "v1"}}))
    clock, client, calls = [1000.0], FakeClient(), []
    monkeypatch.setattr(rf.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(rf, "DiscourseClient", lambda: client)

    def bootstrap(entries, *_args, progress, **_kwargs):
        for i, entry in enumerate(entries[1:]):
            if not entry.get("topic_id") and not entry.get("activation_pending"):
                assert entry["repo"] in rf.load_json(state)["tracking"]
                entry.update(category_id=100 + i, topic_id=200 + i, activated_at="2026-12-08T15:00:00Z")
                entry.pop("provisioning", None)
                progress()

    def latest(repo, **kwargs):
        calls.append(repo)
        if repo == "o/r":
            return [rel("v2"), rel("v1")]
        clock[0] += 45
        return []

    monkeypatch.setattr(rf, "bootstrap", bootstrap)
    monkeypatch.setattr(rf, "repair_groups", lambda *_args, **_kwargs: [])
    monkeypatch.setattr(rf.releases, "latest", latest)
    args = ["--config", str(config), "--state", str(state), "--channels", str(channels)]
    assert rf.main(args) == 0
    assert [post[0] for post in client.posts] == [42]
    assert calls[0] == "o/r" and 0 < len(calls[1:]) < 19
    assert [e["topic_id"] for e in rf.load_json(channels)["releases"]] == [42]
    prepared = set(calls[1:])
    assert set(rf.load_json(state)["tracking"]) == prepared | {"o/r"}
    progress = rf.load_json(tmp_path / "release_provisioning.json")["releases"]
    assert {e["repo"] for e in progress if e.get("activation_pending")} == set(fresh) - prepared
    assert all(e["provisioning"] and "topic_id" not in e for e in progress[1:])

    calls.clear()
    assert rf.main([*args, "--bootstrap", "--continue-poll"]) == 0
    assert calls and set(calls).isdisjoint(prepared | {"o/r"})
    mapped = rf.load_json(channels)["releases"]
    assert {e["repo"] for e in mapped} == prepared | {"o/r"}
    assert rf.load_json(state)["polling"] == {"pending": False}


def test_restart_after_activation_checkpoint_reuses_baseline_and_posts_only_new_release(tmp_path, monkeypatch):
    config, state, channels = (tmp_path / name for name in ("config.yml", "state.json", "channels.json"))
    repo = "codeberg.org/o/new"
    config.write_text(f"releases:\n- {{repo: {repo}, app_reference: new-app}}\n")
    state.write_text(json.dumps({"last": {repo: "v1"}, "tracking": {repo: {"seen": ["1"]}},
                                 "polling": {"pending": True, "next": repo}}))
    rf.save_json(tmp_path / "release_provisioning.json", {"releases": [{
        "repo": repo, "category_id": 60, "topic_id": 61, "discussion_topic_id": 62,
        "activated_at": "2026-12-08T15:00:00Z", "activation_pending": True, "provisioning": True,
    }]})
    client, calls = FakeClient(), []
    monkeypatch.setattr(rf, "DiscourseClient", lambda: client)
    monkeypatch.setattr(rf, "repair_groups", lambda *_args, **_kwargs: [])
    def latest(repo, **kwargs):
        calls.append(repo)
        return [
            {**rel("v2"), "id": 2, "repo": repo, "published_at": "2026-11-18T00:00:00Z"},
            {**rel("v1"), "id": 1, "repo": repo, "published_at": "2026-11-19T00:00:00Z"},
        ]
    monkeypatch.setattr(rf.releases, "latest", latest)

    args = ["--config", str(config), "--state", str(state), "--channels", str(channels)]
    assert not channels.exists()
    assert rf.main(args) == 0
    assert calls == [] and not client.posts
    assert rf.load_json(channels)["releases"][0]["topic_id"] == 61
    assert rf.load_json(channels)["releases"][0]["discussion_topic_id"] == 62
    assert rf.load_json(state)["tracking"][repo]["seen"] == ["1"]

    assert rf.main(args) == 0
    assert len(client.posts) == 1 and client.posts[0][0] == 61 and "v2" in client.posts[0][1]
    assert rf.load_json(state)["tracking"][repo]["seen"] == ["1", "2"]
    assert rf.main(args) == 0
    assert len(client.posts) == 1



def test_parked_unpublished_activation_cannot_take_poll_budget_or_enter_discovery(tmp_path, monkeypatch):
    config, state, channels = (tmp_path / name for name in ("config.yml", "state.json", "channels.json"))
    pending = "codeberg.org/o/new"
    config.write_text(
        f"releases:\n- {{repo: o/r, category_id: 1, topic_id: 42}}\n- {{repo: {pending}, app_reference: new-app}}\n"
    )
    rf.save_json(tmp_path / "release_provisioning.json", {"releases": [{
        "repo": pending, "category_id": 60, "topic_id": 61, "activation_pending": True,
        "activation_retry_after": "2099-01-01T00:00:00Z", "activated_at": "2026-12-08T15:00:00Z",
    }]})
    client = FakeClient()
    discovered, budgets = [], []
    monkeypatch.setattr(rf.time, "monotonic", lambda: 1000.0)
    monkeypatch.setattr(rf, "DiscourseClient", lambda: client)
    monkeypatch.setattr(rf, "repair_groups", lambda *_args, **_kwargs: [])
    monkeypatch.setattr(rf.release_lifecycle, "discover", lambda entries, *_a, **_kw:
                        discovered.extend(e["repo"] for e in entries))
    monkeypatch.setattr(rf, "run", lambda entries, *_a, budget, **_kw:
                        budgets.append((budget, [e["repo"] for e in entries])))
    monkeypatch.setattr(rf.releases, "latest", lambda *_a, **_kw: pytest.fail("parked release check"))
    assert rf.main(["--config", str(config), "--state", str(state), "--channels", str(channels)]) == 0
    assert discovered == ["o/r"] and budgets == [(rf.JOB_BUDGET, ["o/r"])]
    assert [e["repo"] for e in rf.load_json(channels)["releases"]] == ["o/r"]


@pytest.mark.parametrize("repo", ["gitlab.com/o/new", "codeberg.org/o/new"])
def test_new_channel_checkpoints_before_first_forum_write(tmp_path, monkeypatch, repo):
    config, state, channels = (tmp_path / name for name in ("config.yml", "state.json", "channels.json"))
    config.write_text(f"releases:\n- {{repo: {repo}, app_reference: new-app}}\n")
    client, events = FakeClient(), []
    available = [{**rel("old"), "id": 1, "repo": repo}]
    monkeypatch.setattr(rf, "DiscourseClient", lambda: client)
    monkeypatch.setattr(rf, "repair_groups", lambda *_a, **_kw: [])

    def bootstrap(entries, *_a, progress, **_kw):
        for entry in entries:
            if entry.get("topic_id") or entry.get("activation_pending"):
                continue
            events.append("opened")
            assert rf.load_json(state)["tracking"][repo]["seen"] == ["1"]
            entry.update(category_id=20, topic_id=21, activated_at="2026-12-08T12:00:00Z")
            entry.pop("provisioning", None)
            progress()
            available.insert(0, {**rel("new"), "id": 2, "repo": repo,
                                 "published_at": "2020-01-01T00:00:00Z"})

    def latest(_repo, **kwargs):
        events.append("snapshot" if kwargs.get("deadline") is not None else "poll")
        return list(available)

    monkeypatch.setattr(rf, "bootstrap", bootstrap)
    monkeypatch.setattr(rf.releases, "latest", latest)
    args = ["--config", str(config), "--state", str(state), "--channels", str(channels)]
    assert rf.main(args) == 0
    assert events == ["snapshot"] and not rf.load_json(channels)["releases"]
    assert rf.main(args) == 0
    assert events == ["snapshot", "opened", "poll"]
    assert len(client.posts) == 1 and client.posts[0][0] == 21 and "new" in client.posts[0][1]
    assert rf.main(args) == 0
    assert len(client.posts) == 1


def test_already_exposed_gitlab_activation_preserves_verified_new_release(tmp_path, monkeypatch):
    config, state, channels = (tmp_path / name for name in ("config.yml", "state.json", "channels.json"))
    repo = "gitlab.com/o/new"
    config.write_text(f"releases:\n- {{repo: {repo}, app_reference: new-app}}\n")
    rf.save_json(tmp_path / "release_provisioning.json", {"releases": [{
        "repo": repo, "category_id": 20, "topic_id": 21, "provisioning": True,
        "activated_at": "2026-12-08T12:00:00Z", "activation_pending": True,
    }]})
    client = FakeClient()
    monkeypatch.setattr(rf, "DiscourseClient", lambda: client)
    monkeypatch.setattr(rf, "repair_groups", lambda *_a, **_kw: [])
    rows = [
        {**rel("new"), "id": 2, "repo": repo, "published_at": "2020-01-01T00:00:00Z",
         "verified_published_at": "2026-12-08T12:05:00Z"},
        {**rel("old"), "id": 1, "repo": repo, "verified_published_at": "2026-12-08T11:55:00Z"},
    ]

    def latest(_repo, **kwargs):
        if kwargs.get("evidence"):
            return rows
        return [{k: v for k, v in row.items() if k != "verified_published_at"} for row in rows]

    monkeypatch.setattr(rf.releases, "latest", latest)
    args = ["--config", str(config), "--state", str(state), "--channels", str(channels)]
    assert rf.main(args) == 0
    assert rf.load_json(state)["tracking"][repo]["seen"] == ["1"]
    assert rf.main(args) == 0
    assert len(client.posts) == 1 and client.posts[0][0] == 21 and "new" in client.posts[0][1]
    assert rf.main(args) == 0
    assert len(client.posts) == 1


def test_poll_failure_preserves_failure_status_but_saves_activation_checkpoint(tmp_path, monkeypatch):
    config, state, channels = (tmp_path / name for name in ("config.yml", "state.json", "channels.json"))
    repo = "codeberg.org/o/new"
    config.write_text(
        f"releases:\n- {{repo: o/r, category_id: 1, topic_id: 42}}\n- {{repo: {repo}, app_reference: new-app}}\n"
    )
    monkeypatch.setattr(rf, "DiscourseClient", FakeClient)
    monkeypatch.setattr(rf, "bootstrap", lambda *_a, **_kw: None)
    monkeypatch.setattr(rf, "repair_groups", lambda *_a, **_kw: [])
    monkeypatch.setattr(rf.releases, "latest", lambda *_a, **_kw: [])
    def fail(*_args, **_kwargs):
        raise RuntimeError("posting failed for: o/r")
    monkeypatch.setattr(rf, "run", fail)
    with pytest.raises(RuntimeError, match="posting failed"):
        rf.main(["--config", str(config), "--state", str(state), "--channels", str(channels)])
    assert rf.load_json(state)["tracking"][repo] == {"seen": []}


@pytest.mark.parametrize(
    ("repo", "topic_id"),
    [("codeberg.org/o/new", 21), ("codeberg.org/o/new", None), ("gitlab.com/o/new", None)],
)
def test_exposed_activation_without_trustworthy_checkpoint_is_held(tmp_path, monkeypatch, capsys, repo, topic_id):
    config, state, channels = (tmp_path / name for name in ("config.yml", "state.json", "channels.json"))
    config.write_text(f"releases:\n- {{repo: {repo}, app_reference: new-app}}\n")
    progress = tmp_path / "release_provisioning.json"
    rf.save_json(progress, {"releases": [{
        "repo": repo, "category_id": 20, "provisioning": True, "activation_pending": True,
        **({"topic_id": topic_id, "activated_at": "2026-12-08T12:00:00Z"} if topic_id else {}),
    }]})
    monkeypatch.setattr(rf, "DiscourseClient", FakeClient)
    monkeypatch.setattr(rf.releases, "latest", lambda *_a, **_kw: pytest.fail("ambiguous baseline"))
    args = ["--bootstrap", "--config", str(config), "--state", str(state), "--channels", str(channels)]
    assert rf.main(args) == 0
    [entry] = rf.load_json(progress)["releases"]
    assert entry["activation_error"] == "activation_history_ambiguous"
    assert entry["category_id"] == 20 and entry.get("topic_id") == topic_id
    assert entry["provisioning"] and entry["activation_pending"]
    assert repo not in rf.load_json(state).get("tracking", {})
    assert not rf.load_json(channels)["releases"]
    assert "requires review" in capsys.readouterr().err
    assert rf.main(args) == 0
    assert "requires review" not in capsys.readouterr().err


@pytest.mark.parametrize("topic_id", [None, 21])
def test_restored_checkpoint_resumes_partial_forum_setup(tmp_path, monkeypatch, topic_id):
    config, state, channels = (tmp_path / name for name in ("config.yml", "state.json", "channels.json"))
    repo = "codeberg.org/o/new"
    group = "releases-new-app"
    config.write_text(f"releases:\n- {{repo: {repo}, app_reference: new-app, groups: [{group}]}}\n")
    progress = tmp_path / "release_provisioning.json"
    rf.save_json(progress, {"releases": [{
        "repo": repo, "category_id": 20, "provisioning": True,
        "activation_pending": True, "activation_error": "activation_history_ambiguous",
        **({"topic_id": topic_id} if topic_id else {}),
    }]})
    rf.save_json(state, {"last": {}, "tracking": {repo: {"seen": ["old"]}}})

    class Client:
        calls = []

        def list_categories(self):
            return [{"id": 10, "name": rf.PARENT_NAME}]

        def get_group(self, name):
            assert name == group
            return {"id": 5}

        def mute_categories_by_default(self, ids):
            assert ids == [10, 20]

        def find_topic_by_title(self, category_id, title):
            assert category_id == 20
            if title == rf._title({"repo": repo, "app_reference": "new-app"}):
                return 21  # Reuse the forum topic even if its ID was not saved.
            assert title == rf.discussion_title({"repo": repo, "app_reference": "new-app"})
            return 22 if "discussion" in self.calls else None

        def create_topic(self, *, category, title, raw):
            assert category == 20
            assert title == rf.discussion_title({"repo": repo, "app_reference": "new-app"})
            self.calls.append("discussion")
            return {"topic_id": 22}

        def set_topic_status(self, topic, status, value):
            assert topic == 21 and status in {"pinned", "closed"} and value

        def watch_category_for_group(self, name, category):
            assert (name, category) == (group, 20)
            assert not rf.load_json(channels)["releases"]
            self.calls.append("watch")
            if self.calls.count("watch") == 1:
                raise rf.DeadlineReached(429, "POST", "/test", "")

    client = Client()
    monkeypatch.setattr(rf, "DiscourseClient", lambda: client)
    monkeypatch.setattr(rf.releases, "latest", lambda *_a, **_kw: pytest.fail("rebaseline on recovery"))
    args = ["--bootstrap", "--config", str(config), "--state", str(state), "--channels", str(channels)]

    assert rf.main(args) == 0
    assert not rf.load_json(channels)["releases"]
    assert rf.load_json(progress)["releases"][0]["provisioning"]
    assert "activation_error" not in rf.load_json(progress)["releases"][0]
    if topic_id:
        assert client.calls == []
        assert rf.main(args) == 0
        assert not rf.load_json(channels)["releases"]
    assert client.calls == ["discussion", "watch"]
    assert rf.load_json(progress)["releases"][0]["provisioning"]

    assert rf.main(args) == 0
    [mapped] = rf.load_json(channels)["releases"]
    assert (mapped["category_id"], mapped["topic_id"], mapped["discussion_topic_id"]) == (20, 21, 22)
    assert client.calls == ["discussion", "watch", "watch"]
    assert rf.load_json(state)["tracking"][repo]["seen"] == ["old"]

    assert rf.main(args) == 0
    assert client.calls == ["discussion", "watch", "watch"]


@pytest.mark.parametrize("remove_last_attempted", [False, True])
def test_activation_cursor_restarts_after_failures_even_when_config_changes(tmp_path, monkeypatch, remove_last_attempted):
    config, state, channels = (tmp_path / name for name in ("config.yml", "state.json", "channels.json"))
    a, b, c = ("codeberg.org/o/" + name for name in ("a", "b", "c"))
    now = datetime(2026, 12, 8, 12, tzinfo=timezone.utc)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return now

    def set_config(*repos):
        rf.save_json(config, {"releases": [{"repo": repo, "app_reference": f"app-{repo[-1]}"} for repo in repos]})

    calls = []

    def latest(repo, **kwargs):
        calls.append(repo)
        if repo != c:
            raise releases.ReleaseFetchError("temporary refetch failure")
        return []

    monkeypatch.setattr(rf, "datetime", Clock)
    monkeypatch.setattr(rf, "DiscourseClient", FakeClient)
    monkeypatch.setattr(rf, "bootstrap", lambda *_a, **_kw: None)
    monkeypatch.setattr(rf.releases, "latest", latest)
    rf.save_json(state, {"last": {}, "polling": {"pending": True, "next": "o/active"}})
    args = ["--bootstrap", "--provision-limit", "1", "--config", str(config),
            "--state", str(state), "--channels", str(channels)]

    set_config(a, b, c)
    assert rf.main(args) == 0
    assert calls == [a]
    if remove_last_attempted:
        set_config(c, b)
    now += 2 * rf.ACTIVATION_RETRY
    assert rf.main(args) == 0
    assert calls == [a, b]
    now += 2 * rf.ACTIVATION_RETRY
    assert rf.main(args) == 0
    assert calls == [a, b, c]
    assert rf.load_json(state)["tracking"][c] == {"seen": []}
    assert rf.load_json(state)["polling"] == {"pending": True, "next": "o/active"}

    now += 2 * rf.ACTIVATION_RETRY
    assert rf.main(args) == 0
    assert calls[-1] == (b if remove_last_attempted else a)


def test_activation_cursor_survives_a_snapshot_using_the_remaining_budget(tmp_path, monkeypatch):
    a, b = ("codeberg.org/o/" + name for name in ("a", "b"))
    entries = [{"repo": repo, "activation_pending": True, "provisioning": True} for repo in (a, b)]
    path = tmp_path / "state.json"
    state, clock, calls = {"last": {}}, [100], []

    def latest(repo, *, per_page, deadline):
        calls.append((repo, deadline))
        if repo == a:
            clock[0] = deadline
            raise releases.ReleaseFetchError("activation budget exhausted")
        return []

    monkeypatch.setattr(rf.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(rf.releases, "latest", latest)
    rf._initialize_pending(entries, state, deadline=110, limit=2, get_group=FakeClient().get_group,
                           save_state=lambda: rf.save_json(path, state), save_progress=lambda: None)
    assert calls == [(a, 110)]
    assert entries[0]["activation_retry_after"]
    del entries[0]["activation_retry_after"]  # simulate a restart after the retry window has expired
    state = rf.load_json(path)
    rf._initialize_pending(entries, state, deadline=120, limit=1, get_group=FakeClient().get_group,
                           save_state=lambda: rf.save_json(path, state), save_progress=lambda: None)
    assert calls == [(a, 110), (b, 120)]
    assert rf.load_json(path)["tracking"][b] == {"seen": []}


def test_legacy_group_only_activation_holds_release_published_before_recovery(tmp_path, monkeypatch):
    config, state, channels = (tmp_path / name for name in ("config.yml", "state.json", "channels.json"))
    progress = tmp_path / "release_provisioning.json"
    repo = "codeberg.org/o/new"
    legacy = {"repo": repo, "app_reference": "new-app", "groups": ["releases-new-app"]}
    rf.save_json(config, {"releases": [legacy]})

    class Client(FakeClient):
        group = None

        def list_categories(self):
            return [{"id": 10, "name": rf.PARENT_NAME}]

        def get_group(self, name):
            assert name == "releases-new-app"
            return self.group

        def ensure_group(self, name, title, **kwargs):
            self.group = {"id": 50, "name": name, "public_admission": True}
            return self.group

        def create_category(self, *args, **kwargs):
            assert self.group["public_admission"] is True
            raise DiscourseError(422, "POST", "/categories.json", "{}")

        def find_category(self, *args):
            return None

    client = Client()
    monkeypatch.setattr(rf, "_icon_bytes", lambda *_a: None)
    rf.bootstrap([legacy], client, dry_run=False,
                 progress=lambda: rf.save_json(progress, {"releases": [legacy]}))
    [partial] = rf.load_json(progress)["releases"]
    assert partial["provisioning_error"] == "forum_validation"
    assert {"topic_id", "category_id"}.isdisjoint(partial)
    assert client.group["id"] == 50

    # A release becomes available while only the public group exists.
    fetches = []

    def latest(requested, **kwargs):
        fetches.append(requested)
        return [{**rel("v2"), "id": 2, "repo": repo}]

    monkeypatch.setattr(rf, "DiscourseClient", lambda: client)
    monkeypatch.setattr(rf.releases, "latest", latest)
    args = ["--bootstrap", "--config", str(config), "--state", str(state), "--channels", str(channels)]
    assert rf.main(args) == 0
    # A subsequently removed group does not erase known exposure.
    client.group = None
    assert rf.main(args) == 0
    [held] = rf.load_json(progress)["releases"]
    assert held["activation_error"] == "activation_history_ambiguous"
    assert held["provisioning"] and held["activation_pending"]
    assert not fetches and not client.posts
    assert repo not in rf.load_json(state).get("tracking", {})
    assert not rf.load_json(channels)["releases"]


@pytest.mark.parametrize(("status", "body"), [(503, {}), (200, {}), (200, {"group": {}})])
def test_unverified_group_lookup_retries_without_taking_fresh_snapshot(tmp_path, monkeypatch, status, body):
    config, state, channels = (tmp_path / name for name in ("config.yml", "state.json", "channels.json"))
    repo = "gitlab.com/o/new"
    rf.save_json(config, {"releases": [{"repo": repo, "app_reference": "new-app", "groups": ["releases-new-app"]}]})
    progress = tmp_path / "release_provisioning.json"
    now = datetime(2026, 12, 8, 12, tzinfo=timezone.utc)
    checks, snapshots = [], []

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return now

    def handler(request):
        assert request.method == "GET" and request.url.path == "/groups/releases-new-app.json"
        checks.append(request.url.path)
        return httpx.Response(status, json=body)

    client = DiscourseClient("https://forum.example", "fixture-key", transport=httpx.MockTransport(handler))
    monkeypatch.setattr(rf, "DiscourseClient", lambda: client)
    monkeypatch.setattr(rf, "datetime", Clock)
    monkeypatch.setattr(rf.releases, "latest", lambda repo, **_kw: snapshots.append(repo) or [])
    args = ["--bootstrap", "--config", str(config), "--state", str(state), "--channels", str(channels)]
    assert rf.main(args) == 0
    [pending] = rf.load_json(progress)["releases"]
    assert pending["activation_retry_after"] and "activation_error" not in pending
    assert snapshots == []
    assert repo not in rf.load_json(state).get("tracking", {})
    assert rf.main(args) == 0 and len(checks) == 1  # backoff suppresses another lookup

    status, body = 404, {}
    now += 2 * rf.ACTIVATION_RETRY
    assert rf.main(args) == 0
    assert len(checks) == 2 and snapshots == [repo]
    assert rf.load_json(state)["tracking"][repo] == {"seen": []}
    assert not rf.load_json(channels)["releases"]  # no forum resources created during snapshot

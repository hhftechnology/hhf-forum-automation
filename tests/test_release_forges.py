"""GitLab and Forgejo/Gitea release sources next to GitHub."""
import httpx
import pytest

from hhf import release_feed as rf
from hhf.sources import releases


def response(url, rows, next_page=None):
    headers = {"link": f'<{url}?page={next_page}>; rel="next"'} if next_page else {}
    return httpx.Response(200, json=rows, headers=headers, request=httpx.Request("GET", url))


@pytest.mark.parametrize("repo,kind", [
    ("owner/name", "github"),
    ("codeberg.org/readeck/readeck", "forgejo"),
    ("lavaforge.org/spotizerr/spotizerr", "forgejo"),
    ("gitlab.com/rtraceio/web/flink", "gitlab"),
    ("framagit.org/les/gancio", "gitlab"),
])
def test_forge_accepts_allowlisted_hosts(repo, kind):
    assert releases.forge(repo)[0] == kind


@pytest.mark.parametrize("repo", [
    "evil.example/a/b",             # not allowlisted
    "codeberg.org/a/b/c",           # Forgejo has no subgroups
    "gitlab.com/a",                 # no project
    "framagit.org/../admin",        # traversal
    "codeberg.org/a/..",
    "git.sr.ht/~user/repo",         # no releases API
    None,
])
def test_forge_rejects_everything_else(repo):
    assert not releases.valid_repo(repo)


def test_links_follow_the_forge():
    assert releases.releases_url("o/r") == "https://github.com/o/r/releases"
    assert releases.releases_url("gitlab.com/g/s/p") == "https://gitlab.com/g/s/p/-/releases"
    assert releases.releases_url("codeberg.org/o/r") == "https://codeberg.org/o/r/releases"
    assert "(https://codeberg.org/o/r/releases)" in rf.topic_text("codeberg.org/o/r", [])
    assert "(https://framagit.org/g/p)" in rf.discussion_text("framagit.org/g/p", [])


def test_short_titles_name_the_right_forge():
    assert rf._title({"repo": "o/r"}) == "o/r releases on GitHub"
    assert rf._title({"repo": "codeberg.org/o/readeck"}) == "codeberg.org/o/readeck releases"


def test_gitlab_pages_skips_upcoming_and_normalises(monkeypatch):
    calls = []

    def get(url, params=None, **kwargs):
        calls.append((url, params["page"]))
        if params["page"] == 1:
            return response(url, [
                {"tag_name": "v3", "name": "Soon", "upcoming_release": True, "released_at": "2099-01-01T00:00:00Z"},
                {"tag_name": "v2", "name": "Two", "description": "notes", "released_at": "2026-11-05T15:20:56.824+01:00",
                 "_links": {"self": "https://framagit.org/g/p/-/releases/v2"}},
            ], next_page=2)
        return response(url, [{"tag_name": "v1", "released_at": "2026-01-01T00:00:00Z",
                               "_links": {"self": "https://evil.example/x"}}])

    monkeypatch.setattr(releases.httpx, "get", get)
    rows = releases.latest("framagit.org/g/p")
    assert calls == [("https://framagit.org/api/v4/projects/g%2Fp/releases", 1),
                     ("https://framagit.org/api/v4/projects/g%2Fp/releases", 2)]
    assert [r["tag"] for r in rows] == ["v2", "v1"]
    assert rows[0] == {"repo": "framagit.org/g/p", "tag": "v2", "name": "Two",
                       "url": "https://framagit.org/g/p/-/releases/v2", "published_at": "2026-11-05T14:20:56.824000+00:00",
                       "prerelease": False, "body": "notes"}
    assert "id" not in rows[0]  # the tag is the identity
    assert rows[1]["url"] == "https://framagit.org/g/p/-/releases/v1"  # off-host link replaced


def test_forgejo_skips_drafts_and_stops_on_empty_page(monkeypatch):
    def get(url, params=None, **kwargs):
        assert url == "https://codeberg.org/api/v1/repos/o/r/releases" and params["limit"] == 50
        if params["page"] == 1:
            return response(url, [
                {"id": 9, "tag_name": "v2", "draft": True},
                {"id": 8, "tag_name": "v1", "name": "", "prerelease": True, "html_url": "https://codeberg.org/o/r/releases/tag/v1",
                 "published_at": "2026-11-21T17:42:45+01:00", "body": "b"},
            ], next_page=2)
        return response(url, [], next_page=3)

    monkeypatch.setattr(releases.httpx, "get", get)
    assert releases.latest("codeberg.org/o/r") == [
        {"repo": "codeberg.org/o/r", "id": 8, "tag": "v1", "name": "v1", "url": "https://codeberg.org/o/r/releases/tag/v1",
         "published_at": "2026-11-21T16:42:45.000000+00:00", "prerelease": True, "body": "b"}]


def test_forge_failures_and_rate_limits(monkeypatch):
    monkeypatch.setattr(releases.httpx, "get", lambda url, **kw: httpx.Response(403, request=httpx.Request("GET", url)))
    with pytest.raises(releases.ReleaseFetchError, match="Codeberg releases unavailable"):
        releases.latest("codeberg.org/o/r")
    monkeypatch.setattr(releases.httpx, "get",
                        lambda url, **kw: httpx.Response(429, headers={"retry-after": "120"}, request=httpx.Request("GET", url)))
    with pytest.raises(releases.ReleaseRateLimit, match="framagit.org rate limit"):
        releases.latest("framagit.org/g/p")


def test_validate_accepts_forge_entries_and_rejects_unknown_hosts():
    entry = {"repo": "codeberg.org/readeck/readeck", "name": "Readeck", "groups": ["releases-readeck"],
             "app_reference": "readeck"}
    rf.validate([entry])
    with pytest.raises(ValueError, match="invalid release repo"):
        rf.validate([{**entry, "repo": "evil.example/readeck/readeck"}])


class Poster:
    def __init__(self):
        self.posts = []

    def create_post(self, topic_id, raw):
        self.posts.append(raw)


def row(tag, at, rid=None):
    r = {"repo": "codeberg.org/o/r", "tag": tag, "name": tag, "url": f"https://codeberg.org/o/r/releases/tag/{tag}",
         "published_at": at, "prerelease": False, "body": tag}
    if rid is not None:
        r["id"] = rid
    return r


FORGE = {"repo": "codeberg.org/o/r", "category_id": 1, "topic_id": 9, "groups": [], "include_prereleases": False}


def test_times_compare_as_moments_within_one_second():
    # Activation at .150 in the same second: .100 is history, .200 is new, whatever the string forms.
    entry = {**FORGE, "activated_at": "2026-12-02T12:00:00.150000+00:00"}
    rows = [row("a-v2", "2026-12-02T12:00:00.200000+00:00"), row("z-v3", "2026-12-02T12:00:00Z")]
    c, state = Poster(), {"last": {}}
    rf.run([entry], state, c, dry_run=False, fetch=lambda repo, per_page=100: rows)
    assert len(c.posts) == 1 and "a-v2" in c.posts[0]
    # Pending releases post in time order, not tag order.
    rows = [row("a-v5", "2026-12-03T12:00:00.200000+00:00"), row("z-v4", "2026-12-03T12:00:00.100Z")] + rows
    c.posts.clear()
    rf.run([entry], state, c, dry_run=False, fetch=lambda repo, per_page=100: rows)
    assert ["z-v4" in c.posts[0], "a-v5" in c.posts[1]] == [True, True]


def test_activation_baseline_catches_a_release_dated_before_activation():
    # Forgejo dates a release made from an older tag with the tag's time.
    state = {"last": {}}
    before = [row("v1", "2026-11-01T00:00:00Z", 1)]
    entry = {**FORGE, "activated_at": "2026-12-02T00:00:00+00:00"}
    rf.seed_baselines([entry, {**FORGE, "repo": "o/github"}], state, fetch=lambda repo, per_page=100: before)
    assert state["tracking"] == {"codeberg.org/o/r": {"seen": ["1"]}} and state["last"] == {"codeberg.org/o/r": "v1"}
    later = [row("v2", "2026-11-15T00:00:00Z", 2)] + before  # published after activation, tagged before
    c = Poster()
    rf.run([entry], state, c, dry_run=False, fetch=lambda repo, per_page=100: later)
    assert len(c.posts) == 1 and "v2" in c.posts[0]


def test_activation_baseline_failure_falls_back_to_first_poll(monkeypatch):
    def broken(repo, per_page=100):
        raise releases.ReleaseFetchError("down")
    state = {"last": {}}
    rf.seed_baselines([FORGE], state, fetch=broken)
    assert state == {"last": {}}


def test_github_release_list_retries_a_server_error(monkeypatch):
    calls = []

    def get(url, **kw):
        calls.append(url)
        if len(calls) == 1:
            return httpx.Response(502, request=httpx.Request("GET", url))
        return response(url, [{"id": 1, "tag_name": "v1", "html_url": "https://github.com/o/r/releases/tag/v1"}])

    monkeypatch.setattr(releases.httpx, "get", get)
    monkeypatch.setattr(releases.time, "sleep", lambda s: None)
    assert [r["tag"] for r in releases.latest("o/r")] == ["v1"]
    assert len(calls) == 2


def test_persistent_server_error_names_its_status(monkeypatch):
    monkeypatch.setattr(releases.httpx, "get", lambda url, **kw: httpx.Response(504, request=httpx.Request("GET", url)))
    monkeypatch.setattr(releases.time, "sleep", lambda s: None)
    with pytest.raises(releases.ReleaseFetchError, match="HTTPStatusError 504"):
        releases.latest("o/r")


def test_catalogue_icon_is_fetched_with_the_forum_as_referer(monkeypatch):
    seen = {}

    class Response:
        status_code = 200
        headers = {"content-type": "image/png"}

        def __enter__(self): return self
        def __exit__(self, *args): pass
        def raise_for_status(self): pass
        def iter_bytes(self): yield b"png"

    def stream(method, url, **kwargs):
        seen.update(url=url, **kwargs)
        return Response()

    class Client:
        base_url = "https://forum.example.org"

        def get_app_icon(self, reference):
            return "https://r2.hhf.technology/v1/icons/sabnzbd.png?sig=x"

    monkeypatch.setattr(rf.httpx, "stream", stream)
    assert rf._icon_bytes({"repo": "sabnzbd/sabnzbd", "app_reference": "sabnzbd"}, Client())[1] == b"png"
    assert seen["headers"] == {"Referer": "https://forum.example.org/"}


def test_describe_names_the_status_of_an_icon_download():
    request = httpx.Request("GET", "https://r2.hhf.technology/v1/icons/a.png")
    exc = httpx.HTTPStatusError("forbidden", request=request, response=httpx.Response(403, request=request))
    assert rf._describe(exc) == "HTTPStatusError 403 on GET r2.hhf.technology"



def test_activation_snapshot_checks_deadline_before_fetching_a_second_page(monkeypatch):
    clock, calls = [20.0], []
    monkeypatch.setattr(releases.time, "monotonic", lambda: clock[0])

    def get(url, **kwargs):
        calls.append((kwargs["params"]["page"], kwargs["timeout"]))
        clock[0] = 24.0
        return httpx.Response(200, json=[{"id": 1, "tag_name": "v1"}],
                              headers={"Link": '<https://codeberg.org/page2>; rel="next"'},
                              request=httpx.Request("GET", url))

    monkeypatch.setattr(releases.httpx, "get", get)
    with pytest.raises(releases.ReleaseFetchError, match="activation snapshot deadline"):
        releases.latest("codeberg.org/o/r", deadline=24.0)
    assert calls == [(1, 1.0)]

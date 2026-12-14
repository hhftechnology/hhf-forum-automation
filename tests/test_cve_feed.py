"""CVE feed: latest-release lookup (tag fallback, failure reasons) and
NVD retries. The script lives outside the package, so it is loaded by
path."""
import importlib.util
from pathlib import Path
import sys
from unittest.mock import patch

import pytest

requests = pytest.importorskip("requests")

SCRIPT = Path(__file__).resolve().parents[1] / "security" / "scripts" / "cve_feed.py"
spec = importlib.util.spec_from_file_location("cve_feed", SCRIPT)
cve = importlib.util.module_from_spec(spec)
with patch.object(sys, "path", [str(SCRIPT.parent), *sys.path]):
    spec.loader.exec_module(cve)


class Resp:
    def __init__(self, status, body=None):
        self.status_code = status
        self._body = body

    def json(self):
        return self._body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(response=self)


def route(monkeypatch, table):
    """Answer requests.get by URL suffix; record the calls."""
    calls = []

    def fake_get(url, **kwargs):
        calls.append(url)
        for suffix, resp in table.items():
            if url.endswith(suffix):
                return resp() if callable(resp) else resp
        raise AssertionError(f"unexpected GET {url}")

    monkeypatch.setattr(cve.requests, "get", fake_get)
    return calls


def test_latest_release_uses_the_release_tag(monkeypatch):
    calls = route(monkeypatch, {"/releases/latest": Resp(200, {"tag_name": "v8.8.3"})})
    assert cve.fetch_latest_release("o", "r", False, "t") == ("8.8.3", None)
    assert len(calls) == 1


def test_latest_release_strips_the_tag_prefix(monkeypatch):
    route(monkeypatch, {"/releases/latest": Resp(200, {"tag_name": "n8n@3.4.1"})})
    assert cve.fetch_latest_release("o", "r", False, "t", "n8n@") == ("3.4.1", None)


def test_repo_without_releases_falls_back_to_the_highest_tag(monkeypatch):
    route(monkeypatch, {
        "/releases/latest": Resp(404),
        "/tags": Resp(200, [{"name": "v2.10.0-rc.1"}, {"name": "v2.9.1"},
                            {"name": "nightly"}, {"name": "v2.10.0"},
                            {"name": "v2.4.0"}]),
    })
    assert cve.fetch_latest_release("o", "r", False, "t") == ("2.10.0", None)


def test_tag_fallback_skips_prereleases_unless_tracked(monkeypatch):
    tags = Resp(200, [{"name": "v3.0.0-beta.2"}, {"name": "v2.9.1"}])
    route(monkeypatch, {"/releases/latest": Resp(404), "/tags": tags})
    assert cve.fetch_latest_release("o", "r", False, "t") == ("2.9.1", None)
    route(monkeypatch, {"/releases": Resp(200, []), "/tags": tags})
    assert cve.fetch_latest_release("o", "r", True, "t") == ("3.0.0-beta.2", None)


def test_unparseable_release_tag_tries_tags_then_fails(monkeypatch):
    route(monkeypatch, {
        "/releases/latest": Resp(200, {"tag_name": "Spring release"}),
        "/tags": Resp(200, [{"name": "latest"}]),
    })
    assert cve.fetch_latest_release("o", "r", False, "t") == (
        None, "unparseable_tag")


def test_failures_return_a_reason(monkeypatch):
    route(monkeypatch, {"/releases/latest": Resp(404), "/tags": Resp(200, [])})
    assert cve.fetch_latest_release("o", "r", False, "t") == (None, "no_version_tag")
    route(monkeypatch, {"/releases/latest": Resp(403)})
    assert cve.fetch_latest_release("o", "r", False, "t") == (None, "http_403")

    def boom():
        raise requests.ConnectionError("down")

    route(monkeypatch, {"/releases/latest": boom})
    assert cve.fetch_latest_release("o", "r", False, "t") == (None, "ConnectionError")


def test_snipe_it_style_fix_archives_against_the_latest_release():
    # CVE-2026-55462: fixed in 8.6.2, Snipe-IT is on 8.8.3.
    assert cve.version_gte("8.8.3", "8.6.2") is True


def test_nvd_retries_rate_limits_and_outages(monkeypatch):
    monkeypatch.setattr(cve.time, "sleep", lambda s: None)
    answers = [Resp(503), Resp(403), Resp(200, {"vulnerabilities": [{"cve": {}}],
                                                "totalResults": 1, "startIndex": 0})]
    monkeypatch.setattr(cve.requests, "get", lambda *a, **k: answers.pop(0))
    assert cve._nvd_query({"startIndex": 0}, None) == [{"cve": {}}]
    assert answers == []


def test_nvd_gives_up_after_the_last_retry(monkeypatch):
    monkeypatch.setattr(cve.time, "sleep", lambda s: None)
    monkeypatch.setattr(cve.requests, "get", lambda *a, **k: Resp(503))
    with pytest.raises(requests.HTTPError):
        cve._nvd_query({"startIndex": 0}, None)


def _feed_root(tmp_path, latest_release):
    """A one-app feed: Snipe-IT with an open CVE fixed in 8.6.2 and a
    stored latest_release from an earlier run."""
    import json
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "releases.yml").write_text(
        "releases:\n- name: Snipe-IT\n  repo: grokability/snipe-it\n"
        "  app_reference: snipe-it\n  include_prereleases: false\n")
    sec = tmp_path / "security"
    (sec / "runs").mkdir(parents=True)
    (sec / "runs" / "2026-11-30.json").write_text(json.dumps({
        "schema_version": 1, "date": "2026-11-30",
        "inventory_delta": {"added": ["snipe-it"], "removed": []},
        "summary": {"new": 0, "updated": 0, "archived": 0},
        "state_after": {"open": 1, "kev_open": 0}}))
    adv = cve.new_advisory(
        adv_id="CVE-2026-55462", aliases=[], source="nvd", confidence="cpe",
        severity="MEDIUM", score=5.0, kev=False, title="t", summary="s",
        affected="< 8.6.2", fixed_in="8.6.2", latest_release=latest_release,
        workaround=None, links=[], published="2026-11-30",
        first_seen="2026-11-30", references={})
    (sec / "latest.json").write_text(json.dumps({"schema_version": 1, "apps": {"snipe-it": {
        "app_reference": "snipe-it", "name": "Snipe-IT",
        "repo": "grokability/snipe-it", "open": [adv], "archived": [],
        "latest_release": latest_release}}, "removed_apps": {}}))
    (tmp_path / "nvd.json").write_text("[]")
    return tmp_path


def _run(monkeypatch, root, lookup):
    import json
    import sys
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(cve, "fetch_latest_release", lookup)
    monkeypatch.setattr(sys, "argv", [
        "cve_feed", "--root", str(root), "--from-file", str(root / "nvd.json"),
        "--date", "2026-12-01", "--no-kev", "--no-osv", "--no-ghsa"])
    cve.main()
    return cve.load_state(root / "security")["apps"]["snipe-it"]


def test_failed_lookup_never_archives_on_a_stored_version(monkeypatch, tmp_path):
    root = _feed_root(tmp_path, "8.8.3")
    entry = _run(monkeypatch, root, lambda *a, **k: (None, "http_403"))
    assert [a["id"] for a in entry["open"]] == ["CVE-2026-55462"]
    assert entry["latest_release"] == "8.8.3"
    assert entry["latest_release_error"] == "http_403"


def test_successful_lookup_archives_a_fixed_cve(monkeypatch, tmp_path):
    root = _feed_root(tmp_path, None)
    entry = _run(monkeypatch, root, lambda *a, **k: ("8.8.3", None))
    assert entry["open"] == []
    assert [(a["id"], a["archive_reason"]) for a in entry["archived"]] == [
        ("CVE-2026-55462", "fixed_in_latest")]
    assert entry["latest_release_checked"] == "2026-12-01"
    assert "latest_release_error" not in entry


def test_skipped_lookup_records_its_reason_on_the_app(monkeypatch, tmp_path):
    root = _feed_root(tmp_path, "8.8.3")
    monkeypatch.setitem(cve.GH_API_REQUESTS, "count", cve.GH_REQUEST_LIMIT)
    entry = _run(monkeypatch, root, lambda *a, **k: ("9.0.0", None))
    assert entry["latest_release_error"] == "budget"
    assert entry["latest_release"] == "8.8.3"
    assert [a["id"] for a in entry["open"]] == ["CVE-2026-55462"]


def test_ghsa_scan_stops_while_latest_release_lookups_still_fit(monkeypatch):
    # Each repo returns one advisory, so each adds an app to look up.
    monkeypatch.setitem(cve.GH_API_REQUESTS, "count", 0)
    monkeypatch.setattr(cve, "GH_REQUEST_LIMIT", 40)
    monkeypatch.setattr(cve, "GHSA_REQUEST_BUDGET", 1000)

    def fake_ghsa(owner, slug, token, **kwargs):
        cve.GH_API_REQUESTS["count"] += 1
        return [{"ghsa_id": f"GHSA-{slug}", "state": "published"}], None

    monkeypatch.setattr(cve, "fetch_ghsa", fake_ghsa)
    monkeypatch.setattr(cve, "fetch_repo_private",
                        lambda *a: cve.GH_API_REQUESTS.update(
                            count=cve.GH_API_REQUESTS["count"] + 1) or False)
    monkeypatch.setattr(cve, "ghsa_to_advisory", lambda item, *a: dict(item))
    repos = [("o", f"r{i}") for i in range(20)]
    apps = {f"o/r{i}": [{"app_reference": f"r{i}"}] for i in range(20)}
    lookups = {"already-open"}
    incoming = {}
    _, _, next_index, scanned, budget_hit, _ = cve.scan_ghsa(
        repos, "t", apps, set(), incoming, {}, "2026-12-01", 0, set(),
        lookup_keys=lookups)
    assert budget_hit is True
    assert next_index == scanned < len(repos)
    # What is left covers a lookup for every app with advisories.
    left = cve.GH_REQUEST_LIMIT - cve.GH_API_REQUESTS["count"]
    assert left >= cve.LOOKUP_COST * len(lookups)
    assert lookups == {"already-open"} | {f"r{i}" for i in range(scanned)}


def _ghsa(published, **kw):
    return dict({"id": "GHSA-x", "source": "ghsa", "published": published,
                 "kev": False}, **kw)


def test_old_ghsa_found_for_the_first_time_without_a_version_is_historical():
    run = "2026-12-01"
    assert cve.is_historical(_ghsa("2024-03-01"), "app", set(), {}, run)
    # Recent, or known exploited: stays open.
    assert not cve.is_historical(_ghsa("2026-06-01"), "app", set(), {}, run)
    assert not cve.is_historical(_ghsa("2024-03-01", kev=True), "app",
                                 set(), {}, run)
    # Already open before this run: age alone never archives it.
    assert not cve.is_historical(_ghsa("2024-03-01"), "app",
                                 {("GHSA-x", "app")}, {}, run)
    # A version was found: fixed_in_latest decides instead.
    assert not cve.is_historical(_ghsa("2024-03-01"), "app", set(),
                                 {"app": "2.0.0"}, run)
    # Other sources and missing dates stay open.
    assert not cve.is_historical(_ghsa("2024-03-01", source="nvd"), "app",
                                 set(), {}, run)
    assert not cve.is_historical(_ghsa(""), "app", set(), {}, run)


def test_first_ghsa_scan_files_old_advisories_under_past(monkeypatch, tmp_path):
    import json
    import sys
    root = _feed_root(tmp_path, "8.8.3")

    def old(adv_id, published, fixed_in):
        return cve.new_advisory(
            adv_id=adv_id, aliases=[], source="ghsa", confidence="ghsa",
            severity="HIGH", score=7.5, kev=False, title="t", summary="s",
            affected="<", fixed_in=fixed_in, latest_release=None,
            workaround=None, links=[], published=published,
            first_seen="2026-12-01", references={})

    def fake_scan(repos, token, apps_by_repo, ignore, incoming, *a, **k):
        incoming[("GHSA-2345-2345-2345", "snipe-it")] = old("GHSA-2345-2345-2345", "2022-05-01", None)
        incoming[("GHSA-3456-3456-3456", "snipe-it")] = old("GHSA-3456-3456-3456", "2026-11-20", None)
        return 2, None, len(repos), len(repos), False, 0

    monkeypatch.setattr(cve, "scan_ghsa", fake_scan)
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(cve, "fetch_latest_release",
                        lambda *a, **k: (None, "http_403"))
    monkeypatch.setattr(sys, "argv", [
        "cve_feed", "--root", str(root), "--from-file", str(root / "nvd.json"),
        "--date", "2026-12-01", "--no-kev", "--no-osv"])
    cve.main()
    entry = cve.load_state(root / "security")["apps"]["snipe-it"]
    assert sorted(a["id"] for a in entry["open"]) == [
        "CVE-2026-55462", "GHSA-3456-3456-3456"]
    assert [(a["id"], a["archive_reason"]) for a in entry["archived"]] == [
        ("GHSA-2345-2345-2345", "historical")]


def test_a_known_version_settles_historical_advisories():
    def hist(adv_id, fixed_in):
        return {"id": adv_id, "fixed_in": fixed_in, "status": "archived",
                "archived_at": "2026-12-01", "archive_reason": "historical"}

    other = dict(hist("CVE-old", "1.0.0"), archive_reason="withdrawn")
    entry = {"open": [], "archived": [
        hist("GHSA-fixed", "1.5.0"), hist("GHSA-unfixed", "2.0.0"),
        hist("GHSA-nofix", None), other]}
    events = cve.settle_historical("app", entry, "1.6.0", "2026-12-03")
    assert sorted(e["id"] for e in events) == ["GHSA-nofix", "GHSA-unfixed"]
    assert all(e["reopened"] for e in events)
    assert sorted(a["id"] for a in entry["open"]) == ["GHSA-nofix",
                                                     "GHSA-unfixed"]
    assert all(a["status"] == "open" and a["archive_reason"] is None
               and a["latest_release"] == "1.6.0" for a in entry["open"])
    assert [(a["id"], a["archive_reason"], a["archived_at"])
            for a in entry["archived"]] == [
        ("GHSA-fixed", "fixed_in_latest", "2026-12-01"),
        ("CVE-old", "withdrawn", "2026-12-01")]
    assert not cve.has_historical(entry)


def test_historical_advisories_reopen_once_the_app_has_a_version(
        monkeypatch, tmp_path):
    import json
    root = _feed_root(tmp_path, None)
    latest = root / "security" / "latest.json"
    state = json.loads(latest.read_text())
    state["apps"]["snipe-it"]["archived"] = [{
        **state["apps"]["snipe-it"]["open"][0], "id": "GHSA-4567-4567-4567",
        "source": "ghsa", "fixed_in": "9.0.0", "status": "archived",
        "archived_at": "2026-11-30", "archive_reason": "historical"}]
    latest.write_text(json.dumps(state))
    entry = _run(monkeypatch, root, lambda *a, **k: ("8.8.3", None))
    assert [a["id"] for a in entry["open"]] == ["GHSA-4567-4567-4567"]
    assert [(a["id"], a["archive_reason"]) for a in entry["archived"]] == [
        ("CVE-2026-55462", "fixed_in_latest")]


def test_only_the_current_copy_of_a_historical_advisory_decides():
    old = {"id": "GHSA-a", "fixed_in": "2.0.0", "status": "archived",
           "archived_at": "2026-12-01", "last_seen": "2026-12-01",
           "archive_reason": "historical"}
    corrected = dict(old, fixed_in="1.5.0", archived_at="2026-12-02",
                     last_seen="2026-12-02")
    entry = {"open": [], "archived": [corrected, old]}
    assert cve.settle_historical("app", entry, "1.6.0", "2026-12-03") == []
    assert entry["open"] == []
    assert [(a["fixed_in"], a["archive_reason"]) for a in entry["archived"]] \
        == [("1.5.0", "fixed_in_latest")]
    # The other way round: the current copy is not fixed, so it reopens.
    # (fresh copies: the first call relabelled `corrected` in place)
    entry = {"open": [], "archived": [
        dict(old, archived_at="2026-12-02"),
        dict(old, fixed_in="1.5.0", last_seen="2026-12-02")]}
    events = cve.settle_historical("app", entry, "1.6.0", "2026-12-03")
    assert [(e["id"], e["fixed_in"]) for e in events] == [("GHSA-a", "2.0.0")]
    assert entry["archived"] == []


def test_withdrawn_or_ignored_historical_advisories_never_reopen():
    hist = {"id": "CVE-1", "fixed_in": None, "status": "archived",
            "archived_at": "2026-12-01", "archive_reason": "historical"}
    entry = {"open": [], "archived": [hist, dict(hist, id="CVE-2")]}
    # Day 1: NVD rejects CVE-1 and CVE-2 is ignored, version unknown.
    cve.relabel_historical("app", entry, {("CVE-2", "app")}, {"CVE-1"})
    assert [a["archive_reason"] for a in entry["archived"]] == [
        "withdrawn", "ignored"]
    # Day 2: a version appears and the withdrawal is out of the window.
    cve.relabel_historical("app", entry, set(), set())
    assert cve.settle_historical("app", entry, "1.0.0", "2026-12-02") == []
    assert entry["open"] == []


def test_ghsa_pages_stop_before_the_lookup_reservation(monkeypatch):
    monkeypatch.setitem(cve.GH_API_REQUESTS, "count", 0)
    pages = []

    class Page:
        status_code = 200

        def __init__(self, n):
            self.n = n
            self.headers = {"Link": f'<https://x/p{n + 1}>; rel="next"'}

        def json(self):
            return [{"ghsa_id": f"GHSA-{self.n}"}]

        def raise_for_status(self):
            pass

    def fake_get(url, **kwargs):
        pages.append(url)
        return Page(len(pages))

    monkeypatch.setattr(cve.requests, "get", fake_get)
    items, err = cve.fetch_ghsa("o", "r", "t", max_pages=3)
    assert err == cve.GHSA_PAGE_BUDGET
    assert len(items) == 3 and len(pages) == 3


def test_returning_archived_ghsa_is_not_historical(monkeypatch, tmp_path):
    import json
    import sys
    root = _feed_root(tmp_path, None)
    latest = root / "security" / "latest.json"
    state = json.loads(latest.read_text())
    old = cve.new_advisory(
        adv_id="GHSA-5678-5678-5678", aliases=[], source="ghsa", confidence="ghsa",
        severity="HIGH", score=7.5, kev=False, title="t", summary="s",
        affected="<", fixed_in="9.0.0", latest_release=None,
        workaround=None, links=[], published="2022-05-01",
        first_seen="2026-11-30", references={})
    state["apps"]["snipe-it"]["archived"] = [
        dict(old, status="archived", archived_at="2026-11-30",
             archive_reason="fixed_in_latest")]
    latest.write_text(json.dumps(state))

    def fake_scan(repos, token, apps_by_repo, ignore, incoming, *a, **k):
        # Returns with a material change: a new fixed version.
        incoming[("GHSA-5678-5678-5678", "snipe-it")] = dict(old, fixed_in="9.1.0")
        return 1, None, len(repos), len(repos), False, 0

    monkeypatch.setattr(cve, "scan_ghsa", fake_scan)
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(cve, "fetch_latest_release",
                        lambda *a, **k: (None, "http_403"))
    monkeypatch.setattr(sys, "argv", [
        "cve_feed", "--root", str(root), "--from-file", str(root / "nvd.json"),
        "--date", "2026-12-01", "--no-kev", "--no-osv"])
    cve.main()
    entry = cve.load_state(root / "security")["apps"]["snipe-it"]
    assert "GHSA-5678-5678-5678" in [a["id"] for a in entry["open"]]
    assert all(a["archive_reason"] != "historical" for a in entry["archived"])


def test_ghsa_fixed_version_from_the_repository_advisory_api():
    def adv(vuln):
        item = {"ghsa_id": "GHSA-5fhj-4377-xc89", "vulnerabilities": [vuln]}
        return cve.ghsa_to_advisory(item, "2026-12-03", {})

    def fixed(vuln):
        return adv(vuln)["fixed_in"]

    # Pangolin: the repository API names the fix in patched_versions.
    assert fixed({"vulnerable_version_range": "< 1.27.2",
                  "patched_versions": "1.27.2"}) == "1.27.2"
    assert fixed({"patched_versions": ">= 1.27.2"}) == "1.27.2"
    assert fixed({"first_patched_version": {"identifier": "3.1.0"}}) == "3.1.0"
    assert fixed({"first_patched_version": "3.1.0"}) == "3.1.0"
    # Whole versions only: pre-release and build parts are kept.
    assert fixed({"patched_versions": "1.3.1-webdav-2"}) == "1.3.1-webdav-2"
    assert fixed({"patched_versions": "1.2.3+build.7"}) == "1.2.3+build.7"
    # Several branches: the highest is fixed_in, all are listed.
    multi = adv({"patched_versions": "1.2.3, 2.0.1"})
    assert multi["fixed_in"] == "2.0.1"
    assert multi["fixed_branches"] == ["1.2.3", "2.0.1"]
    assert "1.2.3" in multi["remediation"]["text"]
    # No patched version: only a strict upper bound implies it.
    assert fixed({"vulnerable_version_range": "< 1.27.2"}) == "1.27.2"
    assert fixed({"vulnerable_version_range": ">= 1.0.0, < 1.4.0"}) == "1.4.0"
    assert fixed({"vulnerable_version_range": "<= 1.4.0"}) is None
    assert fixed({"vulnerable_version_range": "<=6.4"}) is None
    # Commit cutoffs and text never become versions.
    assert fixed({"vulnerable_version_range": "< 23adbb8"}) is None
    assert fixed({"patched_versions": "none"}) is None


def test_ghsa_exclusive_patch_bound_is_a_fix_after_that_release():
    # BigBlueButton GHSA-cxv9-p5x8-7qrr: patched "> 3.0.41, > 4.0.3".
    item = {"ghsa_id": "GHSA-cxv9-p5x8-7qrr", "vulnerabilities": [
        {"vulnerable_version_range": "<= 4.0.3",
         "patched_versions": "> 3.0.41, > 4.0.3"}]}
    a = cve.ghsa_to_advisory(item, "2026-12-03", {})
    # Never read as inclusive: 4.0.3 itself is still vulnerable.
    assert a["fixed_in"] is None
    assert a["fixed_after"] == ["3.0.41", "4.0.3"]
    assert a["remediation"]["action"] == "upgrade"
    assert a["remediation"]["text"] == (
        "Upgrade to a release after 4.0.3. "
        "On the 3.0 line, a release after 3.0.41 is also fixed.")
    assert cve.fixed_by(a, "4.0.3") is False
    assert cve.fixed_by(a, "4.0.4") is True
    assert cve.fixed_by(a, None) is False
    # A plain advisory keeps its old shape.
    plain = cve.ghsa_to_advisory(
        {"ghsa_id": "GHSA-x", "vulnerabilities": [
            {"patched_versions": "1.2.3"}]}, "2026-12-03", {})
    assert "fixed_after" not in plain


def test_ghsa_multi_package_advisory_uses_the_tracked_apps_package():
    # GHSA-8vv7-vj94-q2pv names BigBlueButton 3.0.19 and ScaleLite 1.7.0.
    item = {"ghsa_id": "GHSA-8vv7-vj94-q2pv", "vulnerabilities": [
        {"package": {"ecosystem": "", "name": "bigbluebutton"},
         "vulnerable_version_range": "< 3.0.19",
         "patched_versions": "3.0.19"},
        {"package": {"ecosystem": "", "name": "scalelite"},
         "vulnerable_version_range": "< 1.7.0",
         "patched_versions": "1.7.0"}]}
    bbb = {"repo": "bigbluebutton/bigbluebutton",
           "repo_slug": "bigbluebutton", "name": "BigBlueButton"}
    a = cve.ghsa_to_advisory(item, "2026-12-03", {}, bbb)
    assert a["fixed_in"] == "3.0.19"
    assert a["fixed_branches"] == ["3.0.19"]
    assert a["affected"] == "< 3.0.19"
    # Go module paths match on their last part, without /vN.
    go = {"ghsa_id": "GHSA-g", "vulnerabilities": [
        {"package": {"name": "github.com/fosrl/pangolin/v2"},
         "patched_versions": "1.27.2"},
        {"package": {"name": "github.com/fosrl/other"},
         "patched_versions": "9.0.0"}]}
    pangolin = {"repo": "fosrl/pangolin", "repo_slug": "pangolin",
                "name": "Pangolin"}
    assert cve.ghsa_to_advisory(go, "2026-12-03", {},
                                pangolin)["fixed_in"] == "1.27.2"
    # No package matches: every entry is kept, as before.
    other = {"repo": "x/y", "repo_slug": "y", "name": "Y"}
    assert cve.ghsa_to_advisory(item, "2026-12-03", {},
                                other)["fixed_branches"] == ["1.7.0", "3.0.19"]


def test_mixed_inclusive_and_exclusive_fixes_use_the_highest_bound():
    def adv(fixed_in, after):
        return {"fixed_in": fixed_in, "fixed_after": after}
    # "3.0.42, > 4.0.3": 4.0.3 is still affected.
    a = adv("3.0.42", ["4.0.3"])
    assert cve.fixed_by(a, "4.0.3") is False
    assert cve.fixed_by(a, "3.0.50") is False
    assert cve.fixed_by(a, "4.0.4") is True
    # "> 3.0.41, 4.0.4": 4.0.3 is still affected, 4.0.4 is fixed.
    b = adv("4.0.4", ["3.0.41"])
    assert cve.fixed_by(b, "4.0.3") is False
    assert cve.fixed_by(b, "4.0.4") is True
    # Tie: "4.0.3, > 4.0.3" needs a release after 4.0.3.
    c = adv("4.0.3", ["4.0.3"])
    assert cve.fixed_by(c, "4.0.3") is False
    assert cve.fixed_by(c, "4.0.4") is True
    # Remediation leads with the current line's fix either way.
    r = cve.derive_remediation("3.0.42", False, "HIGH", None, [],
                               ["3.0.42"], ["4.0.3"])
    assert r["text"] == ("Upgrade to a release after 4.0.3. "
                         "Also fixed in 3.0.42.")
    r = cve.derive_remediation("4.0.4", False, "HIGH", None, [],
                               ["4.0.4"], ["3.0.41"])
    assert r["text"] == ("Upgrade to 4.0.4 or later. "
                         "On the 3.0 line, a release after 3.0.41 "
                         "is also fixed.")


def test_old_ghsa_above_its_affected_range_is_settled():
    def adv(affected, published="2025-01-01", **kw):
        a = {"source": "ghsa", "kev": False, "fixed_in": None,
             "affected": affected, "published": published,
             "ranges_complete": True}
        a.update(kw)
        return a
    run = "2026-12-03"
    ok = cve.above_affected_range
    assert ok(adv("<= 4.6.2"), "5.13.0", run)
    assert ok(adv("< 4.6.2"), "4.6.2", run)
    assert not ok(adv("<= 4.6.2"), "4.6.2", run)
    assert ok(adv("≤ v0.28.8"), "0.31.7", run)
    assert ok(adv("v3.11"), "5.13.0", run)
    # Every line must end below the release; pre-release bounds are
    # cut to their release part.
    assert ok(adv("stable <= 2.7.8; beta <= 2.8.0.beta6; "
                  "tests-passed <= 2.8.0.beta6"), "2026.11.0", run)
    assert not ok(adv("stable <= 2.7.8; tests-passed = ddb4583"),
                  "2026.11.0", run)
    # No upper bound, commit cutoffs, unsure versions: stay open.
    assert not ok(adv(">= 1.0"), "9.0.0", run)
    assert not ok(adv("< commit e87387f0ebb5"), "9.0.0", run)
    assert not ok(adv("<= 4.6.2"), None, run)
    # 90 days or newer, KEV, a named fix, or another source: stay open.
    assert not ok(adv("<= 4.6.2", published="2026-10-01"), "5.0.0", run)
    assert not ok(adv("<= 4.6.2", kev=True), "5.0.0", run)
    assert not ok(adv("<= 4.6.2", fixed_in="4.6.3"), "5.0.0", run)
    assert not ok(adv("<= 4.6.2", source="nvd"), "5.0.0", run)


def test_out_of_range_check_fails_closed_on_commits_and_free_text():
    def adv(affected):
        return {"source": "ghsa", "kev": False, "fixed_in": None,
                "affected": affected, "published": "2025-01-01",
                "ranges_complete": True}
    run = "2026-12-03"
    ok = cve.above_affected_range
    # Checked-in ranges from latest.json (RSSHub, AzuraCast).
    assert not ok(adv("< 64e00e7"), "2026.12.3-8811.gc2a37f8", run)
    assert not ok(adv("<= 0.23.x rolling through 3f9d6ff"), "0.24.1", run)
    assert not ok(adv("rolling through 3f9d6ff"), "0.24.1", run)
    # Lower and upper clauses together; two upper bounds are refused.
    assert ok(adv(">= 0.29.13, <= 0.30.8"), "0.31.7", run)
    assert not ok(adv(">= 0.29.13, <= 0.31.7"), "0.31.7", run)
    assert not ok(adv("<= 1.0, <= 2.0"), "3.0", run)
    # Known pre-release forms only.
    assert ok(adv("<= 3.1.0beta5"), "3.2.0", run)
    assert not ok(adv("<= 3.1.0zeta5"), "3.2.0", run)


def test_revised_ghsa_range_replaces_the_stored_one():
    def rec(affected):
        return {"id": "GHSA-r", "source": "ghsa", "fixed_in": None,
                "affected": affected, "aliases": [], "references": {},
                "remediation": {"links": []}, "kev": False}
    stored = rec("<= 1.0.0")
    assert cve.merge_into(stored, rec("<= 2.0.0"), "2026-12-03") is True
    assert stored["affected"] == "<= 2.0.0"
    stored = rec("<= 2.0.0")
    cve.merge_into(stored, rec("<= 1.0.0"), "2026-12-03")
    assert stored["affected"] == "<= 1.0.0"
    # Another source's wording never replaces a GHSA range.
    stored = rec("<= 1.0.0")
    cve.merge_into(stored, dict(rec("< 9.0"), source="osv"), "2026-12-03")
    assert stored["affected"] == "<= 1.0.0"


def test_out_of_range_reads_discourse_branch_labels():
    def adv(affected):
        return {"source": "ghsa", "kev": False, "fixed_in": None,
                "affected": affected, "published": "2025-01-01",
                "ranges_complete": True}
    ok = cve.above_affected_range
    assert ok(adv("stable < 3.1.1; beta/tests-passed < 3.2.0.beta1"),
              "2026.11.0", "2026-12-03")
    assert ok(adv("stable > 3.1.0 && < 3.1.2; beta/tests-passed "
                  "< 3.2.0.beta2"), "2026.11.0", "2026-12-03")


def test_every_ghsa_row_range_counts_for_the_out_of_range_check():
    def item(*rows):
        return {"ghsa_id": "GHSA-rows", "published_at": "2025-01-01T00:00:00Z",
                "vulnerabilities": [dict(r) for r in rows]}
    run = "2026-12-03"
    two = cve.ghsa_to_advisory(item(
        {"vulnerable_version_range": "<= 1.0.0"},
        {"vulnerable_version_range": "= 1.5.0"}), run, {})
    assert two["affected"] == "<= 1.0.0; = 1.5.0"
    assert not cve.above_affected_range(two, "1.5.0", run)
    assert cve.above_affected_range(two, "1.6.0", run)
    # A row with no range leaves the advisory open-ended.
    open_ended = cve.ghsa_to_advisory(item(
        {"vulnerable_version_range": "<= 1.0.0"}, {}), run, {})
    assert open_ended["range_open"] is True
    assert not cve.above_affected_range(open_ended, "9.0.0", run)
    assert "range_open" not in cve.ghsa_to_advisory(
        item({"vulnerable_version_range": "<= 1.0.0"}), run, {})


def test_ghsa_that_drops_every_range_becomes_open_ended():
    run = "2026-12-03"
    stored = cve.ghsa_to_advisory(
        {"ghsa_id": "GHSA-drop", "published_at": "2025-01-01T00:00:00Z",
         "vulnerabilities": [{"vulnerable_version_range": "<= 1.0.0"}]},
        run, {})
    assert cve.above_affected_range(stored, "2.0.0", run)
    now = cve.ghsa_to_advisory(
        {"ghsa_id": "GHSA-drop", "published_at": "2025-01-01T00:00:00Z",
         "vulnerabilities": [{}]}, run, {})
    assert now["range_open"] is True
    assert cve.merge_into(stored, now, run) is True
    assert stored["range_open"] is True
    assert not cve.above_affected_range(stored, "2.0.0", run)


def test_out_of_range_waits_for_a_record_with_every_row_range():
    # Stored by the older converter (first row only): no settlement
    # until the GHSA scan refreshes it.
    old = {"id": "GHSA-2345-2345-2345", "source": "ghsa", "kev": False,
           "fixed_in": None, "affected": "<= 1.0.0",
           "published": "2025-01-01", "aliases": [], "references": {},
           "remediation": {"links": []}}
    assert not cve.above_affected_range(old, "2.0.0", "2026-12-03")
    fresh = cve.ghsa_to_advisory(
        {"ghsa_id": "GHSA-2345-2345-2345", "published_at": "2025-01-01T00:00:00Z",
         "vulnerabilities": [{"vulnerable_version_range": "<= 1.0.0"},
                             {"vulnerable_version_range": "= 1.5.0"}]},
        "2026-12-03", {})
    cve.merge_into(old, fresh, "2026-12-03")
    assert old["ranges_complete"] is True
    assert old["affected"] == "<= 1.0.0; = 1.5.0"
    assert not cve.above_affected_range(old, "1.5.0", "2026-12-03")
    assert cve.above_affected_range(old, "2.0.0", "2026-12-03")


def test_ghsa_with_no_vulnerability_rows_is_open_ended():
    run = "2026-12-03"
    stored = cve.ghsa_to_advisory(
        {"ghsa_id": "GHSA-empty", "published_at": "2025-01-01T00:00:00Z",
         "vulnerabilities": [{"vulnerable_version_range": "<= 1.0.0"}]},
        run, {})
    now = cve.ghsa_to_advisory(
        {"ghsa_id": "GHSA-empty", "published_at": "2025-01-01T00:00:00Z",
         "vulnerabilities": []}, run, {})
    assert now["range_open"] is True
    cve.merge_into(stored, now, run)
    assert not cve.above_affected_range(stored, "2.0.0", run)


def test_completeness_only_follows_the_range_it_describes():
    run = "2026-12-03"
    fresh = cve.ghsa_to_advisory(
        {"ghsa_id": "GHSA-c", "published_at": "2025-01-01T00:00:00Z",
         "vulnerabilities": [{"vulnerable_version_range": "<= 1.0.0"},
                             {"vulnerable_version_range": "= 1.5.0"}]},
        run, {})
    # A run-combined record that kept source "nvd" (and NVD's range).
    combined = dict(fresh, source="nvd", affected="< 9.9")
    stored = {"id": "GHSA-c", "source": "ghsa", "kev": False,
              "fixed_in": None, "affected": "<= 1.0.0",
              "published": "2025-01-01", "aliases": [], "references": {},
              "remediation": {"links": []}}
    cve.merge_into(stored, combined, run)
    assert "ranges_complete" not in stored
    assert not cve.above_affected_range(stored, "1.5.0", run)
    # GitHub returns vulnerabilities null: open-ended, never complete.
    empty = cve.ghsa_to_advisory(
        {"ghsa_id": "GHSA-c", "published_at": "2025-01-01T00:00:00Z",
         "vulnerabilities": None}, run, {})
    cve.merge_into(stored, empty, run)
    assert stored["range_open"] is True
    assert not cve.above_affected_range(stored, "2.0.0", run)


def test_mixed_source_run_keeps_the_ghsa_range_for_a_complete_record():
    run = "2026-12-03"
    stored = cve.ghsa_to_advisory(
        {"ghsa_id": "GHSA-m", "published_at": "2025-01-01T00:00:00Z",
         "vulnerabilities": [{"vulnerable_version_range": "<= 1.0"}]},
        run, {})
    assert stored["ranges_complete"] is True
    nvd = {"id": "GHSA-m", "source": "nvd", "kev": False,
           "fixed_in": None, "affected": "< 9.9", "aliases": [],
           "references": {}, "remediation": {"links": []}}
    incoming = {("GHSA-m", "app"): nvd}
    ghsa = cve.ghsa_to_advisory(
        {"ghsa_id": "GHSA-m", "published_at": "2025-01-01T00:00:00Z",
         "vulnerabilities": [{"vulnerable_version_range": "<= 1.0"},
                             {"vulnerable_version_range": ">= 2.0, <= 3.0"}]},
        run, {})
    cve.take_ghsa(incoming, ("GHSA-m", "app"), ghsa, run)
    combined = incoming[("GHSA-m", "app")]
    assert combined["source"] == "ghsa"
    assert combined["affected"] == "<= 1.0; >= 2.0, <= 3.0"
    cve.merge_into(stored, combined, run)
    assert stored["affected"] == "<= 1.0; >= 2.0, <= 3.0"
    assert not cve.above_affected_range(stored, "2.5", run)
    # A mixed-source run whose GHSA rows lost every range: open-ended.
    incoming = {("GHSA-m", "app"): dict(nvd)}
    cve.take_ghsa(incoming, ("GHSA-m", "app"), cve.ghsa_to_advisory(
        {"ghsa_id": "GHSA-m", "published_at": "2025-01-01T00:00:00Z",
         "vulnerabilities": []}, run, {}), run)
    cve.merge_into(stored, incoming[("GHSA-m", "app")], run)
    assert stored["range_open"] is True
    assert not cve.above_affected_range(stored, "9.0", run)


def test_historical_copy_yields_to_a_reopened_refreshed_record():
    run = "2026-12-03"
    hist = {"id": "GHSA-h", "source": "ghsa", "kev": False,
            "fixed_in": None, "affected": "<= 1.0", "ranges_complete": True,
            "published": "2025-01-01", "status": "archived",
            "archive_reason": "historical", "archived_at": "2026-12-02",
            "first_seen": "2026-12-02", "last_seen": "2026-12-02"}
    reopened = dict(hist, status="open", archive_reason=None,
                    archived_at=None, affected="<= 1.0; >= 2.0, <= 3.0")
    entry = {"open": [reopened], "archived": [hist]}
    assert cve.settle_historical("app", entry, "2.5", run) == []
    assert entry["archived"] == []
    assert entry["open"] == [reopened]


def test_out_of_range_reads_discourse_dev_tags_and_shared_branches():
    def adv(affected):
        return {"source": "ghsa", "kev": False, "fixed_in": None,
                "affected": affected, "published": "2025-01-01",
                "ranges_complete": True}
    ok = cve.above_affected_range
    run = "2026-12-03"
    assert ok(adv("stable <= 3.4.3; beta <= 3.5.0.beta4; "
                  "tests-passed <= 3.5.0.beta5-dev"), "2026.11.0", run)
    assert ok(adv("stable <= 3.3.3; beta <= 3.4.0.beta2-latest"),
              "2026.11.0", run)
    assert ok(adv("stable <= 2.7.10; beta,tests-passed <= 2.8.0.beta8;"),
              "2026.11.0", run)
    # Ordinary lower and upper bounds still split on the comma.
    assert ok(adv(">= 0.29.13, <= 0.30.8"), "0.31.7", run)
    assert not ok(adv(">= 0.29.13, <= 0.30.8"), "0.30.8", run)
    # Unknown suffixes and commit cutoffs still fail closed.
    assert not ok(adv("<= 3.5.0.beta5-foo"), "2026.11.0", run)
    assert not ok(adv("beta,tests-passed < 64e00e7"), "2026.11.0", run)
    # Only known branch names join; other words keep failing closed.
    assert not ok(adv("all, except 1.0"), "2.0", run)
    assert not ok(adv("all, except <= 1.0"), "2.0", run)
    assert not ok(adv("foo,bar <= 1.0"), "2.0", run)


def test_latest_is_open_focused_and_archive_state_round_trips(tmp_path):
    big_summary = "x" * 2000
    state = {
        "apps": {
            f"app{i}": {
                "app_reference": f"app{i}", "name": f"App {i}",
                "repo": f"o/app{i}", "open_count": 1,
                "open": [{"id": f"CVE-2026-{i + 1000}", "status": "open", "confidence": "cpe"}],
                "archived": [
                    {"id": f"CVE-2026-{i * 20 + j + 2000}", "status": "archived",
                     "confidence": "cpe", "summary": big_summary}
                    for j in range(20)
                ],
            }
            for i in range(200)
        },
        "removed_apps": {},
    }
    latest, docs = cve.latest_doc_from_state(
        state, "2026-12-06T00:00:00Z", 200,
        {"open": 200, "archived": 4000, "new_today": 0,
         "critical_open": 0, "kev_open": 0})
    assert latest["archive_files"]
    assert all("archived" not in entry for entry in latest["apps"].values())
    assert all(entry["archived_count"] == 20
               for entry in latest["apps"].values())
    assert cve.json_size(latest) < cve.JSON_MAX_BYTES
    assert docs
    assert all(cve.json_size(doc) < cve.JSON_MAX_BYTES for doc in docs)
    cve.write_state(tmp_path, latest, docs)
    loaded = cve.load_state(tmp_path)
    assert sum(len(e["open"]) for e in loaded["apps"].values()) == 200
    assert sum(len(e["archived"]) for e in loaded["apps"].values()) == 4000
    assert all("archived_count" not in e for e in loaded["apps"].values())


def test_oversized_run_doc_splits_and_loads_back(tmp_path):
    run_doc = {
        "schema_version": 1, "date": "2026-12-02",
        "generated_at": "2026-12-02T00:00:00Z",
        "new": [{"id": f"CVE-{i}", "app_reference": "app",
                 "summary": "x" * 2000} for i in range(4000)],
        "updated": [], "archived": [],
        "summary": {"new": 4000, "updated": 0, "archived": 0},
        "state_after": {"open": 4000, "archived": 0,
                        "critical_open": 0, "kev_open": 0},
    }
    parts = cve.write_run_doc(tmp_path, "2026-12-02", run_doc)
    assert parts
    for path in (tmp_path / "runs").glob("*.json"):
        assert path.stat().st_size < cve.JSON_MAX_BYTES
    loaded = cve.load_run_doc(tmp_path, "2026-12-02")
    assert len(loaded["new"]) == 4000
    assert loaded["summary"]["new"] == 4000


def test_write_json_refuses_files_at_or_over_6mb(tmp_path):
    import pytest
    with pytest.raises(ValueError):
        cve.write_json(tmp_path / "big.json", {"x": "x" * 6_000_000})


def test_load_state_refuses_missing_archive_part(tmp_path):
    import pytest
    state = {"apps": {"app": {"app_reference": "app", "repo": "o/app",
                              "open": [], "archived": [
                                  {"id": "CVE-2026-0001", "status": "archived", "confidence": "cpe"}]}},
             "removed_apps": {}}
    latest, docs = cve.latest_doc_from_state(
        state, "2026-12-06T00:00:00Z", 1,
        {"open": 0, "archived": 1, "new_today": 0,
         "critical_open": 0, "kev_open": 0})
    cve.write_state(tmp_path, latest, docs)
    (tmp_path / latest["archive_files"][0]).unlink()
    with pytest.raises(ValueError, match="missing_file"):
        cve.load_state(tmp_path)


def test_load_run_doc_refuses_missing_part(tmp_path):
    import pytest
    run_doc = {"schema_version": 1, "date": "2026-12-02",
               "new": [{"id": f"CVE-{i}", "summary": "x" * 2000}
                       for i in range(4000)],
               "updated": [], "archived": []}
    parts = cve.write_run_doc(tmp_path, "2026-12-02", run_doc)
    assert parts
    (tmp_path / parts[0]).unlink()
    with pytest.raises(ValueError, match="missing or malformed"):
        cve.load_run_doc(tmp_path, "2026-12-02")


def test_nvd_bare_may_neither_creates_a_candidate_nor_claims_the_subject():
    may = {"name": "May", "repo": "dannymcc/may", "repo_slug": "may",
           "app_reference": "may"}
    other = {"name": "Gitea", "repo": "go-gitea/gitea", "repo_slug": "gitea",
             "app_reference": "gitea"}
    apps = [may, other]
    by_key, terms = cve.build_indexes(apps)
    rows = [
        {"cve": {"id": f"CVE-2026-{index}", "descriptions": [
            {"lang": "en", "value": description}
        ]}}
        for index, description in enumerate([
            "A request may be delayed.",
            "A request may cause Gitea to stop responding.",
            "May be intermittent when the connection closes.",
        ], start=90001)
    ]

    hits, review, _ = cve.match_nvd(
        rows, apps, by_key, terms, "2026-12-14", set()
    )
    assert set(hits) == {("CVE-2026-90002", "gitea")}
    assert not review


def test_nvd_exact_may_identities_still_match_and_respect_staff_ignores():
    app = {"name": "May", "repo": "dannymcc/may", "repo_slug": "may",
           "app_reference": "may"}
    by_key, terms = cve.build_indexes([app])
    rows = [
        {"cve": {"id": "CVE-2026-90004", "descriptions": [
            {"lang": "en", "value": "A request may time out in dannymcc/may."}
        ]}},
        {"cve": {"id": "CVE-2026-90005", "descriptions": [
            {"lang": "en", "value": "The process may exit unexpectedly."}
        ], "configurations": [{"nodes": [{"cpeMatch": [
            {"vulnerable": True, "criteria":
             "cpe:2.3:a:dannymcc:may:*:*:*:*:*:*:*:*"}
        ]}]}]}},
    ]

    hits, review, _ = cve.match_nvd(
        rows, [app], by_key, terms, "2026-12-14", set()
    )
    assert {key: value["confidence"] for key, value in hits.items()} == {
        ("CVE-2026-90004", "may"): "repo",
        ("CVE-2026-90005", "may"): "cpe",
    }
    assert not review

    hits, review, _ = cve.match_nvd(
        rows, [app], by_key, terms, "2026-12-14", set(hits)
    )
    assert not hits
    assert not review

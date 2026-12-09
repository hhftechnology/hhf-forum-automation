
"""Coverage and cursor behavior under recorded-style, mocked upstream results."""
from collections import deque
from datetime import datetime, timezone

import pytest

from test_cve_feed import Resp, cve, requests


class Batch:
    def __init__(self, results):
        self.results = results

    def raise_for_status(self):
        return None

    def json(self):
        return {"results": self.results}


def test_osv_counts_successes_per_package_and_discards_failed_pagination(monkeypatch):
    responses = deque([
        Batch([{"vulns": [{"id": "GO-2026-0001", "modified": "2026-12-08T01:02:03Z"}], "next_page_token": "follow"}, {}]),
        Batch([]),  # One package was expected on page two.
    ])
    calls = []

    def post(url, *, json, timeout):
        calls.append(json["queries"])
        return responses.popleft()

    monkeypatch.setattr(cve.requests, "post", post)
    coverage = {}
    outcomes = cve.query_osv([("a/one", "Go", "one"), ("b/two", "Go", "two")],
                             coverage=coverage)
    assert outcomes == {"b/two": []}
    assert coverage == {"batches": 2, "failed_batches": 1,
                        "successful_packages": 1, "failed_packages": 1}
    assert calls[-1][0]["page_token"] == "follow"


def test_osv_does_not_loop_on_repeated_page_token(monkeypatch):
    calls = []

    def post(*args, **kwargs):
        calls.append(kwargs)
        return Batch([{"next_page_token": "same"}])

    monkeypatch.setattr(cve.requests, "post", post)
    coverage = {}
    assert cve.query_osv([("a/one", "Go", "one")], coverage=coverage) == {}
    assert len(calls) == 2
    assert coverage["failed_batches"] == coverage["failed_packages"] == 1


def test_osv_detail_failures_are_counted_once_across_packages(monkeypatch):
    requested = []
    good, bad = "GO-2026-0001", "GO-2026-0002"

    def detail(advisory_id):
        requested.append(advisory_id)
        return {"id": advisory_id} if advisory_id == good else None

    monkeypatch.setattr(cve, "fetch_osv_vuln", detail)
    coverage = {}
    at = datetime(2026, 12, 8, tzinfo=timezone.utc)
    items = [{"id": item, "modified": "2026-12-08"} for item in (good, bad)]
    assert cve.enrich_osv({"a/one": items, "b/two": items}, at, at, coverage) == {good: {"id": good}}
    assert requested == [good, bad]
    assert coverage == {"detail_attempted": 2, "detail_failed": 1}


def test_ghsa_transport_failure_preserves_repo_cursor(monkeypatch):
    def fetch(owner, repo, *_a, **_kw):
        if repo == "b":
            raise requests.Timeout()
        return [], None

    monkeypatch.setattr(cve, "fetch_ghsa", fetch)
    monkeypatch.setitem(cve.GH_API_REQUESTS, "count", 0)
    result = cve.scan_ghsa([("org", "a"), ("org", "b"), ("org", "c")],
                           "fixture", {}, set(), {}, {}, "2026-12-08", 0, set())
    assert result == (0, "upstream_request_failed", 1, 1, False, 0)


def test_ghsa_stalls_and_completes_with_same_sweep_identity():
    prior_window = {"start": "2026-11-30T00:00:00Z", "end": "2026-12-05T00:00:00Z"}
    previous = {"ghsa": {"last_successful_window": prior_window}}
    cursor = {"repos_hash": "set", "sweep_started_on": "2026-12-06",
              "stalled_runs": 1, "stalled_since": "2026-12-07"}
    stalled = cve.ghsa_coverage(previous, cursor, "set", 4, 1, 1, "2026-12-08",
                                0, True, None, 0)
    assert stalled["status"] == "partial"
    assert stalled["reason"] == "request_budget"
    assert stalled["stalled_runs"] == 2 and stalled["cursor_age_days"] == 1
    assert stalled["last_successful_window"] == prior_window

    completed = cve.ghsa_coverage(previous, cursor, "set", 4, 1, 4, "2026-12-09",
                                  3, False, None, 0)
    assert completed["sweep_id"] == stalled["sweep_id"]
    assert completed["status"] == "ok"
    assert completed["next_index"] == completed["stalled_runs"] == 0
    assert completed["completed"] == 4
    assert completed["last_successful_window"]["end"] == "2026-12-10T00:00:00Z"


def test_replay_does_not_rewind_coverage():
    current = {"start": "2026-12-08T00:00:00Z", "end": "2026-12-09T00:00:00Z"}
    replay = {"start": "2026-12-06T00:00:00Z", "end": "2026-12-07T00:00:00Z"}
    assert cve.source_status({"osv": {"last_successful_window": current}}, "osv", "ok",
                              replay)["last_successful_window"] == current


def test_coverage_alerts_distinguish_stale_window_disabled_source_and_stall():
    window = {"start": "2026-12-06T00:00:00Z", "end": "2026-12-07T00:00:00Z"}
    coverage = {
        "osv": {"status": "partial", "last_successful_window": window},
        "kev": {"status": "disabled", "last_successful_window": window},
        "ghsa": {"status": "partial", "stalled_runs": 2},
    }
    assert cve.coverage_warnings(coverage, "2026-12-09T00:00:00Z") == [
        "osv_window_stale", "ghsa_sweep_stalled",
    ]


def test_same_day_ghsa_retry_does_not_count_as_a_second_stalled_run():
    cursor = {"repos_hash": "set", "sweep_started_on": "2026-12-08",
              "scanned_at": "2026-12-08", "stalled_runs": 1,
              "stalled_since": "2026-12-08"}
    result = cve.ghsa_coverage({}, cursor, "set", 4, 0, 0, "2026-12-08",
                               0, True, None, 0)
    assert result["stalled_runs"] == 1



@pytest.mark.parametrize("page", [
    [],
    {"totalResults": 2, "startIndex": 0, "vulnerabilities": []},
    {"totalResults": True, "startIndex": 0, "vulnerabilities": []},
    {"totalResults": -1, "startIndex": 0, "vulnerabilities": []},
    {"totalResults": 0, "startIndex": False, "vulnerabilities": []},
    {"totalResults": 0, "startIndex": 1, "vulnerabilities": []},
    {"totalResults": 1, "startIndex": 0, "vulnerabilities": {}},
    {"totalResults": 0, "startIndex": 0, "vulnerabilities": [{}]},
    {"startIndex": 0, "vulnerabilities": []},
    {"totalResults": 0, "vulnerabilities": []},
    {"totalResults": 0, "startIndex": 0},
])
def test_nvd_rejects_malformed_pages(monkeypatch, page):
    monkeypatch.setattr(cve, "_nvd_get", lambda *_: Resp(200, page))
    with pytest.raises(ValueError, match="NVD"):
        cve._nvd_query({"startIndex": 0}, None)


def test_nvd_accepts_two_pages_and_checks_requested_offsets(monkeypatch):
    first, second = {"cve": {"id": "CVE-2026-0001"}}, {"cve": {"id": "CVE-2026-0002"}}
    answers = deque([(0, first), (1, second)])

    def fetch(_headers, params):
        offset, row = answers.popleft()
        assert params["startIndex"] == offset
        return Resp(200, {"totalResults": 2, "startIndex": offset, "vulnerabilities": [row]})

    monkeypatch.setattr(cve, "_nvd_get", fetch)
    monkeypatch.setattr(cve.time, "sleep", lambda _: None)
    assert cve._nvd_query({"startIndex": 0}, None) == [first, second]
    assert not answers


def test_nvd_rejects_cursor_that_does_not_advance(monkeypatch):
    page = {"totalResults": 2, "startIndex": 0, "vulnerabilities": [{"cve": {}}]}
    monkeypatch.setattr(cve, "_nvd_get", lambda *_: Resp(200, page))
    monkeypatch.setattr(cve.time, "sleep", lambda _: None)
    with pytest.raises(ValueError, match="NVD"):
        cve._nvd_query({"startIndex": 0}, None)


@pytest.mark.parametrize("broken_query", ["primary", "modified", None])
def test_live_nvd_empty_and_incomplete_pages_at_entry_point(monkeypatch, tmp_path, broken_query):
    import json
    import sys

    sec = tmp_path / "security"
    inventory = tmp_path / "config" / "releases.yml"
    inventory.parent.mkdir()
    inventory.write_text("releases: []", encoding="utf-8")
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(sys, "argv", ["cve_feed", "--root", str(tmp_path), "--date",
                                      "2026-12-08", "--no-kev", "--no-osv", "--no-ghsa"])

    def fetch(_headers, params):
        kind = "primary" if "pubStartDate" in params else "modified"
        return Resp(200, {"totalResults": 2 if kind == broken_query else 0,
                          "startIndex": 0, "vulnerabilities": []})

    monkeypatch.setattr(cve, "_nvd_get", fetch)
    if broken_query == "primary":
        with pytest.raises(ValueError, match="NVD"):
            cve.main()
        assert not (sec / "latest.json").exists()
        assert not (sec / "runs").exists()
    else:
        assert cve.main() == 0
        nvd = json.loads((sec / "latest.json").read_text())["source_coverage"]["nvd"]
        if broken_query == "modified":
            assert nvd["status"] == "partial"
            assert nvd["reason"] == "modified_pull_failed"
            assert nvd["last_successful_window"] is None
        else:
            assert nvd["status"] == "ok"
            assert nvd["last_successful_window"]["end"] == "2026-12-09T00:00:00Z"


def test_ghsa_sweep_progress_stalls_and_old_replay_at_entry_point(monkeypatch, tmp_path):
    import json
    import sys

    sec = tmp_path / "security"
    inventory = tmp_path / "config" / "releases.yml"
    inventory.parent.mkdir()
    inventory.write_text("releases:\n" + "".join(
        f"- name: App {i}\n  repo: test/app{i}\n  app_reference: app{i}\n"
        for i in range(5)), encoding="utf-8")
    monkeypatch.setenv("GITHUB_TOKEN", "fixture")
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    calls = []
    checkpoint = sec / "ghsa-state.json"

    def run(date, advance, *, expect_scan=True):
        def scan(*args, **kwargs):
            assert expect_scan, "historical replay must not run the live GHSA scanner"
            start = args[7]
            calls.append(start)
            return 0, None, start + advance, advance, not (start + advance == 5), 0

        monkeypatch.setattr(cve, "scan_ghsa", scan)
        monkeypatch.setattr(sys, "argv", ["cve_feed", "--root", str(tmp_path), "--date", date,
                                          "--no-kev", "--no-osv", "--no-ecosystems"])
        assert cve.main() == 0
        latest = json.loads((sec / "latest.json").read_text())
        return latest["source_coverage"]["ghsa"], latest["source_coverage_warnings"]

    monkeypatch.setattr(cve, "_nvd_get", lambda *_: Resp(
        200, {"totalResults": 0, "startIndex": 0, "vulnerabilities": []}))
    # Provide a preceding successful sweep, then a new 5-repo sweep with four
    # advancing daily partials, followed by two distinct no-progress windows.
    complete, _ = run("2026-11-30", 5)
    assert complete["last_completed_sweep_at"] == "2026-11-30T00:00:00Z"
    for day in range(1, 5):
        date = f"2026-12-0{day}"
        progress, warnings = run(date, 1)
        assert progress["next_index"] == day
        assert progress["last_progress_at"] == f"{date}T00:00:00Z"
        assert progress["last_completed_sweep_at"] == complete["last_completed_sweep_at"]
        assert progress["stalled_runs"] == 0
        assert not any(warning.startswith("ghsa_") for warning in warnings)
    stalled, warnings = run("2026-12-05", 0)
    assert stalled["stalled_runs"] == 1
    assert stalled["last_progress_at"] == "2026-12-04T00:00:00Z"
    assert "ghsa_sweep_stalled" not in warnings
    before = checkpoint.read_bytes()
    replayed, warnings = run("2026-12-03", 0, expect_scan=False)
    assert replayed == stalled
    assert checkpoint.read_bytes() == before
    assert "ghsa_sweep_stalled" not in warnings
    stalled_again, warnings = run("2026-12-06", 0)
    assert stalled_again["stalled_runs"] == 2
    assert "ghsa_sweep_stalled" in warnings
    assert "ghsa_window_stale" not in warnings
    assert calls == [0, 0, 1, 2, 3, 4, 4]



@pytest.mark.parametrize("later_total", [1, 3])
def test_nvd_rejects_a_total_that_changes_mid_query(monkeypatch, later_total):
    answers = deque([
        {"totalResults": 2, "startIndex": 0, "vulnerabilities": [{"cve": {}}]},
        {"totalResults": later_total, "startIndex": 1,
         "vulnerabilities": [] if later_total == 1 else [{"cve": {}}, {"cve": {}}]},
    ])
    monkeypatch.setattr(cve, "_nvd_get", lambda *_: Resp(200, answers.popleft()))
    monkeypatch.setattr(cve.time, "sleep", lambda _: None)
    with pytest.raises(ValueError, match="NVD"):
        cve._nvd_query({"startIndex": 0}, None)


def test_same_window_retry_after_ghsa_progress_does_not_start_a_stall():
    cursor = {"repos_hash": "set", "sweep_started_on": "2026-12-07",
              "scanned_at": "2026-12-08", "next_index": 2,
              "stalled_runs": 0, "last_progress_at": "2026-12-08T00:00:00Z"}
    retry = cve.ghsa_coverage({}, cursor, "set", 4, 2, 2, "2026-12-08",
                              0, True, None, 0)
    assert retry["stalled_runs"] == 0
    assert retry["last_progress_at"] == cursor["last_progress_at"]


@pytest.mark.parametrize("bad_row", [
    {"modified": "2026-12-08T12:00:00Z"},
    {"id": "", "modified": "2026-12-08T12:00:00Z"},
    {"id": 42, "modified": "2026-12-08T12:00:00Z"},
    {"id": "GO/2026-0001", "modified": "2026-12-08T12:00:00Z"},
    {"id": "GO-2026-0001"},
    {"id": "GO-2026-0001", "modified": 20261208},
    {"id": "GO-2026-0001", "modified": "2026-02-29T12:00:00Z"},
])
def test_osv_bad_row_discards_only_its_package_across_pages(monkeypatch, bad_row):
    discarded = {"id": "GO-2026-0001", "modified": "2026-12-08T03:00:00Z"}
    kept = {"id": "PYSEC-2026-23", "modified": "2026-12-08T03:00:00.125Z"}
    responses = deque([
        Batch([{"vulns": [discarded], "next_page_token": "more"},
               {"next_page_token": "next-good"}]),
        Batch([{"vulns": [bad_row]}, {"vulns": [kept]}]),
    ])
    monkeypatch.setattr(cve.requests, "post", lambda *_a, **_kw: responses.popleft())
    coverage = {}
    results = cve.query_osv([("a/one", "Go", "one"), ("b/two", "PyPI", "two")],
                            coverage=coverage)
    assert results == {"b/two": [kept]}
    assert coverage == {"batches": 2, "failed_batches": 1,
                        "successful_packages": 1, "failed_packages": 1}
    requested = []

    def detail(advisory_id):
        requested.append(advisory_id)
        return {"id": advisory_id}

    monkeypatch.setattr(cve, "fetch_osv_vuln", detail)
    start = datetime(2026, 12, 8, tzinfo=timezone.utc)
    assert cve.enrich_osv(results, start, start, coverage) == {kept["id"]: {"id": kept["id"]}}
    assert requested == [kept["id"]]
    assert coverage["detail_attempted"] == 1 and coverage["detail_failed"] == 0

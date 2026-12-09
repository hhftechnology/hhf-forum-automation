
"""Coverage and cursor behavior under recorded-style, mocked upstream results."""
from collections import deque
from datetime import datetime, timezone

from test_cve_feed import cve, requests


class Batch:
    def __init__(self, results):
        self.results = results

    def raise_for_status(self):
        return None

    def json(self):
        return {"results": self.results}


def test_osv_counts_successes_per_package_and_discards_failed_pagination(monkeypatch):
    responses = deque([
        Batch([{"vulns": [{"id": "GO-2026-0001"}], "next_page_token": "follow"}, {}]),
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

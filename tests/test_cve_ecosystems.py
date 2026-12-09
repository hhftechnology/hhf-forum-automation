"""CVE feed: advisories.ecosyste.ms lookups, confirmation of text-tier
hits and advisories only ecosyste.ms knows."""
import importlib.util
import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

requests = pytest.importorskip("requests")

SCRIPT = Path(__file__).resolve().parents[1] / "security" / "scripts" / "cve_feed.py"
spec = importlib.util.spec_from_file_location("cve_feed_eco", SCRIPT)
cve = importlib.util.module_from_spec(spec)
with patch.object(sys, "path", [str(SCRIPT.parent), *sys.path]):
    spec.loader.exec_module(cve)


class Resp:
    def __init__(self, status, body=None, remaining="4000"):
        self.status_code = status
        self._body = body
        self.headers = {"x-ratelimit-remaining": remaining}

    def json(self):
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


APP = {"name": "Traefik", "repo": "traefik/traefik", "owner": "traefik",
       "repo_slug": "traefik", "app_reference": "traefik"}


def record(**kw):
    base = {"uuid": "CVE-2026-1000", "identifiers": ["CVE-2026-1000", "GHSA-c6hx-pjc3-7fqr"],
            "title": "Traefik bug", "description": "desc", "severity": "HIGH",
            "cvss_score": 7.5, "published_at": "2026-11-20T00:00:00Z", "withdrawn_at": None,
            "html_url": "https://advisories.ecosyste.ms/advisories/X",
            "repository_url": None,
            "affected_repository_urls": ["https://github.com/traefik/traefik"],
            "packages": [{"package_name": "github.com/traefik/traefik/v3",
                          "versions": [{"first_patched_version": "3.7.20",
                                        "vulnerable_version_range": "< 3.7.20"}]}]}
    base.update(kw)
    return base


def test_repo_url_keeps_spelling_and_forge_host():
    assert cve.ecosystems_repo_url(APP) == "https://github.com/traefik/traefik"
    assert cve.ecosystems_repo_url({"repo": "codeberg.org/forgejo/forgejo", "owner": "codeberg.org",
                                    "repo_slug": "forgejo/forgejo"}) == \
        "https://codeberg.org/forgejo/forgejo"
    assert cve.ecosystems_repo_url({"repo": "", "owner": None, "repo_slug": None}) is None
    assert cve.ecosystems_repo_url({"repo": "a/../b", "owner": "a", "repo_slug": "../b"}) is None
    assert cve.ecosystems_repo_url({"repo": "a/b?x=1", "owner": "a", "repo_slug": "b?x=1"}) is None


def test_mailto_comes_from_env_and_is_validated(monkeypatch):
    monkeypatch.setenv("HHF_ECOSYSTEMS_MAILTO", "ops@example.org")
    headers, params = cve.ecosystems_request_parts()
    assert params == {"mailto": "ops@example.org"}
    assert "mailto:ops@example.org" in headers["User-Agent"]
    monkeypatch.setenv("HHF_ECOSYSTEMS_MAILTO", "bad value\r\nX-Header: 1")
    headers, params = cve.ecosystems_request_parts()
    assert params == {} and "\n" not in headers["User-Agent"]
    monkeypatch.delenv("HHF_ECOSYSTEMS_MAILTO")
    assert cve.ecosystems_request_parts()[1] == {}


def test_fetch_retries_5xx_then_succeeds(monkeypatch):
    answers = [Resp(503), Resp(200, [record()])]
    monkeypatch.setattr(cve.time, "sleep", lambda s: None)
    monkeypatch.setattr(cve.requests, "get", lambda *a, **k: answers.pop(0))
    records, err, rem = cve.fetch_ecosystems_advisories("https://github.com/traefik/traefik")
    assert err is None and len(records) == 1 and rem == 4000


@pytest.mark.parametrize("resp,err", [
    (Resp(404), "http_404"), (Resp(200, {"a": 1}), "bad_shape"),
    (Resp(200, ValueError("x")), "bad_json"), (Resp(429), "http_429")])
def test_fetch_errors_confirm_nothing(monkeypatch, resp, err):
    monkeypatch.setattr(cve.time, "sleep", lambda s: None)
    monkeypatch.setattr(cve.requests, "get", lambda *a, **k: resp)
    assert cve.fetch_ecosystems_advisories("u")[:2] == (None, err)


def test_fetch_transport_error(monkeypatch):
    monkeypatch.setattr(cve.time, "sleep", lambda s: None)

    def boom(*a, **k):
        raise requests.ConnectionError("down")
    monkeypatch.setattr(cve.requests, "get", boom)
    assert cve.fetch_ecosystems_advisories("u")[:2] == (None, "transport")


def test_feed_id_normalises_and_rejects():
    assert cve.feed_id("ghsa-C6HX-pjc3-7fqr") == "GHSA-c6hx-pjc3-7fqr"
    assert cve.feed_id("cve-2026-1234") == "CVE-2026-1234"
    assert cve.feed_id("GSA_kwCzR0hTQS1j") is None
    assert cve.feed_id("CVE-2026-1<script>") is None
    assert cve.feed_id(None) is None


def test_record_becomes_text_tier_advisory():
    adv = cve.ecosystems_to_advisory(record(), APP, "2026-12-08", {})
    assert adv["id"] == "CVE-2026-1000"
    assert adv["aliases"] == ["GHSA-c6hx-pjc3-7fqr"]
    assert (adv["source"], adv["confidence"]) == ("ecosystems", "text")
    assert adv["fixed_in"] == "3.7.20" and adv["affected"] == "< 3.7.20"
    assert adv["severity"] == "HIGH" and adv["score"] == 7.5


def test_old_withdrawn_or_idless_records_are_skipped():
    assert cve.ecosystems_to_advisory(record(published_at="2024-01-01"), APP, "2026-12-08", {}) is None
    assert cve.ecosystems_to_advisory(record(withdrawn_at="2026-12-01"), APP, "2026-12-08", {}) is None
    assert cve.ecosystems_to_advisory(record(uuid="X", identifiers=["junk"]), APP, "2026-12-08", {}) is None
    assert cve.ecosystems_to_advisory(record(published_at=None), APP, "2026-12-08", {}) is None


def test_other_products_packages_give_no_range():
    rec = record(packages=[{"package_name": "github.com/apple/swift-nio-http2",
                            "versions": [{"first_patched_version": "1.28.0",
                                          "vulnerable_version_range": "< 1.28.0"}]}])
    adv = cve.ecosystems_to_advisory(rec, APP, "2026-12-08", {})
    assert adv["fixed_in"] is None and adv["affected"] is None


def test_bad_score_and_severity_are_neutralised():
    adv = cve.ecosystems_to_advisory(record(cvss_score=99, severity="WAT"), APP, "2026-12-08", {})
    assert adv["score"] is None and adv["severity"] == "UNKNOWN"


def _state(*advs):
    return {"apps": {"traefik": {"app_reference": "traefik", "open": list(advs), "archived": []}},
            "removed_apps": {}}


def _adv(id_, conf="text", source="nvd", aliases=()):
    return {"id": id_, "aliases": list(aliases), "confidence": conf, "source": source}


def test_confirmation_upgrades_listed_text_hits_only():
    state = _state(_adv("CVE-1"), _adv("CVE-2"), _adv("CVE-3", "ghsa", "ghsa"),
                   _adv("CVE-4", source="ecosystems"), _adv("CVE-9", aliases=["GHSA-x"]))
    ids = {"CVE-1", "CVE-3", "CVE-4", "GHSA-x"}
    up = cve.confirm_with_ecosystems(state, {"traefik": ids}, "d", {"traefik": ids})
    got = {a["id"]: (a["confidence"], a["ecosystems"], a.get("confirmed_by"))
           for a in state["apps"]["traefik"]["open"]}
    assert got == {"CVE-1": ("repo", "listed", "ecosyste.ms"),
                   "CVE-2": ("text", "unlisted", None),
                   "CVE-3": ("ghsa", "listed", None),
                   "CVE-4": ("text", "listed", None),
                   "CVE-9": ("repo", "listed", "ecosyste.ms")}
    assert sorted(e["id"] for e in up) == ["CVE-1", "CVE-9"]


def test_failed_lookup_leaves_advisories_untouched():
    state = _state(_adv("CVE-1"))
    assert cve.confirm_with_ecosystems(state, {}, "d") == []
    assert "ecosystems" not in state["apps"]["traefik"]["open"][0]


def test_known_ignored_and_withdrawn_are_not_added():
    state = _state(_adv("CVE-2026-1000"))
    state["apps"]["traefik"]["archived"] = [_adv("CVE-2026-2000", aliases=["GHSA-2222-3333-4444"])]
    recs = {"traefik": [record(),
                        record(uuid="GHSA-2222-3333-4444", identifiers=["GHSA-2222-3333-4444"]),
                        record(uuid="CVE-2026-3000", identifiers=["CVE-2026-3000"]),
                        record(uuid="CVE-2026-4000", identifiers=["CVE-2026-4000"]),
                        record(uuid="CVE-2026-5000", identifiers=["CVE-2026-5000"])]}
    incoming = {}
    n = cve.add_ecosystems_advisories(recs, {"traefik": APP}, state, incoming,
                                      {("CVE-2026-3000", "traefik")}, {"CVE-2026-4000"},
                                      "2026-12-08", {})
    assert n == 1 and list(incoming) == [("CVE-2026-5000", "traefik")]


def test_scan_stops_near_the_quota(monkeypatch):
    apps = [dict(APP, repo=f"o/r{i}", owner="o", repo_slug=f"r{i}", app_reference=f"r{i}")
            for i in range(10)]
    calls = []

    def fetch(url):
        calls.append(url)
        return [], None, 10
    _listed, errors, _recs, total = cve.scan_ecosystems(apps, "d", fetch=fetch, workers=1)
    assert total == 10 and len(calls) == 1
    assert set(errors.values()) == {"budget"} and len(errors) == 9


def test_main_skips_ecosystems_on_replay(monkeypatch, tmp_path):
    sec = tmp_path / "security"
    sec.mkdir()
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "releases.yml").write_text(
        "releases:\n  - name: Traefik\n    repo: traefik/traefik\n    app_reference: traefik\n")
    (sec / "latest.json").write_text(json.dumps({"schema_version": 1, "apps": {}, "removed_apps": {}}))
    (tmp_path / "nvd.json").write_text("[]")
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)

    def no_network(*a, **k):
        raise AssertionError("network used")
    monkeypatch.setattr(cve, "scan_ecosystems", no_network)
    monkeypatch.setattr(sys, "argv", ["cve_feed", "--root", str(tmp_path), "--from-file",
                                      str(tmp_path / "nvd.json"), "--date", "2026-12-01",
                                      "--no-kev", "--no-osv", "--no-ghsa"])
    cve.main()
    run = json.loads((sec / "runs" / "2026-12-01.json").read_text())
    assert run["source_coverage"]["ecosystems"]["status"] == "disabled"


def test_main_live_confirms_and_adds(monkeypatch, tmp_path):
    sec = tmp_path / "security"
    sec.mkdir()
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "releases.yml").write_text(
        "releases:\n  - name: Traefik\n    repo: traefik/traefik\n    app_reference: traefik\n")
    text_hit = cve.new_advisory(
        adv_id="CVE-2026-1000", aliases=[], source="nvd", confidence="text", severity="HIGH",
        score=7.5, kev=False, title="t", summary="s", affected=None, fixed_in=None,
        latest_release=None, workaround=None, links=[], published="2026-11-20",
        first_seen="2026-11-21", references={})
    (sec / "latest.json").write_text(json.dumps({"schema_version": 1, "removed_apps": {}, "apps": {
        "traefik": {"app_reference": "traefik", "name": "Traefik", "repo": "traefik/traefik",
                    "open": [text_hit], "archived": []}}}))
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(cve, "fetch_nvd", lambda *a, **k: [])
    monkeypatch.setattr(cve, "fetch_nvd_modified", lambda *a, **k: [])
    monkeypatch.setattr(cve, "fetch_ecosystems_latest", lambda app: (None, "stub"))
    monkeypatch.setattr(cve, "fetch_ecosystems_advisories", lambda url: (
        [record(), record(uuid="CVE-2026-7777", identifiers=["CVE-2026-7777"])], None, 4000))
    monkeypatch.setattr(sys, "argv", ["cve_feed", "--root", str(tmp_path), "--date", "2026-12-08",
                                      "--no-kev", "--no-osv", "--no-ghsa"])
    cve.main()
    entry = cve.load_state(sec)["apps"]["traefik"]
    got = {a["id"]: (a["confidence"], a["source"]) for a in entry["open"]}
    assert got == {"CVE-2026-1000": ("repo", "nvd"), "CVE-2026-7777": ("text", "ecosystems")}
    run = json.loads((sec / "runs" / "2026-12-08.json").read_text())
    assert run["sources"]["ecosystems_added"] == 1
    assert run["sources"]["ecosystems_confirmed"] == 1
    assert run["source_coverage"]["ecosystems"]["status"] == "ok"
    subprocess_ok = __import__("subprocess").run(
        [sys.executable, str(SCRIPT.parent / "validate_cve_feed.py"), "--security-dir", str(sec)],
        capture_output=True, text=True)
    assert subprocess_ok.returncode == 0, subprocess_ok.stdout + subprocess_ok.stderr


def test_ecosystems_only():
    assert cve.ecosystems_only({"open": [_adv("A", source="ecosystems")]})
    assert not cve.ecosystems_only({"open": [_adv("A", source="ecosystems"), _adv("B")]})
    assert not cve.ecosystems_only({"open": []})


def test_latest_from_ecosystems_picks_highest_stable(monkeypatch):
    seen = {}

    def fake_get(url, params=None, **k):
        seen["url"] = url
        return Resp(200, [{"tag_name": "v3.8.0-rc.1", "prerelease": True},
                          {"tag_name": "v3.7.19"}, {"tag_name": "v2.11.63"},
                          {"tag_name": "nightly"}, {"tag_name": "v9.9.9", "draft": True}])
    monkeypatch.setattr(cve.requests, "get", fake_get)
    assert cve.fetch_ecosystems_latest(APP) == ("3.7.19", None)
    assert seen["url"].endswith("/hosts/GitHub/repositories/traefik%2Ftraefik/releases")
    assert cve.fetch_ecosystems_latest(
        {"repo": "codeberg.org/forgejo/forgejo"}) == ("3.7.19", None)
    assert "/hosts/codeberg.org/repositories/forgejo%2Fforgejo/" in seen["url"]
    assert cve.fetch_ecosystems_latest({"repo": "git.example.org/a/b"}) == (None, "unsupported_host")
    assert cve.fetch_ecosystems_latest({"repo": "a/../b"}) == (None, "unsupported_host")


def test_latest_from_ecosystems_errors(monkeypatch):
    monkeypatch.setattr(cve.requests, "get", lambda *a, **k: Resp(404))
    assert cve.fetch_ecosystems_latest(APP) == (None, "http_404")
    monkeypatch.setattr(cve.requests, "get", lambda *a, **k: Resp(200, []))
    assert cve.fetch_ecosystems_latest(APP) == (None, "no_version")


def _live(monkeypatch, tmp_path, open_, eco_records, eco_version, gh_version=None):
    sec = tmp_path / "security"
    sec.mkdir()
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "releases.yml").write_text(
        "releases:\n  - name: Traefik\n    repo: traefik/traefik\n    app_reference: traefik\n")
    (sec / "latest.json").write_text(json.dumps({"schema_version": 1, "removed_apps": {}, "apps": {
        "traefik": {"app_reference": "traefik", "name": "Traefik", "repo": "traefik/traefik",
                    "open": open_, "archived": []}}}))
    if gh_version is None:
        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    else:
        monkeypatch.setenv("GITHUB_TOKEN", "t")
        monkeypatch.setattr(cve, "fetch_latest_release", lambda *a, **k: (gh_version, None))
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(cve, "fetch_nvd", lambda *a, **k: [])
    monkeypatch.setattr(cve, "fetch_nvd_modified", lambda *a, **k: [])
    monkeypatch.setattr(cve, "fetch_ecosystems_advisories", lambda url: (eco_records, None, 4000))
    monkeypatch.setattr(cve, "fetch_ecosystems_latest", lambda app: (eco_version, None))
    monkeypatch.setattr(sys, "argv", ["cve_feed", "--root", str(tmp_path), "--date", "2026-12-08",
                                      "--no-kev", "--no-osv", "--no-ghsa"])
    cve.main()
    return cve.load_state(sec)["apps"]["traefik"]


def test_ecosystems_only_advisory_archives_on_ecosystems_version(monkeypatch, tmp_path):
    entry = _live(monkeypatch, tmp_path, [], [record()], "3.7.20")
    assert entry["open"] == []
    assert [(a["id"], a["archive_reason"]) for a in entry["archived"]] == [
        ("CVE-2026-1000", "fixed_in_latest")]


def test_ecosystems_version_never_archives_other_sources(monkeypatch, tmp_path):
    nvd = cve.new_advisory(
        adv_id="CVE-2026-2222", aliases=[], source="nvd", confidence="cpe", severity="HIGH",
        score=7.5, kev=False, title="t", summary="s", affected="< 3.7.20", fixed_in="3.7.20",
        latest_release=None, workaround=None, links=[], published="2026-11-20",
        first_seen="2026-11-21", references={})
    entry = _live(monkeypatch, tmp_path, [nvd], [record()], "3.7.20")
    assert [a["id"] for a in entry["open"]] == ["CVE-2026-2222"]


def test_older_ecosystems_version_keeps_advisory_open(monkeypatch, tmp_path):
    entry = _live(monkeypatch, tmp_path, [], [record()], "3.7.19")
    assert [a["id"] for a in entry["open"]] == ["CVE-2026-1000"]


def test_github_version_wins_over_ecosystems(monkeypatch, tmp_path):
    entry = _live(monkeypatch, tmp_path, [_adv_full("CVE-2026-3333")], [record()], "3.7.19",
                  gh_version="3.7.20")
    assert "CVE-2026-1000" in [a["id"] for a in entry["archived"]]


def _adv_full(id_):
    return cve.new_advisory(
        adv_id=id_, aliases=[], source="nvd", confidence="cpe", severity="HIGH",
        score=7.5, kev=False, title="t", summary="s", affected=None, fixed_in=None,
        latest_release=None, workaround=None, links=[], published="2026-11-20",
        first_seen="2026-11-21", references={})


def test_text_fallback_reads_fixed_version_from_description():
    rec = record(packages=[], title="SiYuan before 3.8.3 SQL Injection", description="")
    adv = cve.ecosystems_to_advisory(rec, APP, "2026-12-08", {})
    assert adv["fixed_in"] == "3.8.3" and adv["affected"] == "< 3.8.3"


def test_ghsa_budget_ignores_ecosystems_only_apps(monkeypatch, tmp_path):
    captured = {}

    def fake_scan(repos, token, apps_by_repo, ignore, incoming, kev, run_date, start,
                  withdrawn, lookup_keys=None):
        captured["keys"] = set(lookup_keys)
        return 0, None, 0, 0, False, 0
    monkeypatch.setattr(cve, "scan_ghsa", fake_scan)
    sec = tmp_path / "security"
    sec.mkdir()
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "releases.yml").write_text(
        "releases:\n  - name: Traefik\n    repo: traefik/traefik\n    app_reference: traefik\n"
        "  - name: Gitea\n    repo: go-gitea/gitea\n    app_reference: gitea\n")
    (sec / "latest.json").write_text(json.dumps({"schema_version": 1, "removed_apps": {}, "apps": {
        "gitea": {"app_reference": "gitea", "name": "Gitea", "repo": "go-gitea/gitea",
                  "open": [_adv_full("CVE-2026-4444")], "archived": []}}}))
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(cve, "fetch_latest_release", lambda *a, **k: (None, "http_500"))
    monkeypatch.setattr(cve, "fetch_nvd", lambda *a, **k: [])
    monkeypatch.setattr(cve, "fetch_nvd_modified", lambda *a, **k: [])
    monkeypatch.setattr(cve, "fetch_ecosystems_advisories", lambda url: (
        [record()] if "traefik" in url else [], None, 4000))
    monkeypatch.setattr(cve, "fetch_ecosystems_latest", lambda app: (None, "no_version"))
    monkeypatch.setattr(sys, "argv", ["cve_feed", "--root", str(tmp_path), "--date", "2026-12-08",
                                      "--no-kev", "--no-osv"])
    cve.main()
    assert captured["keys"] == {"gitea"}


def test_reference_only_listing_does_not_promote():
    state = _state(_adv("CVE-1"))
    up = cve.confirm_with_ecosystems(state, {"traefik": {"CVE-1"}}, "d", {"traefik": set()})
    adv = state["apps"]["traefik"]["open"][0]
    assert up == [] and adv["confidence"] == "text" and adv["ecosystems"] == "listed"


def test_owned_ids_need_the_app_repo_as_the_affected_one():
    recs = {"traefik": [
        record(uuid="CVE-2026-0001", identifiers=["CVE-2026-0001"], affected_repository_urls=[
            "https://github.com/Traefik/traefik/"]),
        record(uuid="CVE-2026-0002", identifiers=["CVE-2026-0002"], affected_repository_urls=[
            "https://github.com/traefik/traefik", "https://github.com/other/app"]),
        record(uuid="CVE-2026-0003", identifiers=["CVE-2026-0003"], repository_url="https://github.com/traefik/traefik",
               affected_repository_urls=["https://github.com/traefik/traefik", "https://github.com/o/x"]),
        record(uuid="CVE-2026-0004", identifiers=["CVE-2026-0004"], withdrawn_at="2026-01-01"),
    ]}
    assert cve.ecosystems_owned_ids(recs, {"traefik": APP}) == {"traefik": {"CVE-2026-0001"}}


def test_repository_url_alone_is_not_ownership():
    rec = record(repository_url="https://github.com/traefik/traefik", affected_repository_urls=[])
    assert not cve.ecosystems_record_owned(rec, APP)


def test_upper_case_stored_ghsa_alias_matches():
    state = _state(_adv("CVE-9", aliases=["GHSA-C6HX-PJC3-7FQR"]))
    ids = {"GHSA-c6hx-pjc3-7fqr"}
    up = cve.confirm_with_ecosystems(state, {"traefik": ids}, "d", {"traefik": ids})
    assert [e["id"] for e in up] == ["CVE-9"]
    assert "GHSA-c6hx-pjc3-7fqr" in cve.known_ids(state["apps"]["traefik"])


def test_promoted_ecosystems_advisory_is_not_staff_only():
    promoted = _adv("A", source="ecosystems")
    promoted["confidence"] = "ghsa"
    assert not cve.ecosystems_only({"open": [promoted]})
    assert cve.staff_only_ecosystems(_adv("A", source="ecosystems"))


def test_ghsa_budget_keeps_reservation_when_ecosystems_is_off(monkeypatch, tmp_path):
    captured = {}

    def fake_scan(*args, lookup_keys=None, **kwargs):
        captured["keys"] = set(lookup_keys)
        return 0, None, 0, 0, False, 0
    monkeypatch.setattr(cve, "scan_ghsa", fake_scan)
    sec = tmp_path / "security"
    sec.mkdir()
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "releases.yml").write_text(
        "releases:\n  - name: Traefik\n    repo: traefik/traefik\n    app_reference: traefik\n")
    eco = cve.ecosystems_to_advisory(record(), APP, "2026-12-01", {})
    (sec / "latest.json").write_text(json.dumps({"schema_version": 1, "removed_apps": {}, "apps": {
        "traefik": {"app_reference": "traefik", "name": "Traefik", "repo": "traefik/traefik",
                    "open": [eco], "archived": []}}}))
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(cve, "fetch_latest_release", lambda *a, **k: (None, "http_500"))
    monkeypatch.setattr(cve, "fetch_nvd", lambda *a, **k: [])
    monkeypatch.setattr(cve, "fetch_nvd_modified", lambda *a, **k: [])
    monkeypatch.setattr(sys, "argv", ["cve_feed", "--root", str(tmp_path), "--date", "2026-12-08",
                                      "--no-kev", "--no-osv", "--no-ecosystems"])
    cve.main()
    assert captured["keys"] == {"traefik"}


def test_only_the_apps_own_package_gives_versions():
    pkg = lambda name: {"package_name": name, "versions": [
        {"first_patched_version": "1.2.3", "vulnerable_version_range": "< 1.2.3"}]}
    assert cve._ecosystems_versions(record(packages=[pkg("github.com/traefik/traefik-plugin-x")]),
                                    APP) == ([], [])
    assert cve._ecosystems_versions(record(packages=[pkg("github.com/traefik/traefik/v3")]),
                                    APP)[1] == ["1.2.3"]
    assert cve._ecosystems_versions(record(packages=[pkg("traefik")]), APP)[1] == ["1.2.3"]


def test_prose_fix_ignored_for_a_record_that_only_references_the_repo():
    rec = record(packages=[], description="OtherProduct before 1.2.3 allows XSS.",
                 affected_repository_urls=["https://github.com/traefik/traefik",
                                           "https://github.com/other/product"])
    adv = cve.ecosystems_to_advisory(rec, APP, "2026-12-01", {})
    assert adv["fixed_in"] is None
    owned = cve.ecosystems_to_advisory(
        record(packages=[], description="Traefik before 3.7.20 allows XSS."), APP, "2026-12-01", {})
    assert owned["fixed_in"] == "3.7.20"


def _apps(n):
    return [{"repo": f"o/r{i}", "owner": "o", "repo_slug": f"r{i}", "app_reference": f"r{i}"}
            for i in range(n)]


def test_sustained_outage_stops_the_scan():
    calls = []

    def fetch(url):
        calls.append(url)
        return None, "transport", None
    _listed, errors, _recs, total = cve.scan_ecosystems(_apps(60), "d", fetch=fetch, workers=1)
    assert total == 60 and len(errors) == 60
    assert len(calls) == cve.ECOSYSTEMS_MAX_FAILS_IN_ROW
    assert list(errors.values()).count("outage") == 60 - cve.ECOSYSTEMS_MAX_FAILS_IN_ROW


def test_deadline_stops_the_scan_and_keeps_answers():
    t = {"now": 0}

    def fetch(url):
        t["now"] += 10
        return [], None, 4000
    listed, errors, _recs, _total = cve.scan_ecosystems(
        _apps(10), "d", fetch=fetch, workers=1, seconds=25, clock=lambda: t["now"])
    assert len(listed) == 3 and set(errors.values()) == {"deadline"}

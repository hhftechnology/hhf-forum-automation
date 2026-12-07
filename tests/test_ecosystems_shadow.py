import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from email.message import Message
from urllib.error import HTTPError, URLError

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "security" / "scripts"
sys.path.insert(0, str(SCRIPTS))
try:
    import ecosystems_client as api
    import ecosystems_shadow as shadow
finally:
    sys.path.remove(str(SCRIPTS))

START = "2026-12-05T00:00:00Z"
END = "2026-12-06T00:00:00Z"


def row(uuid="GHSA-2345-6789-cfgh", repo="https://github.com/example/demo",
        time="2026-12-05T04:00:00Z", withdrawn=None):
    return {"uuid": uuid, "identifiers": ["CVE-2026-12345"], "severity": "high",
            "repository_url": repo, "updated_at": time, "withdrawn_at": withdrawn}


def test_repository_identity_never_guesses_host_or_component():
    assert shadow.repo_id("Example/Demo") == shadow.repo_id("https://github.com/example/demo.git/")
    assert shadow.repo_id("https://gitlab.com/example/group/demo") == "gitlab.com/example/group/demo"
    assert shadow.repo_id("https://codeberg.org/example/demo") != shadow.repo_id("Example/Demo")
    for bad in ("https://github.com.evil.com/example/demo", "https://github.com@example.com/ex/demo",
                "https://github.com/example/demo/issues/1", "https://github.com/example/%64emo",
                "https://github.com/example/demo?secret=1"):
        assert shadow.repo_id(bad) is None


def test_complete_window_requires_terminal_page_not_short_page():
    pages = {1: [row()], 2: []}
    assert len(shadow.collect(lambda _, n: pages[n], api.utc(START), api.utc(END))) == 1


def test_repeated_or_stale_page_does_not_succeed(monkeypatch):
    with pytest.raises(api.Unavailable, match="unstable_pagination"):
        shadow.collect(lambda _, n: [row()], api.utc(START), api.utc(END))
    monkeypatch.setattr(shadow, "MAX_PAGES", 1)
    with pytest.raises(api.Unavailable, match="incomplete_window"):
        shadow.collect(lambda _, n: [row()], api.utc(START), api.utc(END))


def test_end_is_exclusive():
    page = [row(), row("GHSA-2345-6789-cfgj", time=END)]
    assert len(shadow.collect(lambda _, n: page if n == 1 else [], api.utc(START), api.utc(END))) == 1


def test_exact_affected_repo_and_aliases_and_withdrawals():
    item = row(withdrawn=END)
    item["affected_repository_urls"] = ["https://codeberg.org/example/demo"]
    findings = [shadow.shape(item)]
    events = [("archived", {"app_reference": k, "id": "CVE-2026-12345",
                             "severity": "HIGH", "archive_reason": "withdrawn"})
              for k in ("correct", "wrong")]
    inventory = [{"repo": "codeberg.org/example/demo", "app_reference": "correct"},
                 {"repo": "example/demo", "app_reference": "wrong"}]
    assert shadow.compare(findings, inventory, events) == {
        "archived_not_observed": 1, "archived_seen": 1, "high_critical_not_observed": 1,
    }


def test_rate_limit_survives_process_and_profiles(tmp_path):
    now = [5000]
    path = tmp_path / "state.db"

    class Limited:
        def open(self, request, timeout):
            header = Message()
            header["Retry-After"] = "180"
            raise HTTPError(request.full_url, 429, "", header, None)

    with pytest.raises(api.Unavailable, match="rate_limited"):
        api.Client(path, clock=lambda: now[0], opener=Limited()).page(api.utc(START), 1)
    second = api.Client(path, clock=lambda: now[0], contact="ops@example.com")
    with pytest.raises(api.Unavailable, match="cooldown"):
        second.reserve()
    now[0] += 181
    second.reserve()
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT COUNT(*) FROM attempts").fetchone()[0] == 2


def test_two_process_connections_do_not_overspend(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "SECURITY_BUDGET", 3)
    path = tmp_path / "quota.db"
    clients = [api.Client(path, clock=lambda: 6000) for _ in range(8)]

    def reserve(c):
        try:
            c.reserve()
            return True
        except api.Unavailable:
            return False

    with ThreadPoolExecutor(8) as pool:
        assert sum(pool.map(reserve, clients)) == 3
    api.Client(path, clock=lambda: 9601).reserve()


def test_no_redirect_or_unbounded_payload(tmp_path):
    assert api.NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.com") is None
    for body in (b"{}", b"[false]", b"[" * 1024, b"x" * (api.MAX_BYTES + 1)):
        with pytest.raises(api.Unavailable):
            api.decode(body)

    class Broken:
        def open(self, request, timeout):
            raise URLError("not a public error message")

    path = tmp_path / "state.db"
    with pytest.raises(api.Unavailable, match="network_unavailable"):
        api.Client(path, opener=Broken()).page(api.utc(START), 1)
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT COUNT(*) FROM attempts").fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM completed").fetchone()[0] == 0


def fixture(tmp, split=False):
    def save(path, obj):
        path.write_text(json.dumps(obj))

    path = tmp / "receipt.json"
    event = {"id": "CVE-2026-12345", "app_reference": "demo", "severity": "HIGH"}
    data = {"schema_version": 1, "date": "2026-12-05", "new": [event], "updated": [], "archived": [],
            "window": {"start": START, "end": END}, "summary": {"new": 1, "updated": 0, "archived": 0}}
    if split:
        data["new"] = []
        data["parts"] = ["runs/2026-12-05-part-001.json"]
        save(tmp / "2026-12-05-part-001.json", {"part": 1, "schema_version": 1, "date": data["date"],
                                                "new": [event], "updated": [], "archived": []})
    save(path, data)
    (tmp / "releases.yml").write_text("releases:\n - repo: example/demo\n   app_reference: demo\n")
    (tmp / "capture").mkdir()
    save(tmp / "capture/1.json", [row()])
    save(tmp / "capture/2.json", [])
    return path


@pytest.mark.parametrize("split", [False, True])
def test_cli_capture_never_changes_inputs(tmp_path, split):
    receipt = fixture(tmp_path, split)
    signature = {f: f.read_bytes() for f in tmp_path.rglob("*") if f.is_file()}
    result = subprocess.run([sys.executable, str(SCRIPTS / "ecosystems_shadow.py"),
                             "--receipt", str(receipt), "--releases-file", str(tmp_path / "releases.yml"),
                             "--capture", str(tmp_path / "capture")], check=True, capture_output=True)
    report = json.loads(result.stdout)
    assert report["status"] == "observed"
    assert report["legacy_events"] == {"new_seen": 1}
    assert report["index_freshness"] == "unverified"
    assert {f: f.read_bytes() for f in tmp_path.rglob("*") if f.is_file()} == signature


def test_missing_split_part_does_not_look_like_no_advisories(tmp_path, capsys):
    receipt = fixture(tmp_path, split=True)
    (tmp_path / "2026-12-05-part-001.json").unlink()
    result = shadow.main(["--receipt", str(receipt), "--capture", str(tmp_path / "capture")])
    assert result == 2
    assert json.loads(capsys.readouterr().out)["status"] == "unavailable"

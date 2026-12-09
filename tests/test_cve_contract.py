
"""Offline contract checks shared with the consumer; no live requests."""
import importlib.util
import json
from pathlib import Path
import shutil

import pytest

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures" / "cve_contract"
SCRIPT = HERE.parent / "security" / "scripts" / "validate_cve_feed.py"
spec = importlib.util.spec_from_file_location("validate_cve_feed", SCRIPT)
contract = importlib.util.module_from_spec(spec)
spec.loader.exec_module(contract)


@pytest.fixture
def split(tmp_path):
    return shutil.copytree(FIXTURES / "split", tmp_path / "security")


def edit(path, mutate):
    doc = json.loads(path.read_bytes())
    mutate(doc)
    path.write_text(json.dumps(doc), encoding="utf-8")


@pytest.mark.parametrize("variant", ["inline", "split"])
def test_shared_fixtures_validate(variant):
    assert contract.validate_v1(FIXTURES / variant)["schema_version"] == 1


@pytest.mark.parametrize(
    ("mutate", "error"),
    [
        (lambda doc: doc["archive_files"].__setitem__(0, "../state-001.json"),
         "invalid_archive_manifest"),
        (lambda doc: doc["archive_files"].__setitem__(1, doc["archive_files"][0]),
         "invalid_archive_manifest"),
        (lambda doc: doc["apps"]["sample"].update(archived=[]), "invalid_shape"),
        (lambda doc: doc["apps"]["sample"].update(archived_count=5), "archive_count_mismatch"),
        (lambda doc: doc["apps"]["sample"]["open"].append(
            dict(doc["apps"]["sample"]["open"][0], confidence="text")), "conflicting_open"),
        (lambda doc: doc["removed_apps"].update(sample=doc["apps"]["sample"]),
         "conflicting_app_section"),
    ],
)
def test_rejects_semantically_invalid_root(split, mutate, error):
    edit(split / "latest.json", mutate)
    with pytest.raises(contract.ContractError, match=error):
        contract.validate_v1(split)


@pytest.mark.parametrize(
    ("mutate", "error"),
    [
        (lambda doc: doc.update(generated_at="2026-12-07T00:00:00Z"), "archive_generation_mismatch"),
        (lambda doc: doc.update(part=2), "invalid_archive_part"),
        (lambda doc: doc["apps"]["sample"].update(repo="wrong/repo"), "archive_identity_mismatch"),
        (lambda doc: doc["apps"]["sample"]["archived"][0].update(status="open"), "invalid_advisory"),
        (lambda doc: doc["apps"].update(unlisted=doc["apps"]["sample"]), "archive_identity_mismatch"),
    ],
)
def test_rejects_semantically_invalid_part(split, mutate, error):
    edit(split / "archive/state-001.json", mutate)
    with pytest.raises(contract.ContractError, match=error):
        contract.validate_v1(split)


def test_rejects_missing_part(split):
    (split / "archive/state-002.json").unlink()
    with pytest.raises(contract.ContractError, match="missing_file"):
        contract.validate_v1(split)


def test_rejects_oversized_part_and_total_including_pinned_root(split, monkeypatch):
    part = split / "archive/state-001.json"
    monkeypatch.setattr(contract, "MAX_PART", part.stat().st_size - 1)
    with pytest.raises(contract.ContractError, match="download_budget_exceeded"):
        contract.validate_v1(split)
    monkeypatch.setattr(contract, "MAX_PART", contract.MAX_ROOT)
    total = sum(path.stat().st_size for path in split.rglob("*.json"))
    monkeypatch.setattr(contract, "MAX_TOTAL", total)
    with pytest.raises(contract.ContractError, match="download_budget_exceeded"):
        contract.validate_v1(split)


def test_v2_publish_is_additive_and_leaves_previous_manifest_usable_on_failure(split):
    root = split / "latest.json"
    original = root.read_bytes()
    contract.publish_v2(split)
    manifest = split / "v2/latest.json"
    old_manifest = manifest.read_bytes()
    assert root.read_bytes() == original
    assert contract.validate_v2(split / "v2") == json.loads(original)
    contract.publish_v2(split)
    assert manifest.read_bytes() == old_manifest

    edit(root, lambda doc: doc["apps"]["sample"].update(archived_count=123))
    with pytest.raises(contract.ContractError, match="archive_count_mismatch"):
        contract.publish_v2(split)
    assert manifest.read_bytes() == old_manifest
    assert contract.validate_v2(split / "v2") == json.loads(original)


def test_v2_rejects_tampering_and_unsafe_path(split):
    contract.publish_v2(split)
    manifest = split / "v2/latest.json"
    archive = json.loads(manifest.read_bytes())["files"][1]
    blob = split / "v2" / archive["path"]
    body = blob.read_bytes()
    blob.write_bytes(body.replace(b"historical", b"abcdefghij"))
    with pytest.raises(contract.ContractError, match="blob_integrity_mismatch"):
        contract.validate_v2(split / "v2")
    with pytest.raises(contract.ContractError, match="blob_integrity_mismatch"):
        contract.publish_v2(split)
    edit(manifest, lambda doc: doc["files"][1].update(path="../archive/state-001.json"))
    with pytest.raises(contract.ContractError, match="invalid_v2_manifest"):
        contract.validate_v2(split / "v2")


@pytest.mark.parametrize("root", [
    '{"schema_version":1,"schema_version":1,"apps":{}}',
    '{"schema_version":1,"apps":{},"score":NaN}',
])
def test_rejects_non_portable_json(split, root):
    (split / "latest.json").write_text(root, encoding="utf-8")
    with pytest.raises(contract.ContractError, match="invalid_json"):
        contract.validate_v1(split)


TIMESTAMP_CASES = json.loads((FIXTURES / "invalid-timestamp-cases.json").read_bytes())


@pytest.mark.parametrize("case", TIMESTAMP_CASES, ids=lambda case: case["field"])
@pytest.mark.parametrize("section", ["open", "archived"])
def test_split_rejects_unbounded_archive_ordering_metadata(split, case, section):
    file = "latest.json" if section == "open" else "archive/state-001.json"
    edit(split / file, lambda doc: doc["apps"]["sample"][section][0].update(
        {case["field"]: case["value"]}))
    with pytest.raises(contract.ContractError, match="invalid_advisory"):
        contract.validate_v1(split)


@pytest.mark.parametrize(("patch", "error"), [
    (lambda doc: doc["apps"]["sample"].update(open_count=2), "open_count_mismatch"),
    (lambda doc: doc["apps"]["sample"].update(open_count=True), "open_count_mismatch"),
    (lambda doc: doc.update(summary={"open": 2}), "open_count_mismatch"),
    (lambda doc: doc.update(summary={"archived": 2}), "archive_count_mismatch"),
])
def test_optional_published_totals_must_match_raw_publisher_rows(split, patch, error):
    edit(split / "latest.json", patch)
    with pytest.raises(contract.ContractError, match=error):
        contract.validate_v1(split)


@pytest.mark.parametrize(("mutate", "error"), [
    (lambda doc: doc.update(generated_at="2026-12-07T00:00:00Z"), "archive_generation_mismatch"),
    (lambda doc: doc["apps"]["sample"]["archived"].clear(), "archive_count_mismatch"),
])
def test_publisher_refuses_corrupt_prior_archives(split, mutate, error):
    from test_cve_feed import cve
    part = split / "archive/state-001.json"
    edit(part, mutate)
    before = (split / "latest.json").read_bytes(), part.read_bytes()
    with pytest.raises(ValueError, match=error):
        cve.load_state(split)
    assert ((split / "latest.json").read_bytes(), part.read_bytes()) == before


def test_empty_manifest_does_not_load_stale_files_and_invalid_inline_never_bootstraps(split):
    from test_cve_feed import cve
    edit(split / "latest.json", lambda doc: (doc.update(archive_files=[]),
         [entry.update(archived_count=0) for section in ("apps", "removed_apps")
          for entry in doc[section].values()]))
    assert cve.load_state(split)["apps"]["sample"]["archived"] == []
    (split / "latest.json").write_text("{}", encoding="utf8")
    with pytest.raises(ValueError, match="unsupported_schema"):
        cve.load_state(split)
    (split / "latest.json").unlink()
    assert cve.load_state(split) == {"apps": {}, "removed_apps": {}}


def test_actual_writer_counts_active_open_and_all_raw_archives(split, tmp_path, monkeypatch):
    from collections import Counter
    from test_cve_feed import cve

    state = cve.load_state(split)
    # Isolate the rule that removed-app open rows do not enter the active total.
    state["removed_apps"]["retired"]["open"] = [{
        "id": "CVE-2026-0004", "confidence": "repo", "status": "open",
    }]
    for section in ("apps", "removed_apps"):
        for entry in state[section].values():
            entry["open_count"] = len(entry["open"])
    root, parts = cve.latest_doc_from_state(
        state, "2026-12-08T00:00:00Z", 3, {"open": 1, "archived": 4}
    )
    out = tmp_path / "published"
    cve.write_state(out, root, parts)
    assert contract.validate_v1(out)["summary"] == {"open": 1, "archived": 4}

    reads = Counter()
    original_open = Path.open

    def count_open(path, *args, **kwargs):
        reads[path.relative_to(out).as_posix()] += 1
        return original_open(path, *args, **kwargs)

    with monkeypatch.context() as patcher:
        patcher.setattr(Path, "open", count_open)
        recovered = cve.load_state(out)
    assert reads == {"latest.json": 1, **{name: 1 for name in root["archive_files"]}}
    assert len(recovered["apps"]["sample"]["archived"]) == 3
    assert len(recovered["removed_apps"]["retired"]["archived"]) == 1
    assert "archived_count" not in recovered["apps"]["sample"]


def test_invalid_prior_generation_aborts_entire_publisher_before_output(split, monkeypatch):
    import sys
    from test_cve_feed import cve

    config = split.parent / "config"
    config.mkdir()
    (config / "releases.yml").write_text("releases: []", encoding="utf8")
    part = split / "archive/state-001.json"
    edit(part, lambda doc: doc.update(generated_at="2026-12-07T00:00:00Z"))
    old = {path: path.read_bytes() for path in split.rglob("*.json")}
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(sys, "argv", ["cve_feed", "--root", str(split.parent)])
    monkeypatch.setattr(cve, "fetch_nvd", lambda *_: pytest.fail("fetched after bad prior state"))
    with pytest.raises(ValueError, match="archive_generation_mismatch"):
        cve.main()
    assert {path: path.read_bytes() for path in split.rglob("*.json")} == old


GENERATION_CASES = json.loads((FIXTURES / "generation-timestamp-cases.json").read_bytes())


@pytest.mark.parametrize("stamp", GENERATION_CASES["valid"])
def test_canonical_split_generation_dates_validate(split, stamp):
    edit(split / "latest.json", lambda doc: doc.update(generated_at=stamp))
    for part in (split / "archive").glob("*.json"):
        edit(part, lambda doc: doc.update(generated_at=stamp))
    assert contract.validate_v1(split)["generated_at"] == stamp
    contract.publish_v2(split)
    assert contract.validate_v2(split / "v2")["generated_at"] == stamp


@pytest.mark.parametrize("stamp", GENERATION_CASES["invalid"])
def test_noncanonical_split_and_v2_generation_dates_are_invalid(split, stamp):
    contract.publish_v2(split)
    edit(split / "v2/latest.json", lambda doc: doc.update(generated_at=stamp))
    with pytest.raises(contract.ContractError, match="invalid_generation"):
        contract.validate_v2(split / "v2")
    edit(split / "latest.json", lambda doc: doc.update(generated_at=stamp))
    for part in (split / "archive").glob("*.json"):
        edit(part, lambda doc: doc.update(generated_at=stamp))
    with pytest.raises(contract.ContractError, match="invalid_generation"):
        contract.validate_v1(split)


def test_strict_generation_date_rule_does_not_change_inline_v1(tmp_path):
    inline = shutil.copytree(FIXTURES / "inline", tmp_path / "inline")
    (inline / "latest.json").write_text(
        '{"schema_version": 1, "apps": {}, "generated_at": "legacy"}', encoding="utf8"
    )
    assert contract.validate_v1(inline)["generated_at"] == "legacy"

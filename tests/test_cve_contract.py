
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

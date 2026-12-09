
"""Validate the on-disk CVE feed contract before publication; no network access."""
import argparse
from collections import Counter
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import tempfile

MAX_ROOT = 24 * 1024 * 1024
MAX_PART = 6 * 1024 * 1024
MAX_MANIFEST = 64 * 1024
MAX_TOTAL = 32 * 1024 * 1024
MAX_PARTS = 16
SECTIONS = ("apps", "removed_apps")
ADVISORY_ID = re.compile(r"(?:CVE|GO)-[0-9]{4}-[0-9]{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}")
CONFIDENCE = {"cpe", "repo", "ghsa", "product", "text"}
DIGEST = re.compile(r"[0-9a-f]{64}")
GENERATION = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


class ContractError(ValueError):
    """A stable error code that does not echo feed contents."""


def require(condition, code):
    if not condition:
        raise ContractError(code)


def read(path, limit, *, allow_missing=False):
    try:
        with path.open("rb") as file:
            body = file.read(limit + 1)
    except FileNotFoundError as error:
        if allow_missing and not path.is_symlink():
            return None
        raise ContractError("missing_file") from error
    except OSError as error:
        raise ContractError("unavailable_file") from error
    require(len(body) <= limit, "download_budget_exceeded")
    return body


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "invalid_json")
        result[key] = value
    return result


def invalid_constant(_constant):
    raise ContractError("invalid_json")


def decode(body):
    try:
        return json.loads(body.decode("utf-8"), object_pairs_hook=unique_fields,
                          parse_constant=invalid_constant)
    except (ValueError, RecursionError) as error:
        raise ContractError("invalid_json") from error


def timestamp(value):
    require(isinstance(value, str) and GENERATION.fullmatch(value), "invalid_generation")
    try:
        datetime.fromisoformat(value)
    except ValueError as error:
        raise ContractError("invalid_generation") from error


def maps(doc, *, required):
    result = {}
    for section in SECTIONS:
        default = {} if section == "removed_apps" and not required else None
        app_map = doc.get(section, default)
        require(isinstance(app_map, dict), "invalid_shape")
        result[section] = app_map
    require(not result["apps"].keys() & result["removed_apps"].keys(), "conflicting_app_section")
    return result


def validate_ordering_fields(row):
    for field in ("first_seen", "last_seen", "archived_at"):
        value = row.get(field)
        if value is not None:
            require(isinstance(value, str), "invalid_advisory")
            try:
                require(len(value.encode("utf-8")) <= 40, "invalid_advisory")
            except UnicodeEncodeError as error:
                raise ContractError("invalid_advisory") from error


def validate_rows(value, status, *, split):
    require(isinstance(value, list), "invalid_shape")
    seen = {}
    for row in value:
        require(isinstance(row, dict), "invalid_advisory")
        advisory_id, confidence = row.get("id"), row.get("confidence")
        require(
            isinstance(advisory_id, str) and ADVISORY_ID.fullmatch(advisory_id)
            and isinstance(confidence, str) and confidence in CONFIDENCE
            and row.get("status") == status,
            "invalid_advisory",
        )
        if split:
            validate_ordering_fields(row)
        if status == "open":
            require(advisory_id not in seen or seen[advisory_id] == row, "conflicting_open")
            seen[advisory_id] = row


def identity(entry):
    result = (entry.get("app_reference"), entry.get("repo"))
    require(all(value is None or isinstance(value, str) for value in result), "invalid_app_identity")
    return result


def validate_total(doc, field, actual, error):
    if field in doc:
        count = doc[field]
        require(type(count) is int and count == actual, error)


def validate_root(body):
    doc = decode(body)
    require(isinstance(doc, dict) and type(doc.get("schema_version")) is int
            and doc["schema_version"] == 1, "unsupported_schema")
    split = "archive_files" in doc
    sections = maps(doc, required=split)
    if split:
        timestamp(doc.get("generated_at"))
    paths = doc.get("archive_files", [])
    require(isinstance(paths, list) and len(paths) <= MAX_PARTS, "invalid_archive_manifest")
    require(paths == [f"archive/state-{index:03d}.json" for index in range(1, len(paths) + 1)],
            "invalid_archive_manifest")
    expected = {}
    total_open, total_archived = 0, 0
    for section, entries in sections.items():
        for key, entry in entries.items():
            require(isinstance(entry, dict), "invalid_shape")
            identity(entry)
            opened = entry.get("open")
            validate_rows(opened, "open", split=split)
            validate_total(entry, "open_count", len(opened), "open_count_mismatch")
            if section == "apps":
                total_open += len(opened)
            if split:
                count = entry.get("archived_count")
                require("archived" not in entry and type(count) is int and count >= 0, "invalid_shape")
                expected[section, key] = count
                total_archived += count
            else:
                require("archived_count" not in entry, "invalid_shape")
                archived = entry.get("archived")
                validate_rows(archived, "archived", split=split)
                total_archived += len(archived)
    summary = doc.get("summary", {})
    require(isinstance(summary, dict), "invalid_shape")
    validate_total(summary, "open", total_open, "open_count_mismatch")
    validate_total(summary, "archived", total_archived, "archive_count_mismatch")
    return doc, sections, expected, paths


def validate_documents(root, load_part, *, reconstruct=False):
    doc, sections, expected, paths = validate_root(root)
    hydrate = reconstruct and "archive_files" in doc
    if hydrate:
        for entries in sections.values():
            for entry in entries.values():
                entry["archived"] = []
                entry.pop("archived_count")
    counts, total = Counter(), len(root)
    for index, path in enumerate(paths, 1):
        body = load_part(index, path)
        total += len(body)
        require(total <= MAX_TOTAL, "download_budget_exceeded")
        part = decode(body)
        require(isinstance(part, dict) and type(part.get("schema_version")) is int
                and part["schema_version"] == 1, "unsupported_schema")
        require(part.get("generated_at") == doc["generated_at"], "archive_generation_mismatch")
        require(type(part.get("part")) is int and part["part"] == index, "invalid_archive_part")
        part_sections = maps(part, required=True)
        for section, entries in part_sections.items():
            for key, entry in entries.items():
                parent = sections[section].get(key)
                require(parent is not None and isinstance(entry, dict)
                        and identity(entry) == identity(parent), "archive_identity_mismatch")
                require("open" not in entry and "archived_count" not in entry, "invalid_archive_part")
                archived = entry.get("archived")
                validate_rows(archived, "archived", split=True)
                counts[section, key] += len(archived)
                require(counts[section, key] <= expected[section, key], "archive_count_mismatch")
                if hydrate:
                    parent["archived"].extend(archived)
    require(all(counts[key] == count for key, count in expected.items()), "archive_count_mismatch")
    return doc


def validate_v1(security, *, reconstruct=False, allow_missing=False):
    root = read(security / "latest.json", MAX_ROOT, allow_missing=allow_missing)
    if root is None:
        return None
    # The consumer's changed split-v1 path downloads a second copy of the root.
    total = 2 * len(root)

    def load_part(_index, path):
        nonlocal total
        body = read(security / path, MAX_PART)
        total += len(body)
        require(total <= MAX_TOTAL, "download_budget_exceeded")
        return body

    doc = validate_documents(root, load_part, reconstruct=reconstruct)
    require("archive_files" not in doc or total <= MAX_TOTAL, "download_budget_exceeded")
    return doc


def descriptor(kind, body):
    digest = hashlib.sha256(body).hexdigest()
    return {"kind": kind, "path": f"blobs/{digest}.json", "bytes": len(body), "sha256": digest}


def v2_document(v2, item, kind):
    require(isinstance(item, dict) and item.get("kind") == kind, "invalid_v2_manifest")
    digest, size = item.get("sha256"), item.get("bytes")
    limit = MAX_ROOT if kind == "root" else MAX_PART
    require(isinstance(digest, str) and DIGEST.fullmatch(digest)
            and item.get("path") == f"blobs/{digest}.json"
            and type(size) is int and 0 < size <= limit, "invalid_v2_manifest")
    body = read(v2 / item["path"], size)
    require(descriptor(kind, body) == item, "blob_integrity_mismatch")
    return body


def validate_v2(v2):
    manifest = read(v2 / "latest.json", MAX_MANIFEST)
    doc = decode(manifest)
    require(isinstance(doc, dict) and type(doc.get("schema_version")) is int
            and doc["schema_version"] == 2, "unsupported_schema")
    timestamp(doc.get("generated_at"))
    files = doc.get("files")
    require(isinstance(files, list) and 1 <= len(files) <= MAX_PARTS + 1, "invalid_v2_manifest")
    sizes = [item.get("bytes") if isinstance(item, dict) else None for item in files]
    require(all(type(size) is int and size > 0 for size in sizes), "invalid_v2_manifest")
    require(len(manifest) + sum(sizes) <= MAX_TOTAL, "download_budget_exceeded")
    root = v2_document(v2, files[0], "root")
    root_doc, _, _, paths = validate_root(root)
    require("archive_files" in root_doc and len(paths) + 1 == len(files), "invalid_v2_manifest")
    require(root_doc["generated_at"] == doc["generated_at"], "archive_generation_mismatch")
    return validate_documents(root, lambda index, _path: v2_document(v2, files[index], "archive"))


def atomic_write(path, body, *, immutable=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(body)
            file.close()
            if immutable:
                try:
                    path.hardlink_to(temporary)
                except FileExistsError:
                    require(read(path, len(body)) == body, "blob_integrity_mismatch")
            else:
                temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def publish_v2(security):
    """Create an opt-in parallel manifest, without changing any v1 files."""
    v2 = security / "v2"
    root = read(security / "latest.json", MAX_ROOT)
    doc, _, _, paths = validate_root(root)
    require("archive_files" in doc, "invalid_v2_manifest")
    blobs = [root] + [read(security / path, MAX_PART) for path in paths]
    validate_documents(root, lambda index, _path: blobs[index])
    items = [descriptor("root" if index == 0 else "archive", body) for index, body in enumerate(blobs)]
    manifest = (json.dumps({"schema_version": 2, "generated_at": doc["generated_at"], "files": items},
                           indent=2) + "\n").encode()
    require(len(manifest) <= MAX_MANIFEST and len(manifest) + sum(map(len, blobs)) <= MAX_TOTAL,
            "download_budget_exceeded")
    for item, body in zip(items, blobs, strict=True):
        atomic_write(v2 / item["path"], body, immutable=True)
    atomic_write(v2 / "latest.json", manifest)
    return doc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--security-dir", type=Path, default=Path(__file__).resolve().parents[1])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--publish-v2", action="store_true")
    mode.add_argument("--validate-v2", action="store_true")
    args = parser.parse_args()
    try:
        if args.publish_v2:
            publish_v2(args.security_dir)
            validate_v2(args.security_dir / "v2")
        elif args.validate_v2:
            validate_v2(args.security_dir / "v2")
        else:
            validate_v1(args.security_dir)
    except ContractError as error:
        parser.exit(1, f"invalid CVE feed contract: {error}\n")
    print("CVE feed contract validated")


if __name__ == "__main__":
    main()

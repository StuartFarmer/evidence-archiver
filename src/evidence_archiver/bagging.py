"""RFC 8493 (BagIt 1.0) bag writer with deterministic, never-overwrite output."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from .hashing import hash_file
from .ioutil import write_new_text
from .models import BagRecord, JournalEntry, ProvenanceMetadata

BAGIT_TXT = "BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n"
TAG_FILES = (
    "bag-info.txt",
    "bagit.txt",
    "manifest-sha256.txt",
    "manifest-sha512.txt",
    "metadata.json",
)

_PCT_DECODE_RE = re.compile(r"%(0A|0D)", re.IGNORECASE)
_PCT_MAP = {"0A": "\n", "0D": "\r"}


def encode_manifest_path(relpath: str) -> str:
    """Percent-encode CR and LF in manifest paths.

    This matches the Library of Congress bagit.py reference implementation
    (which decodes only %0D/%0A), so examiners' `bagit.py --validate` accepts
    our bags. Filenames literally containing "%0A"/"%0D" would be ambiguous
    under this scheme; the inventory walker rejects them up front.
    """
    return relpath.replace("\r", "%0D").replace("\n", "%0A")


def decode_manifest_path(encoded: str) -> str:
    return _PCT_DECODE_RE.sub(lambda m: _PCT_MAP[m.group(1).upper()], encoded)


def payload_oxum(entries: list[JournalEntry]) -> str:
    return f"{sum(e.byte_size for e in entries)}.{len(entries)}"


def parse_oxum(value: str) -> tuple[int, int]:
    octets, dot, count = value.partition(".")
    if not dot:
        raise ValueError(f"bad Payload-Oxum: {value!r}")
    return int(octets), int(count)


def _manifest_text(entries: list[JournalEntry], algo: str) -> str:
    lines = []
    for e in sorted(entries, key=lambda e: os.fsencode(e.relpath)):
        digest = e.sha256 if algo == "sha256" else e.sha512
        lines.append(f"{digest}  data/{encode_manifest_path(e.relpath)}\n")
    return "".join(lines)


def parse_manifest_text(text: str) -> dict[str, str]:
    """Parse '<digest>  <path>' lines into {decoded relpath (incl. data/): digest}."""
    out: dict[str, str] = {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        digest, sep, path = raw.partition("  ")
        if not sep or not digest or not path:
            raise ValueError(f"bad manifest line {lineno}: {raw!r}")
        out[decode_manifest_path(path)] = digest
    return out


def bag_info_text(fields: dict[str, str]) -> str:
    return "".join(f"{k}: {v}\n" for k, v in sorted(fields.items()))


def parse_bag_info(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for raw in text.splitlines():
        if not raw.strip():
            continue
        key, sep, value = raw.partition(": ")
        if sep:
            fields[key] = value
    return fields


def write_bag_tags(
    bag_dir: Path,
    entries: list[JournalEntry],
    info_fields: dict[str, str],
    metadata: ProvenanceMetadata,
) -> dict[str, str]:
    """Write all tag files; return sha256/sha512 of the tagmanifests and sha256 of metadata.json."""
    write_new_text(bag_dir / "bagit.txt", BAGIT_TXT)
    write_new_text(bag_dir / "manifest-sha256.txt", _manifest_text(entries, "sha256"))
    write_new_text(bag_dir / "manifest-sha512.txt", _manifest_text(entries, "sha512"))
    write_new_text(bag_dir / "bag-info.txt", bag_info_text(info_fields))
    write_new_text(bag_dir / "metadata.json", metadata.to_canonical_json())

    tag_hashes = {name: hash_file(bag_dir / name) for name in TAG_FILES}
    for algo in ("sha256", "sha512"):
        lines = []
        for name in TAG_FILES:
            digest = getattr(tag_hashes[name], algo)
            lines.append(f"{digest}  {name}\n")
        write_new_text(bag_dir / f"tagmanifest-{algo}.txt", "".join(lines))

    return {
        "tagmanifest_sha256": hash_file(bag_dir / "tagmanifest-sha256.txt").sha256,
        "tagmanifest_sha512": hash_file(bag_dir / "tagmanifest-sha512.txt").sha512,
        "metadata_sha256": tag_hashes["metadata.json"].sha256,
    }


def build_bag_record_from_disk(bag_dir: Path) -> BagRecord:
    """Reconstruct a sealed bag's manifest record by hashing its tag files."""
    info = parse_bag_info((bag_dir / "bag-info.txt").read_text(encoding="utf-8"))
    metadata = ProvenanceMetadata.model_validate_json((bag_dir / "metadata.json").read_bytes())
    return BagRecord(
        bag_id=bag_dir.name,
        source_dirname=metadata.source_dirname,
        bagging_date=info["Bagging-Date"],
        payload_oxum=info["Payload-Oxum"],
        tagmanifest_sha256=hash_file(bag_dir / "tagmanifest-sha256.txt").sha256,
        tagmanifest_sha512=hash_file(bag_dir / "tagmanifest-sha512.txt").sha512,
        metadata_sha256=hash_file(bag_dir / "metadata.json").sha256,
    )


def seal_permissions(bag_dir: Path) -> None:
    """Payload and tags read-only (0444), directories 0555, bottom-up."""
    for dirpath, dirnames, filenames in os.walk(bag_dir, topdown=False):
        for name in filenames:
            os.chmod(os.path.join(dirpath, name), 0o444)
        for name in dirnames:
            os.chmod(os.path.join(dirpath, name), 0o555)
    os.chmod(bag_dir, 0o555)


def unseal_permissions(bag_dir: Path) -> None:
    """For tests and explicit removal (`earch rm --purge`) only — never for edits."""
    os.chmod(bag_dir, 0o755)
    for dirpath, dirnames, filenames in os.walk(bag_dir):
        for name in dirnames:
            os.chmod(os.path.join(dirpath, name), 0o755)
        for name in filenames:
            os.chmod(os.path.join(dirpath, name), 0o644)


def walk_payload(bag_dir: Path) -> dict[str, int]:
    """All files under data/ (no exclusions): {relpath-from-bag-root: byte_size}."""
    data_dir = bag_dir / "data"
    result: dict[str, int] = {}

    def scan(dir_path: str, rel_prefix: str) -> None:
        with os.scandir(dir_path) as it:
            for entry in it:
                rel = rel_prefix + entry.name
                if entry.is_dir(follow_symlinks=False):
                    scan(entry.path, rel + "/")
                else:
                    result[rel] = entry.stat(follow_symlinks=False).st_size

    if data_dir.is_dir():
        scan(str(data_dir), "data/")
    return result

"""Versioned master manifest: append-only chain, each version superseding the last by hash."""

from __future__ import annotations

import hashlib
import platform
import re
from pathlib import Path

from . import __version__
from .config import (
    EXCLUSION_RULE,
    HASH_ALGORITHMS,
    MANIFEST_STEM,
    TOOL_NAME,
    UNICODE_POLICY,
    RunConfig,
    iso_utc,
)
from .bagging import parse_oxum
from .models import (
    BagRecord,
    ExclusionInfo,
    ManifestRef,
    MasterManifest,
    ToolInfo,
    Totals,
)
from .ioutil import write_new_text

_VERSION_RE = re.compile(rf"^{MANIFEST_STEM}\.v(\d+)\.json$")


def manifest_filename(version: int) -> str:
    return f"{MANIFEST_STEM}.v{version}.json"


def sha_filename(version: int) -> str:
    return f"{MANIFEST_STEM}.v{version}.sha256"


def find_versions(archive_root: Path) -> list[int]:
    versions = []
    for p in archive_root.glob(f"{MANIFEST_STEM}.v*.json"):
        m = _VERSION_RE.match(p.name)
        if m:
            versions.append(int(m.group(1)))
    return sorted(versions)


def load_manifest(archive_root: Path, version: int) -> tuple[MasterManifest, bytes]:
    path = archive_root / manifest_filename(version)
    data = path.read_bytes()
    return MasterManifest.model_validate_json(data), data


def tool_info() -> ToolInfo:
    return ToolInfo(
        name=TOOL_NAME,
        version=__version__,
        python_version=platform.python_version(),
        platform=platform.platform(),
        hash_algorithms=list(HASH_ALGORITHMS),
    )


def write_master_manifest(
    cfg: RunConfig,
    bag_records: list[BagRecord],
    source_roots: list[str],
    excluded_count: int,
) -> tuple[int, Path, str]:
    """Write the next manifest version covering `bag_records`; returns (version, path, sha256)."""
    root = cfg.archive_root
    versions = find_versions(root)
    new_version = (versions[-1] + 1) if versions else 1

    supersedes = None
    if versions:
        prev_name = manifest_filename(versions[-1])
        prev_sha = hashlib.sha256((root / prev_name).read_bytes()).hexdigest()
        supersedes = ManifestRef(file=prev_name, sha256=prev_sha)

    total_bytes = 0
    total_files = 0
    for record in bag_records:
        octets, count = parse_oxum(record.payload_oxum)
        total_bytes += octets
        total_files += count

    manifest = MasterManifest(
        version=new_version,
        supersedes=supersedes,
        archive_id=cfg.archive_id,
        created_utc=iso_utc(cfg.clock()),
        tool=tool_info(),
        source_roots=source_roots,
        exclusions=ExclusionInfo(rule=EXCLUSION_RULE, excluded_count=excluded_count),
        unicode_policy=UNICODE_POLICY,
        totals=Totals(
            bags=len(bag_records),
            payload_files=total_files,
            payload_bytes=total_bytes,
        ),
        bags=sorted(bag_records, key=lambda r: r.bag_id),
    )
    text = manifest.to_canonical_json()
    path = root / manifest_filename(new_version)
    write_new_text(path, text)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    write_new_text(root / sha_filename(new_version), f"{digest}  {manifest_filename(new_version)}\n")
    return new_version, path, digest

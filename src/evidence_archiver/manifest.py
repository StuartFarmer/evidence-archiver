"""Versioned master manifest: append-only chain, each version superseding the last by hash."""

from __future__ import annotations

import hashlib
import os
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

# Only the LATEST manifest lives at the vault root; superseded versions are
# moved (bytes untouched) into this folder so the root stays tidy.
HISTORY_DIRNAME = "manifests"


def manifest_filename(version: int) -> str:
    return f"{MANIFEST_STEM}.v{version}.json"


def sha_filename(version: int) -> str:
    return f"{MANIFEST_STEM}.v{version}.sha256"


def resolve_manifest_file(archive_root: Path, filename: str) -> Path | None:
    """Find a manifest-related file at the root or in the manifests/ history dir."""
    for base in (archive_root, archive_root / HISTORY_DIRNAME):
        candidate = base / filename
        if candidate.exists():
            return candidate
    return None


def manifest_path(archive_root: Path, version: int) -> Path:
    found = resolve_manifest_file(archive_root, manifest_filename(version))
    return found if found is not None else archive_root / manifest_filename(version)


def sha_path(archive_root: Path, version: int) -> Path:
    found = resolve_manifest_file(archive_root, sha_filename(version))
    return found if found is not None else archive_root / sha_filename(version)


def find_versions(archive_root: Path) -> list[int]:
    versions = set()
    for base in (archive_root, archive_root / HISTORY_DIRNAME):
        if base.is_dir():
            for p in base.glob(f"{MANIFEST_STEM}.v*.json"):
                m = _VERSION_RE.match(p.name)
                if m:
                    versions.add(int(m.group(1)))
    return sorted(versions)


def load_manifest(archive_root: Path, version: int) -> tuple[MasterManifest, bytes]:
    data = manifest_path(archive_root, version).read_bytes()
    return MasterManifest.model_validate_json(data), data


def archive_superseded(archive_root: Path, latest_version: int) -> None:
    """Move every pre-latest manifest (and its .sha256) into manifests/, bytes unchanged."""
    history = archive_root / HISTORY_DIRNAME
    for version in find_versions(archive_root):
        if version >= latest_version:
            continue
        for name in (manifest_filename(version), sha_filename(version)):
            source = archive_root / name
            if source.exists():
                history.mkdir(parents=True, exist_ok=True)
                target = history / name
                if not target.exists():
                    os.rename(source, target)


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
        prev_sha = hashlib.sha256(manifest_path(root, versions[-1]).read_bytes()).hexdigest()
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
    archive_superseded(root, new_version)
    return new_version, path, digest

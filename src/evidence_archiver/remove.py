"""`earch rm`: remove an item from the vault, honestly.

Removal never rewrites history: the removal (and its reason) is appended to the
log, a new manifest version without the item is chained on, and every earlier
manifest version — including timestamped ones — still truthfully records that
the item existed. By default the item is moved to .earch/trash/ (recoverable);
--purge deletes it outright.
"""

from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .bagging import unseal_permissions
from .config import iso_utc
from .ioutil import fsync_dir, write_new_text
from .journal import load_journal
from .log import CollectionLog
from .manifest import find_versions, load_manifest, write_master_manifest
from .models import ProvenanceMetadata
from .vault import VaultRunConfig

_BARE_ID_RE = re.compile(r"^EVID-\d{6}$")


class ItemNotFoundError(RuntimeError):
    pass


@dataclass
class RemoveResult:
    dirname: str
    purged: bool
    trashed_to: Optional[str]
    manifest_version: int
    manifest_sha256: str


def resolve_item(cfg: VaultRunConfig, ref: str) -> Path:
    """Accept an item dirname, a bare EVID id, or a path to the item folder."""
    bags = cfg.paths.bags
    direct = bags / Path(ref).name
    if direct.is_dir() and direct.parent == bags:
        return direct
    if _BARE_ID_RE.fullmatch(ref):
        matches = sorted(bags.glob(f"{ref}__*"))
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise ItemNotFoundError(
                f"{ref} is ambiguous: {', '.join(m.name for m in matches)}"
            )
    as_path = Path(ref).expanduser()
    if as_path.exists():
        resolved = as_path.resolve()
        if resolved.parent == bags.resolve() and resolved.is_dir():
            return bags / resolved.name
        raise ItemNotFoundError(f"{ref} is not an item folder inside {bags}")
    raise ItemNotFoundError(f"no vault item matches {ref!r}")


def _rebuild_sha_index(cfg: VaultRunConfig) -> None:
    """Recreate dedupe sentinels from the journals of the items still present."""
    index = cfg.paths.sha_index
    index.mkdir(parents=True, exist_ok=True)
    for sentinel in index.iterdir():
        sentinel.unlink()
    for item in sorted(cfg.paths.bags.iterdir(), key=lambda p: p.name):
        if not item.is_dir():
            continue
        for entry in load_journal(cfg.paths.logs_journal / f"{item.name}.jsonl"):
            sentinel = index / entry.sha256
            if not sentinel.exists():
                write_new_text(sentinel, f"{item.name}/data/{entry.relpath}\n")


def remove_item(
    cfg: VaultRunConfig,
    log: CollectionLog,
    ref: str,
    reason: str,
    purge: bool = False,
) -> RemoveResult:
    if not reason.strip():
        raise ValueError("a removal reason is required (recorded in the log)")
    item_dir = resolve_item(cfg, ref)
    dirname = item_dir.name

    details: dict = {}
    meta_path = item_dir / "metadata.json"
    if meta_path.exists():
        meta = ProvenanceMetadata.model_validate_json(meta_path.read_bytes())
        details = {"files": meta.file_count, "bytes": meta.byte_count, "source": meta.source_path}

    trashed_to: Optional[str] = None
    if purge:
        unseal_permissions(item_dir)
        shutil.rmtree(item_dir)
    else:
        trash = cfg.paths.earch_dir / "trash"
        trash.mkdir(parents=True, exist_ok=True)
        dest = trash / f"{dirname}__removed-{iso_utc(cfg.clock()).replace(':', '')}"
        os.chmod(item_dir, 0o755)  # macOS rename across parents rewrites ".."
        os.rename(item_dir, dest)
        os.chmod(dest, 0o555)
        trashed_to = str(dest)
    fsync_dir(cfg.paths.bags)

    _rebuild_sha_index(cfg)

    from .bagging import build_bag_record_from_disk

    records = [
        build_bag_record_from_disk(p)
        for p in sorted(cfg.paths.bags.iterdir(), key=lambda p: p.name)
        if p.is_dir()
    ]
    versions = find_versions(cfg.archive_root)
    prev_excluded = 0
    if versions:
        prev_manifest, _ = load_manifest(cfg.archive_root, versions[-1])
        prev_excluded = prev_manifest.exclusions.excluded_count
    version, _path, digest = write_master_manifest(
        cfg, records, [str(cfg.archive_root)], prev_excluded
    )
    log.event(
        "item_removed",
        dirname=dirname,
        reason=reason,
        purged=purge,
        trashed_to=trashed_to,
        manifest_version=version,
        **details,
    )
    return RemoveResult(
        dirname=dirname,
        purged=purge,
        trashed_to=trashed_to,
        manifest_version=version,
        manifest_sha256=digest,
    )

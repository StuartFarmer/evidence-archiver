"""Deterministic source walks, exclusions, hazard flags, and collection planning."""

from __future__ import annotations

import os
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from .config import EXCLUDED_BASENAMES, INFLIGHT_SUFFIX, iso_utc_from_epoch
from .models import InventoryEntry

LOOSE_FILES_ID = "loose-files"

_AMBIGUOUS_PCT_RE = re.compile(r"%0[AD]", re.IGNORECASE)


class AmbiguousNameError(RuntimeError):
    pass


class SymlinkFoundError(RuntimeError):
    pass


class UnsupportedFileError(RuntimeError):
    pass


class InflightNameError(RuntimeError):
    pass


def slugify(name: str) -> str:
    ascii_name = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode()
    out: list[str] = []
    pending_dash = False
    for ch in ascii_name.lower():
        if ch.isalnum():
            if pending_dash and out:
                out.append("-")
            out.append(ch)
            pending_dash = False
        else:
            pending_dash = True
    return "".join(out) or "collection"


@dataclass(frozen=True)
class WalkResult:
    entries: tuple[InventoryEntry, ...]
    excluded: tuple[str, ...]
    total_bytes: int


def _make_entry(relpath: str, st: os.stat_result) -> InventoryEntry:
    flags: list[str] = []
    is_ascii = relpath.isascii()
    is_nfc = unicodedata.is_normalized("NFC", relpath)
    if not is_ascii:
        flags.append("non-ascii")
    if not is_nfc:
        flags.append("non-nfc")
    return InventoryEntry(
        relpath=relpath,
        byte_size=st.st_size,
        mtime_utc=iso_utc_from_epoch(st.st_mtime),
        mode=f"{st.st_mode & 0o7777:04o}",
        is_ascii=is_ascii,
        is_nfc=is_nfc,
        flags=flags,
    )


def walk_tree(root: Path, top_level_only: bool = False) -> WalkResult:
    """Walk `root` deterministically. Symlinks and special files are hard errors."""
    files: list[tuple[str, os.stat_result]] = []
    excluded: list[str] = []

    def scan(dir_path: str, rel_prefix: str) -> None:
        with os.scandir(dir_path) as it:
            for entry in it:
                rel = rel_prefix + entry.name
                if entry.is_symlink():
                    raise SymlinkFoundError(f"symlink found (refusing to dereference): {rel}")
                if entry.is_dir(follow_symlinks=False):
                    if not top_level_only:
                        scan(entry.path, rel + "/")
                elif entry.is_file(follow_symlinks=False):
                    if entry.name in EXCLUDED_BASENAMES:
                        excluded.append(rel)
                        continue
                    if entry.name.endswith(INFLIGHT_SUFFIX):
                        raise InflightNameError(
                            f"source filename collides with in-flight suffix: {rel}"
                        )
                    if _AMBIGUOUS_PCT_RE.search(rel):
                        raise AmbiguousNameError(
                            f"filename contains a literal %0A/%0D sequence, which is "
                            f"ambiguous in BagIt manifests: {rel}"
                        )
                    files.append((rel, entry.stat(follow_symlinks=False)))
                else:
                    raise UnsupportedFileError(f"unsupported file type (fifo/socket/device): {rel}")

    scan(str(root), "")
    files.sort(key=lambda t: os.fsencode(t[0]))
    excluded.sort(key=os.fsencode)

    entries = [_make_entry(rel, st) for rel, st in files]
    casefolded: dict[str, list[InventoryEntry]] = {}
    for e in entries:
        casefolded.setdefault(e.relpath.casefold(), []).append(e)
    for group in casefolded.values():
        if len(group) > 1:
            for e in group:
                e.flags.append("casefold-collision")
    return WalkResult(
        entries=tuple(entries),
        excluded=tuple(excluded),
        total_bytes=sum(e.byte_size for e in entries),
    )


@dataclass(frozen=True)
class CollectionPlan:
    bag_id: str
    source_dirname: str
    source_path: Path
    source_scope: str  # "directory" | "root-files" | "captures"
    walk: WalkResult


def plan_collections(source_root: Path, only: set[str] | None = None) -> list[CollectionPlan]:
    """One plan per top-level directory (sorted by byte order) plus a loose-files plan.

    `only` filters by original dirname, bag slug, or "loose-files".
    """
    if not source_root.is_dir():
        raise FileNotFoundError(f"source root not found: {source_root}")
    dirnames: list[str] = []
    with os.scandir(source_root) as it:
        for entry in it:
            if entry.is_symlink():
                raise SymlinkFoundError(f"symlink at source root: {entry.name}")
            if entry.is_dir(follow_symlinks=False):
                dirnames.append(entry.name)
    dirnames.sort(key=os.fsencode)

    slugs: dict[str, str] = {}
    used: set[str] = {LOOSE_FILES_ID}
    for name in dirnames:
        slug = slugify(name)
        candidate, n = slug, 1
        while candidate in used:
            n += 1
            candidate = f"{slug}-{n}"
        used.add(candidate)
        slugs[name] = candidate

    plans: list[CollectionPlan] = []
    for name in dirnames:
        if only and name not in only and slugs[name] not in only:
            continue
        plans.append(
            CollectionPlan(
                bag_id=slugs[name],
                source_dirname=name,
                source_path=source_root / name,
                source_scope="directory",
                walk=walk_tree(source_root / name),
            )
        )

    if only is None or LOOSE_FILES_ID in only:
        loose = walk_tree(source_root, top_level_only=True)
        if loose.entries:
            plans.append(
                CollectionPlan(
                    bag_id=LOOSE_FILES_ID,
                    source_dirname="",
                    source_path=source_root,
                    source_scope="root-files",
                    walk=loose,
                )
            )
    return plans

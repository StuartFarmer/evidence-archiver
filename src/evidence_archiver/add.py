"""`earch add`: seal one evidence item into the vault and chain a new manifest."""

from __future__ import annotations

import os
import shutil
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from . import __version__
from .bagging import (
    build_bag_record_from_disk,
    payload_oxum,
    seal_permissions,
    write_bag_tags,
)
from .capture import CaptureError
from .capture_web import capture_url, default_slug
from .capture_youtube import capture_youtube
from .config import SOURCE_ORGANIZATION, iso_utc
from .hashing import copy_and_hash, hash_file
from .inventory import _make_entry, slugify, walk_tree
from .ioutil import fsync_dir, write_new_text
from .journal import JournalEntry
from .log import CollectionLog
from .manifest import find_versions, load_manifest, write_master_manifest
from .models import CrossCheck, ProvenanceMetadata, canonical_json
from .vault import VaultRunConfig, next_item_id

_DATE_PREFIX_LEN = len("2026-01-01__")


class DuplicateContentError(RuntimeError):
    pass


def _tool_versions(cfg) -> dict[str, str]:
    import platform as _platform
    import subprocess

    versions = {"evidence_archiver": __version__, "python": _platform.python_version()}
    try:
        out = subprocess.run(
            [cfg.openssl, "version"], capture_output=True, text=True, timeout=10
        )
        versions["openssl"] = out.stdout.strip() or "unavailable"
    except OSError:
        versions["openssl"] = "unavailable"
    return versions


@dataclass
class AddResult:
    item_id: str
    dirname: str
    kind: str
    file_count: int
    byte_count: int
    manifest_version: int
    manifest_sha256: str
    duplicate_note: str = ""


def infer_kind(target: str) -> str:
    if target.startswith(("http://", "https://")):
        host = urllib.parse.urlparse(target).netloc.lower()
        return "youtube" if ("youtube.com" in host or "youtu.be" in host) else "url"
    p = Path(target).expanduser()
    if p.is_dir():
        return "folder"
    if p.is_file():
        return "file"
    raise FileNotFoundError(f"target is neither an existing path nor a URL: {target}")


def _clean_stale_staging(cfg: VaultRunConfig, log: CollectionLog) -> None:
    """A crashed add leaves only staging garbage (never recorded anywhere) — remove it."""
    stale: list[str] = []
    for area in (cfg.paths.staging, cfg.inbox):
        if area.exists():
            for entry in area.iterdir():
                stale.append(entry.name)
                shutil.rmtree(entry) if entry.is_dir() else entry.unlink()
    if stale:
        log.event("staging_cleaned", removed=sorted(stale))


def _bag_info_fields(
    cfg: VaultRunConfig, item_id: str, description: str, sender: str, oxum: str
) -> dict[str, str]:
    return {
        "Bag-Group-Identifier": cfg.archive_id,
        "Bag-Software-Agent": f"evidence-archiver {__version__}",
        "Bagging-Date": iso_utc(cfg.clock())[:10],
        "Contact-Email": cfg.actor,
        "External-Description": description,
        "External-Identifier": f"{cfg.archive_id}/{item_id}",
        "Internal-Sender-Identifier": sender,
        "Payload-Oxum": oxum,
        "Source-Organization": SOURCE_ORGANIZATION,
    }


def _existing_pointer(cfg: VaultRunConfig, sha256: str) -> Optional[str]:
    sentinel = cfg.paths.sha_index / sha256
    if sentinel.exists():
        return sentinel.read_text("utf-8").strip()
    return None


def _write_sentinels(cfg: VaultRunConfig, dirname: str, entries: list[JournalEntry]) -> None:
    for e in entries:
        sentinel = cfg.paths.sha_index / e.sha256
        try:
            write_new_text(sentinel, f"{dirname}/data/{e.relpath}\n")
        except FileExistsError:
            pass  # first occurrence stays canonical


def add_item(
    cfg: VaultRunConfig,
    log: CollectionLog,
    target: str,
    kind: Optional[str] = None,
    slug: Optional[str] = None,
    notes: str = "",
    allow_duplicate: bool = False,
    use_spn: bool = True,
    use_wget: Optional[bool] = None,
    crawl: bool = False,
    depth: int = 5,
    on_chunk=None,
    reporter=None,
) -> AddResult:
    paths = cfg.paths
    paths.ensure()
    _clean_stale_staging(cfg, log)
    kind = kind or infer_kind(target)

    source_scope = {"file": "file", "folder": "directory", "url": "remote", "youtube": "remote"}[kind]
    capture_dir: Optional[Path] = None
    capture_id: Optional[str] = None
    source_walk = None
    source_path: Path | None = None
    dup_note = ""

    if kind in ("url", "youtube"):
        if kind == "url":
            capture_id, _record = capture_url(
                cfg, log, target, slug=slug, use_wget=use_wget, use_spn=use_spn,
                notes=notes, crawl=crawl, depth=depth, reporter=reporter,
            )
        else:
            capture_id, _record = capture_youtube(
                cfg, log, target, slug=slug, use_spn=use_spn, notes=notes,
                reporter=reporter,
            )
        capture_dir = cfg.inbox / capture_id
        if slug is None:
            slug = capture_id[_DATE_PREFIX_LEN:] or "capture"
        description = f"Captured {kind}{' (site crawl)' if crawl and kind == 'url' else ''}: {target}"
        sender = target
        source_dirname = slug
    else:
        source_path = Path(target).expanduser().resolve()
        if slug is None:
            slug = slugify(source_path.stem if kind == "file" else source_path.name)[:60]
        if kind == "file":
            digest = hash_file(source_path, cfg.chunk_size).sha256
            pointer = _existing_pointer(cfg, digest)
            if pointer is not None:
                if not allow_duplicate:
                    raise DuplicateContentError(
                        f"identical content already in the vault at {pointer} "
                        f"(sha256 {digest}); re-run with --allow-duplicate to add anyway"
                    )
                dup_note = f"duplicate of {pointer} (added with --allow-duplicate)"
        else:
            source_walk = walk_tree(source_path)
            if not source_walk.entries:
                raise RuntimeError(f"folder is empty (nothing to add): {source_path}")
        description = (
            f'Copy of file "{source_path.name}"'
            if kind == "file"
            else f'Copy of folder "{source_path.name}"'
        )
        sender = str(source_path)
        source_dirname = source_path.name

    item_id = next_item_id(paths)
    dirname = f"{item_id}__{slug}"
    staging_item = paths.staging / dirname
    (staging_item / "data").mkdir(parents=True)
    log.event("item_started", item_id=item_id, dirname=dirname, kind=kind, target=target)

    entries: list[JournalEntry] = []
    excluded: list[str] = []

    def journal_entry(relpath: str, result, mtime_utc: str) -> None:
        entries.append(
            JournalEntry(
                relpath=relpath,
                byte_size=result.byte_size,
                sha256=result.sha256,
                sha512=result.sha512,
                source_mtime_utc=mtime_utc,
                copied_at_utc=iso_utc(cfg.clock()),
            )
        )

    if kind == "file":
        assert source_path is not None
        entry = _make_entry(source_path.name, source_path.stat())
        result = copy_and_hash(
            source_path, staging_item / "data" / source_path.name, cfg.chunk_size, on_chunk
        )
        journal_entry(source_path.name, result, entry.mtime_utc)
        inventory_entries = [entry]
    elif kind == "folder":
        assert source_walk is not None and source_path is not None
        for inv in source_walk.entries:
            result = copy_and_hash(
                source_path / inv.relpath,
                staging_item / "data" / inv.relpath,
                cfg.chunk_size,
                on_chunk,
            )
            journal_entry(inv.relpath, result, inv.mtime_utc)
        excluded = list(source_walk.excluded)
        inventory_entries = list(source_walk.entries)
        already = [e for e in entries if _existing_pointer(cfg, e.sha256)]
        if already:
            dup_note = (
                f"{len(already)} of {len(entries)} files duplicate content already in the vault "
                f"(e.g. {already[0].relpath} == {_existing_pointer(cfg, already[0].sha256)})"
            )
    else:
        assert capture_dir is not None
        (staging_item / "data").rmdir()
        os.rename(capture_dir, staging_item / "data")
        walk = walk_tree(staging_item / "data")
        for junk in walk.excluded:  # e.g. a Finder .DS_Store; must not sit unmanifested in data/
            (staging_item / "data" / junk).unlink()
        for inv in walk.entries:
            result = hash_file(staging_item / "data" / inv.relpath, cfg.chunk_size, on_chunk)
            journal_entry(inv.relpath, result, inv.mtime_utc)
        inventory_entries = []

    if reporter:
        reporter(f"sealing {item_id} and chaining the manifest…")
    entries.sort(key=lambda e: os.fsencode(e.relpath))
    if excluded:
        log.event("exclusions_recorded", bag_id=dirname, rule="basename == .DS_Store", paths=excluded)

    all_notes = " | ".join(x for x in (notes, dup_note) if x)
    metadata = ProvenanceMetadata(
        bag_id=dirname,
        archive_id=cfg.archive_id,
        acquired_at=iso_utc(cfg.clock()),
        collector=cfg.collector,
        source_type=kind,
        source_scope=source_scope,  # type: ignore[arg-type]
        source_path=str(source_path) if source_path else target,
        source_dirname=source_dirname,
        method=(
            "earch add (hash source -> copy -> rehash destination -> compare)"
            if kind in ("file", "folder")
            else f"earch add ({kind} capture; see data/capture.json)"
        ),
        tool_versions=_tool_versions(cfg),
        cross_check=CrossCheck(status="n/a", details=[]),
        file_count=len(entries),
        byte_count=sum(e.byte_size for e in entries),
        capture_ids=[capture_id] if capture_id else [],
        notes=all_notes,
    )
    info = _bag_info_fields(cfg, item_id, description, sender, payload_oxum(entries))
    write_bag_tags(staging_item, entries, info, metadata)

    final_dir = paths.bags / dirname
    os.rename(staging_item, final_dir)
    seal_permissions(final_dir)
    fsync_dir(paths.bags)

    write_new_text(
        paths.logs_journal / f"{dirname}.jsonl",
        "".join(canonical_json(e.model_dump(mode="json")) for e in entries),
    )
    if inventory_entries:
        write_new_text(
            paths.logs_inventory / f"{dirname}.jsonl",
            "".join(canonical_json(e.model_dump(mode="json")) for e in inventory_entries),
        )
    _write_sentinels(cfg, dirname, entries)

    records = [
        build_bag_record_from_disk(p)
        for p in sorted(paths.bags.iterdir(), key=lambda p: p.name)
        if p.is_dir()
    ]
    versions = find_versions(cfg.archive_root)
    prev_excluded = 0
    if versions:
        prev_manifest, _ = load_manifest(cfg.archive_root, versions[-1])
        prev_excluded = prev_manifest.exclusions.excluded_count
    version, _path, digest = write_master_manifest(
        cfg, records, [str(cfg.archive_root)], prev_excluded + len(excluded)
    )
    log.event(
        "item_added",
        item_id=item_id,
        dirname=dirname,
        kind=kind,
        files=len(entries),
        bytes=metadata.byte_count,
        manifest_version=version,
        manifest_sha256=digest,
    )
    return AddResult(
        item_id=item_id,
        dirname=dirname,
        kind=kind,
        file_count=len(entries),
        byte_count=metadata.byte_count,
        manifest_version=version,
        manifest_sha256=digest,
        duplicate_note=dup_note,
    )

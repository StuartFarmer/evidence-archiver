"""The freeze pipeline: inventory → copy-with-verification → bag → master manifest."""

from __future__ import annotations

import csv
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .bagging import (
    bag_info_text,
    parse_bag_info,
    payload_oxum,
    seal_permissions,
    write_bag_tags,
)
from .config import (
    CONTACT_EMAIL,
    EXCLUSION_RULE,
    INFLIGHT_SUFFIX,
    SOURCE_ORGANIZATION,
    RunConfig,
    iso_utc,
)
from .hashing import copy_and_hash, hash_file
from .inventory import CollectionPlan, InventoryEntry, WalkResult, plan_collections, walk_tree
from .ioutil import fsync_dir, write_new_text
from .journal import JournalWriter, load_journal
from .log import CollectionLog
from .manifest import write_master_manifest
from .models import BagRecord, CrossCheck, JournalEntry, ProvenanceMetadata, canonical_json

_EVIDENCE_MANIFEST_MD_RE = re.compile(r"^EVIDENCE-MANIFEST-.*\.md$")
_MD_HASH_LINE_RE = re.compile(r"^([0-9a-f]{64})\s+(?:\./)?(.+?)\s*$")

README_TEXT = """\
EVIDENCE ARCHIVE — {archive_id}
================================

This directory is an immutable evidence archive produced by evidence-archiver.
Nothing under bags/ is ever modified after it is written. New material is only
ever ADDED as new bags plus a new MASTER-MANIFEST version that references the
previous version by its SHA-256.

Layout
------
- bags/<id>/                one BagIt 1.0 (RFC 8493) bag per source collection
- MASTER-MANIFEST.vN.json   the LATEST manifest; commits to every bag
                            (superseded versions live in manifests/, unchanged)
- MASTER-MANIFEST.vN.sha256 SHA-256 of that manifest file
- timestamps/rfc3161/       RFC 3161 timestamp queries (.tsq) and tokens (.tsr)
- timestamps/ots/           OpenTimestamps proofs (Bitcoin-anchored)
- timestamps/tsa-certs/     pinned TSA certificate chains (with provenance)
- logs/                     append-only collection log, per-file journals,
                            source inventories, duplicate report

Independent verification (no special software)
----------------------------------------------
1. Verify a bag's payload:
       cd bags/<id> && shasum -a 256 -c manifest-sha256.txt
   or with the Library of Congress BagIt tool:
       bagit.py --validate bags/<id>
2. Verify the master manifest commits to the bag:
       shasum -a 256 bags/<id>/tagmanifest-sha256.txt
   and compare with "tagmanifest_sha256" for that bag in MASTER-MANIFEST.vN.json.
3. Verify the manifest file itself:
       shasum -a 256 -c MASTER-MANIFEST.vN.sha256
4. Verify the RFC 3161 timestamp binds that manifest to a time:
       openssl ts -verify -data MASTER-MANIFEST.vN.json \\
           -in timestamps/rfc3161/master-manifest.vN.<tsa>.tsr \\
           -CAfile timestamps/tsa-certs/<tsa>/chain.pem
5. Verify the OpenTimestamps proof (Bitcoin attestation):
       ots verify -f MASTER-MANIFEST.vN.json timestamps/ots/MASTER-MANIFEST.vN.json.ots

Notes
-----
- Hashes are SHA-256 and SHA-512, computed in a single read pass at copy time,
  then re-verified by re-reading the written copy before sealing.
- File and directory names are preserved byte-for-byte from the source; no
  Unicode normalization is applied. logs/inventory/ records each path's NFC
  status, original permissions, and modification time.
- .DS_Store files are excluded from payloads; every exclusion is listed in the
  collection log.
- Exact duplicate files are preserved as-is and reported in logs/duplicates.*.
- If a digest of an individual low-entropy file must ever be published on its
  own, do not publish the bare hash: publish SHA256(random-256-bit-nonce ||
  file-hash) and keep the nonce private until disclosure is intended.
"""


class StagingConflictError(RuntimeError):
    pass


@dataclass
class FreezePlanSummary:
    bags: list[dict]
    total_files: int
    total_bytes: int
    excluded: int
    size_duplicate_groups: list[list[str]]


@dataclass
class FreezeOutcome:
    bag_records: list[BagRecord]
    frozen_bag_ids: list[str]
    skipped_bag_ids: list[str]
    manifest_version: int
    manifest_sha256: str
    rolled_capture_ids: list[str] = field(default_factory=list)


def _tool_versions(cfg: RunConfig) -> dict[str, str]:
    import platform as _platform

    versions = {"evidence_archiver": __version__, "python": _platform.python_version()}
    try:
        out = subprocess.run(
            [cfg.openssl, "version"], capture_output=True, text=True, timeout=10
        )
        versions["openssl"] = out.stdout.strip() or "unavailable"
    except OSError:
        versions["openssl"] = "unavailable"
    return versions


def _source_type_for(plan: CollectionPlan) -> str:
    if plan.source_scope == "captures":
        return "captures"
    if plan.source_scope == "root-files":
        return "document_files"
    d = plan.source_dirname.lower()
    if d.startswith("email") or "takeout" in d:
        return "email_mbox_export"
    if d.startswith("whatsapp"):
        return "whatsapp_export"
    if d == "sec":
        return "sec_edgar_bulk"
    if d.startswith("web archives"):
        return "web_archive_wacz_warc"
    if d.startswith("youtube"):
        return "youtube_notes"
    if "linkedin" in d:
        return "web_page_save"
    return "document_files"


def _external_description(plan: CollectionPlan) -> str:
    if plan.source_scope == "captures":
        return "Sealed capture items from the acquisition inbox"
    if plan.source_scope == "root-files":
        return "Frozen copy of loose files at the source root"
    return f'Frozen copy of source collection "{plan.source_dirname}"'


def _bag_info_fields(plan: CollectionPlan, entries: list[JournalEntry], cfg: RunConfig) -> dict:
    return {
        "Bag-Group-Identifier": cfg.archive_id,
        "Bag-Software-Agent": f"evidence-archiver {__version__}",
        "Bagging-Date": iso_utc(cfg.clock())[:10],
        "Contact-Email": CONTACT_EMAIL,
        "External-Description": _external_description(plan),
        "External-Identifier": f"{cfg.archive_id}/{plan.bag_id}",
        "Internal-Sender-Identifier": str(plan.source_path),
        "Payload-Oxum": payload_oxum(entries),
        "Source-Organization": SOURCE_ORGANIZATION,
    }


def _strip_to_collection(path: str, dirname: str) -> str | None:
    """Map an externally recorded path onto our collection-relative path."""
    if not dirname:
        return path
    marker = dirname + "/"
    if path.startswith(marker):
        return path[len(marker):]
    idx = path.find("/" + marker)
    if idx >= 0:
        return path[idx + 1 + len(marker):]
    return path


def _cross_check(plan: CollectionPlan, by_relpath: dict[str, JournalEntry]) -> tuple[CrossCheck, list[str]]:
    """Compare our digests against manifests the collection already carried."""
    originals: list[str] = []
    details: list[str] = []
    checked = mismatched = unmatched = 0

    def compare(recorded_path: str, recorded_sha256: str) -> None:
        nonlocal checked, mismatched, unmatched
        rel = _strip_to_collection(recorded_path, plan.source_dirname)
        entry = by_relpath.get(rel) if rel else None
        if entry is None:
            unmatched += 1
            return
        checked += 1
        if entry.sha256 != recorded_sha256.lower():
            mismatched += 1
            if len(details) < 20:
                details.append(
                    f"MISMATCH {rel}: recorded {recorded_sha256.lower()} != computed {entry.sha256}"
                )

    for entry in plan.walk.entries:
        name = entry.relpath
        if name == "manifest.csv":
            try:
                with open(plan.source_path / name, newline="", encoding="utf-8") as fh:
                    reader = csv.DictReader(fh)
                    if reader.fieldnames and {"sha256", "relative_path"} <= set(reader.fieldnames):
                        originals.append(name)
                        for row in reader:
                            if row.get("sha256") and row.get("relative_path"):
                                compare(row["relative_path"], row["sha256"])
            except (OSError, csv.Error) as exc:
                details.append(f"could not parse {name}: {exc}")
        elif _EVIDENCE_MANIFEST_MD_RE.match(name):
            try:
                text = (plan.source_path / name).read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                details.append(f"could not read {name}: {exc}")
                continue
            originals.append(name)
            for line in text.splitlines():
                m = _MD_HASH_LINE_RE.match(line.strip())
                if m:
                    compare(m.group(2), m.group(1))

    if not originals or checked == 0:
        status = "n/a"
    elif mismatched:
        status = "mismatch"
    else:
        status = "match"
    if originals:
        details.insert(
            0,
            f"checked {checked} recorded digests from {originals}; "
            f"{mismatched} mismatched, {unmatched} not locatable",
        )
    return CrossCheck(status=status, details=details), originals


def _remove_inflight(bag_dir: Path) -> int:
    removed = 0
    for dirpath, _dirnames, filenames in os.walk(bag_dir):
        for name in filenames:
            if name.endswith(INFLIGHT_SUFFIX):
                os.unlink(os.path.join(dirpath, name))
                removed += 1
    return removed


def build_bag_record_from_disk(bag_dir: Path) -> BagRecord:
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


def freeze_bag(
    plan: CollectionPlan,
    cfg: RunConfig,
    log: CollectionLog,
    resume: bool = False,
    paranoid: bool = False,
    cross_check: bool = True,
    on_chunk=None,
) -> tuple[BagRecord, bool]:
    """Freeze one collection into a sealed bag. Returns (record, was_frozen_now)."""
    paths = cfg.paths
    final_dir = paths.bags / plan.bag_id
    if final_dir.exists():
        return build_bag_record_from_disk(final_dir), False

    staging_bag = paths.staging / plan.bag_id
    journal_path = paths.staging / f"{plan.bag_id}.journal.jsonl"

    done: dict[str, JournalEntry] = {}
    if staging_bag.exists():
        if not resume:
            raise StagingConflictError(
                f"staging/{plan.bag_id} exists from an interrupted run; re-run with --resume"
            )
        removed = _remove_inflight(staging_bag)
        for entry in load_journal(journal_path):
            dest = staging_bag / "data" / entry.relpath
            if not dest.exists():
                continue
            if paranoid:
                if hash_file(dest, cfg.chunk_size).sha256 != entry.sha256:
                    dest.unlink()
                    continue
            elif dest.stat().st_size != entry.byte_size:
                dest.unlink()
                continue
            done[entry.relpath] = entry
        log.event(
            "bag_resumed",
            bag_id=plan.bag_id,
            files_already_done=len(done),
            inflight_removed=removed,
        )
    else:
        staging_bag.mkdir(parents=True)
        (staging_bag / "data").mkdir()
        log.event(
            "bag_started",
            bag_id=plan.bag_id,
            source_path=str(plan.source_path),
            planned_files=len(plan.walk.entries),
            planned_bytes=plan.walk.total_bytes,
        )

    inv_path = paths.logs_inventory / f"{plan.bag_id}.jsonl"
    if not inv_path.exists():
        write_new_text(
            inv_path,
            "".join(canonical_json(e.model_dump(mode="json")) for e in plan.walk.entries),
        )
    if plan.walk.excluded:
        log.event(
            "exclusions_recorded",
            bag_id=plan.bag_id,
            rule=EXCLUSION_RULE,
            paths=list(plan.walk.excluded),
        )

    entries: list[JournalEntry] = list(done.values())
    with JournalWriter(journal_path) as journal:
        for inv in plan.walk.entries:
            if inv.relpath in done:
                continue
            result = copy_and_hash(
                plan.source_path / inv.relpath,
                staging_bag / "data" / inv.relpath,
                cfg.chunk_size,
                on_chunk,
            )
            entry = JournalEntry(
                relpath=inv.relpath,
                byte_size=result.byte_size,
                sha256=result.sha256,
                sha512=result.sha512,
                source_mtime_utc=inv.mtime_utc,
                copied_at_utc=iso_utc(cfg.clock()),
            )
            journal.append(entry)
            entries.append(entry)

    entries.sort(key=lambda e: os.fsencode(e.relpath))
    by_relpath = {e.relpath: e for e in entries}

    if cross_check:
        check, originals = _cross_check(plan, by_relpath)
    else:
        check, originals = CrossCheck(status="n/a", details=["cross-check disabled"]), []
    if check.status == "mismatch":
        log.event("cross_check_mismatch", bag_id=plan.bag_id, details=check.details)

    metadata = ProvenanceMetadata(
        bag_id=plan.bag_id,
        archive_id=cfg.archive_id,
        acquired_at=iso_utc(cfg.clock()),
        collector=cfg.collector,
        source_type=_source_type_for(plan),
        source_scope=plan.source_scope,  # type: ignore[arg-type]
        source_path=str(plan.source_path),
        source_dirname=plan.source_dirname,
        method="evidence-archiver freeze (hash source -> copy -> rehash destination -> compare)",
        tool_versions=_tool_versions(cfg),
        original_manifests=originals,
        cross_check=check,
        file_count=len(entries),
        byte_count=sum(e.byte_size for e in entries),
        capture_ids=(
            sorted({e.relpath.split("/", 1)[0] for e in entries})
            if plan.source_scope == "captures"
            else []
        ),
    )
    write_bag_tags(staging_bag, entries, _bag_info_fields(plan, entries, cfg), metadata)

    # BSD/macOS rename of a directory across parents needs write perm on the dir
    # itself (its ".." entry is rewritten), so move first, then seal.
    os.rename(staging_bag, final_dir)
    seal_permissions(final_dir)
    fsync_dir(paths.bags)
    os.rename(journal_path, paths.logs_journal / f"{plan.bag_id}.jsonl")
    fsync_dir(paths.logs_journal)

    record = build_bag_record_from_disk(final_dir)
    log.event(
        "bag_completed",
        bag_id=plan.bag_id,
        payload_oxum=record.payload_oxum,
        tagmanifest_sha256=record.tagmanifest_sha256,
    )
    return record, True


def _reconcile_staging(cfg: RunConfig) -> None:
    """Adopt journals for bags that sealed just before a crash (rename raced the journal move)."""
    paths = cfg.paths
    if not paths.staging.exists():
        return
    for journal in paths.staging.glob("*.journal.jsonl"):
        bag_id = journal.name[: -len(".journal.jsonl")]
        if (paths.bags / bag_id).exists():
            target = paths.logs_journal / f"{bag_id}.jsonl"
            if not target.exists():
                os.rename(journal, target)
            else:
                journal.unlink()


def _staging_bags(cfg: RunConfig) -> list[str]:
    if not cfg.paths.staging.exists():
        return []
    return sorted(p.name for p in cfg.paths.staging.iterdir() if p.is_dir())


def plan_captures(cfg: RunConfig) -> CollectionPlan | None:
    inbox = cfg.inbox
    if not inbox.is_dir():
        return None
    items = []
    with os.scandir(inbox) as it:
        for entry in it:
            if entry.is_dir(follow_symlinks=False):
                item = Path(entry.path)
                if (item / "capture.json").exists() and not (item / ".rolled").exists():
                    items.append(entry.name)
    if not items:
        return None
    items.sort(key=os.fsencode)

    all_entries: list[InventoryEntry] = []
    all_excluded: list[str] = []
    for name in items:
        sub = walk_tree(inbox / name)
        for e in sub.entries:
            all_entries.append(e.model_copy(update={"relpath": f"{name}/{e.relpath}"}))
        all_excluded.extend(f"{name}/{x}" for x in sub.excluded)
    all_entries.sort(key=lambda e: os.fsencode(e.relpath))

    date = cfg.clock().strftime("%Y%m%d")
    bag_id, n = f"captures-{date}", 1
    while (cfg.paths.bags / bag_id).exists() or (cfg.paths.staging / bag_id).exists():
        n += 1
        bag_id = f"captures-{date}-{n}"
    return CollectionPlan(
        bag_id=bag_id,
        source_dirname=inbox.name,
        source_path=inbox,
        source_scope="captures",
        walk=WalkResult(
            entries=tuple(all_entries),
            excluded=tuple(all_excluded),
            total_bytes=sum(e.byte_size for e in all_entries),
        ),
    )


def _mark_rolled(cfg: RunConfig, plan: CollectionPlan, manifest_version: int) -> list[str]:
    capture_ids = sorted({e.relpath.split("/", 1)[0] for e in plan.walk.entries})
    for capture_id in capture_ids:
        sentinel = cfg.inbox / capture_id / ".rolled"
        if not sentinel.exists():
            write_new_text(
                sentinel,
                canonical_json(
                    {
                        "bag_id": plan.bag_id,
                        "manifest_version": manifest_version,
                        "ts_utc": iso_utc(cfg.clock()),
                    }
                ),
            )
    return capture_ids


def _write_duplicates(cfg: RunConfig, version: int, log: CollectionLog) -> int:
    paths = cfg.paths
    groups: dict[str, list[str]] = {}
    for journal_file in sorted(paths.logs_journal.glob("*.jsonl")):
        bag_id = journal_file.stem
        for entry in load_journal(journal_file):
            groups.setdefault(entry.sha256, []).append(f"{bag_id}/data/{entry.relpath}")
    dupes = {sha: sorted(paths_) for sha, paths_ in groups.items() if len(paths_) > 1}
    out = paths.logs / f"duplicates.v{version}.json"
    if not out.exists():
        write_new_text(out, canonical_json(dupes))
    log.event("duplicates_recorded", group_count=len(dupes), ref=str(out.name))
    return len(dupes)


def dry_run_summary(cfg: RunConfig, plans: list[CollectionPlan]) -> FreezePlanSummary:
    by_size: dict[tuple[int, str], list[str]] = {}
    bags = []
    for plan in plans:
        bags.append(
            {
                "bag_id": plan.bag_id,
                "source_dirname": plan.source_dirname or "(source root)",
                "files": len(plan.walk.entries),
                "bytes": plan.walk.total_bytes,
                "excluded": len(plan.walk.excluded),
                "already_sealed": (cfg.paths.bags / plan.bag_id).exists(),
            }
        )
        for e in plan.walk.entries:
            key = (e.byte_size, "")
            by_size.setdefault(key, []).append(f"{plan.bag_id}/{e.relpath}")
    size_dupes = [
        sorted(v) for (size, _), v in sorted(by_size.items()) if len(v) > 1 and size >= 1024
    ]
    return FreezePlanSummary(
        bags=bags,
        total_files=sum(b["files"] for b in bags),
        total_bytes=sum(b["bytes"] for b in bags),
        excluded=sum(b["excluded"] for b in bags),
        size_duplicate_groups=size_dupes,
    )


def build_plans(
    cfg: RunConfig,
    collections: set[str] | None = None,
    include_captures: bool = False,
    captures_only: bool = False,
) -> list[CollectionPlan]:
    plans: list[CollectionPlan] = []
    if not captures_only:
        plans.extend(plan_collections(cfg.source, collections))
    if include_captures or captures_only:
        capture_plan = plan_captures(cfg)
        if capture_plan is not None:
            plans.append(capture_plan)
        elif captures_only:
            raise RuntimeError(f"no unrolled captures found in {cfg.inbox}")
    return plans


def run_freeze(
    cfg: RunConfig,
    log: CollectionLog,
    plans: list[CollectionPlan],
    resume: bool = False,
    paranoid: bool = False,
    cross_check: bool = True,
    progress=None,
) -> FreezeOutcome:
    paths = cfg.paths
    paths.ensure()
    if not paths.readme.exists():
        write_new_text(paths.readme, README_TEXT.format(archive_id=cfg.archive_id))

    _reconcile_staging(cfg)
    leftover = _staging_bags(cfg)
    if leftover and not resume:
        raise StagingConflictError(
            f"staging contains interrupted bags {leftover}; re-run with --resume"
        )

    capture_plan = next((p for p in plans if p.source_scope == "captures"), None)
    frozen: list[str] = []
    skipped: list[str] = []
    for plan in plans:
        on_chunk = None
        if progress is not None and not (paths.bags / plan.bag_id).exists():
            on_chunk = progress.bag_task(plan.bag_id, plan.walk.total_bytes)
        _record, was_frozen = freeze_bag(
            plan,
            cfg,
            log,
            resume=resume,
            paranoid=paranoid,
            cross_check=cross_check,
            on_chunk=on_chunk,
        )
        (frozen if was_frozen else skipped).append(plan.bag_id)

    all_records = [
        build_bag_record_from_disk(p)
        for p in sorted(paths.bags.iterdir(), key=lambda p: p.name)
        if p.is_dir()
    ]
    excluded_count = sum(len(p.walk.excluded) for p in plans)
    source_roots = [str(cfg.source)] + ([str(cfg.inbox)] if capture_plan else [])

    version, _path, digest = write_master_manifest(cfg, all_records, source_roots, excluded_count)
    log.event(
        "master_manifest_written",
        version=version,
        sha256=digest,
        bags=[r.bag_id for r in all_records],
    )
    _write_duplicates(cfg, version, log)

    rolled: list[str] = []
    if capture_plan is not None:
        rolled = _mark_rolled(cfg, capture_plan, version)
        log.event(
            "captures_rolled",
            capture_ids=rolled,
            bag_id=capture_plan.bag_id,
            manifest_version=version,
        )

    return FreezeOutcome(
        bag_records=all_records,
        frozen_bag_ids=frozen,
        skipped_bag_ids=skipped,
        manifest_version=version,
        manifest_sha256=digest,
        rolled_capture_ids=rolled,
    )

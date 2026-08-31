"""The `earch` command-line interface: an incrementally-built canonical evidence vault."""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from pathlib import Path

from . import __version__, spn as spn_mod, timestamp_ots, timestamp_rfc3161
from .add import AddResult, DuplicateContentError, add_item, infer_kind
from .capture import CaptureError, load_env_keys
from .config import TSA_SERVICES, iso_utc
from .drift import check_drift, render_drift
from .hashing import IntegrityError
from .inventory import SymlinkFoundError
from .log import CollectionLog, read_events
from .manifest import find_versions, manifest_filename, manifest_path, resolve_manifest_file
from .models import CaptureRecord, ProvenanceMetadata
from .progress import NullProgress, NullReporter, make_progress, make_reporter
from .remove import ItemNotFoundError, remove_item, resolve_item
from .vault import NotAVaultError, find_vault, init_vault, make_run_config
from .verify import render_report, verify_archive


def _vault_cfg(args):
    root = find_vault(Path.cwd())
    return make_run_config(root, json_output=args.json)


def _make_log(cfg) -> CollectionLog:
    cfg.paths.ensure()
    return CollectionLog(cfg.paths.collection_log, cfg.actor, uuid.uuid4().hex[:12], cfg.clock)


def _cmd_init(args) -> int:
    root = init_vault(Path(args.path), archive_id=args.id)
    cfg = make_run_config(root)
    log = _make_log(cfg)
    log.event("vault_initialized", archive_id=cfg.archive_id, root=str(root))
    print(f"initialized earch vault {cfg.archive_id} at {root}")
    print("add evidence with:  earch add <file|folder|url>")
    return 0


def _cmd_add(args) -> int:
    cfg = _vault_cfg(args)
    log = _make_log(cfg)
    kind = None
    for flag in ("file", "folder", "url", "youtube"):
        if getattr(args, flag):
            kind = flag
    use_wget = True if args.wget else (False if args.no_wget else None)
    is_capture = kind in ("url", "youtube") or args.target.startswith(("http://", "https://"))
    # rich allows one live display: captures get a status line, disk adds a byte bar.
    progress_cm = NullProgress() if is_capture else make_progress(cfg.json_output)
    reporter_cm = make_reporter(cfg.json_output) if is_capture else NullReporter()
    try:
        with progress_cm as progress, reporter_cm as live:
            reporter = None if isinstance(live, NullReporter) else live.update
            on_chunk = None
            if not is_capture and infer_kind(args.target) in ("file", "folder"):
                try:
                    src = Path(args.target).expanduser()
                    total = (
                        src.stat().st_size
                        if src.is_file()
                        else sum(f.stat().st_size for f in src.rglob("*") if f.is_file())
                    )
                    on_chunk = progress.bag_task(src.name, total)
                except OSError:
                    on_chunk = None
            result = add_item(
                cfg,
                log,
                args.target,
                kind=kind,
                slug=args.slug,
                notes=args.notes,
                allow_duplicate=args.allow_duplicate,
                use_spn=not args.no_spn,
                use_wget=use_wget,
                crawl=not args.page_only,
                depth=args.depth,
                on_chunk=on_chunk,
                reporter=reporter,
            )
    except DuplicateContentError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    except (CaptureError, IntegrityError, SymlinkFoundError, FileNotFoundError, RuntimeError) as exc:
        print(f"add failed: {exc}", file=sys.stderr)
        return 1

    if cfg.json_output:
        print(json.dumps(result.__dict__, indent=2))
    else:
        print(f"added {result.dirname}")
        print(f"  {result.file_count} file(s), {result.byte_count:,} bytes, kind={result.kind}")
        if result.kind == "url":
            mode = "single page + assets" if args.page_only else (
                f"site crawl (depth {args.depth}) + WARC — offline-viewable via replayweb.page"
            )
            print(f"  mode: {mode}")
        if result.duplicate_note:
            print(f"  note: {result.duplicate_note}")
        print(f"  manifest -> v{result.manifest_version} ({result.manifest_sha256[:16]}…)")
        print("  anchor it with `earch timestamp` when you finish this session of adds")
    return 0


def _cmd_rm(args) -> int:
    cfg = _vault_cfg(args)
    try:
        item_dir = resolve_item(cfg, args.item)
    except ItemNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    action = "PERMANENTLY DELETE" if args.purge else "move to .earch/trash/"
    if not args.yes:
        if not sys.stdin.isatty():
            print("error: refusing to remove without confirmation; pass --yes", file=sys.stderr)
            return 1
        answer = input(f"{action} {item_dir.name}? [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            print("aborted")
            return 1

    log = _make_log(cfg)
    try:
        result = remove_item(cfg, log, args.item, reason=args.reason, purge=args.purge)
    except (ItemNotFoundError, ValueError, OSError) as exc:
        print(f"remove failed: {exc}", file=sys.stderr)
        return 1

    if cfg.json_output:
        print(json.dumps(result.__dict__, indent=2))
    else:
        print(f"removed {result.dirname}" + (" (purged)" if result.purged else ""))
        if result.trashed_to:
            print(f"  recoverable copy: {result.trashed_to}")
        print(f"  manifest -> v{result.manifest_version} ({result.manifest_sha256[:16]}…)")
        print("  the removal and reason are in the log; earlier manifest versions still")
        print("  record that this item existed — that history is preserved by design")
    return 0


def _cmd_verify(args) -> int:
    cfg = _vault_cfg(args)
    try:
        with make_progress(cfg.json_output) as progress:
            report = verify_archive(
                cfg,
                bag_ids=args.items or None,
                deep=args.deep,
                manifest_version=args.manifest_version,
                progress=progress,
            )
    except FileNotFoundError as exc:
        print(f"error: {exc} (vault empty? add something first)", file=sys.stderr)
        return 1
    log = _make_log(cfg)
    log.event(
        "verify_run",
        mode="deep" if args.deep else "shallow",
        manifest_version=report.manifest_version,
        result="PASS" if report.passed else "FAIL",
        files=report.files_verified,
    )
    if cfg.json_output:
        from dataclasses import asdict

        print(json.dumps(asdict(report) | {"passed": report.passed}, indent=2, default=str))
    else:
        print(render_report(report))
    return 0 if report.passed else 1


def _cmd_timestamp(args) -> int:
    cfg = _vault_cfg(args)
    versions = find_versions(cfg.archive_root)
    if not versions:
        print("error: nothing to timestamp yet (vault is empty)", file=sys.stderr)
        return 1
    version = versions[-1]
    manifest_file = manifest_path(cfg.archive_root, version)
    do_rfc = args.rfc3161 or not args.ots
    do_ots = args.ots or not args.rfc3161
    log = _make_log(cfg)

    rc = 0
    if do_rfc:
        outcomes = []
        attempted = 0
        for tsa in TSA_SERVICES:
            try:
                outcome = timestamp_rfc3161.request_timestamp(cfg, manifest_file, version, tsa)
            except timestamp_rfc3161.AlreadyTimestampedError as exc:
                print(f"rfc3161 [{tsa.tsa_id}]: {exc}")
                continue
            attempted += 1
            outcomes.append(outcome)
            print(f"rfc3161 [{tsa.tsa_id}] {'OK ' if outcome.ok else 'FAIL'} {outcome.detail}")
            if outcome.ok:
                log.event(
                    "timestamp_rfc3161_obtained",
                    tsa=outcome.tsa_id,
                    serial=outcome.serial,
                    gen_time=outcome.gen_time,
                    tsr_sha256=outcome.tsr_sha256,
                    manifest_version=version,
                )
        if outcomes:
            timestamp_rfc3161.write_acquisition_record(cfg, version, outcomes)
        if attempted and not any(o.ok for o in outcomes):
            print("error: no TSA produced a verifiable token", file=sys.stderr)
            rc = 1
    if do_ots:
        try:
            target = timestamp_ots.stamp(manifest_file, cfg.paths.ts_ots)
            log.event("timestamp_ots_stamped", ots_file=target.name, manifest_version=version)
            print(f"ots stamped -> {target.name} (PENDING; `earch upgrade-timestamps` in a day)")
        except timestamp_ots.AlreadyTimestampedError as exc:
            print(f"ots: {exc}")
        except RuntimeError as exc:
            print(f"ots: FAILED: {exc}", file=sys.stderr)
            rc = rc or 1
    return rc


def _cmd_upgrade(args) -> int:
    cfg = _vault_cfg(args)
    files = sorted(cfg.paths.ts_ots.glob("*.ots")) if cfg.paths.ts_ots.exists() else []
    if not files:
        print("no OpenTimestamps proofs found")
        return 0
    log = _make_log(cfg)
    rc = 0
    for ots_file in files:
        manifest_file = resolve_manifest_file(cfg.archive_root, ots_file.name[: -len(".ots")])
        if manifest_file is None:
            continue
        status, detail = timestamp_ots.upgrade(manifest_file, ots_file)
        print(f"{ots_file.name}: {status} — {detail}")
        if status == "confirmed":
            log.event("timestamp_ots_upgraded", ots_file=ots_file.name, detail=detail)
        elif status == "error":
            rc = 1
    return rc


def _iter_items(cfg):
    if not cfg.paths.bags.exists():
        return
    for item in sorted(cfg.paths.bags.iterdir()):
        if item.is_dir() and (item / "metadata.json").exists():
            yield item


def _cmd_list(args) -> int:
    cfg = _vault_cfg(args)
    rows = []
    for item in _iter_items(cfg):
        meta = ProvenanceMetadata.model_validate_json((item / "metadata.json").read_bytes())
        rows.append((item.name, meta.source_type, meta.file_count, meta.byte_count, meta.source_path))
    if cfg.json_output:
        print(json.dumps([
            {"item": r[0], "kind": r[1], "files": r[2], "bytes": r[3], "source": r[4]}
            for r in rows
        ], indent=2))
        return 0
    if not rows:
        print("vault is empty — add evidence with `earch add <file|folder|url>`")
        return 0
    for name, kind, files, size, source in rows:
        print(f"{name:<52} {kind:<8} {files:>6} files {size:>14,} B  {source}")
    return 0


def _cmd_status(args) -> int:
    cfg = _vault_cfg(args)
    items = list(_iter_items(cfg))
    versions = find_versions(cfg.archive_root)
    print(f"Vault: {cfg.archive_id} at {cfg.archive_root}")
    print(f"Items: {len(items)}")
    if not versions:
        print("Manifest: none yet")
        return 0
    latest = versions[-1]
    stamped = 0
    for v in versions:
        stem = f"master-manifest.v{v}"
        if list(cfg.paths.ts_rfc3161.glob(f"{stem}.*.tsr")) or (
            cfg.paths.ts_ots / f"{manifest_filename(v)}.ots"
        ).exists():
            stamped = max(stamped, v)
    print(f"Manifest: v{latest}" + (f" (latest timestamped: v{stamped})" if stamped else ""))
    if stamped < latest:
        print(f"  ⚠ manifest v{latest} is NOT timestamped yet — run `earch timestamp`")
    ots_file = cfg.paths.ts_ots / f"{manifest_filename(stamped or latest)}.ots"
    if ots_file.exists():
        status, detail = timestamp_ots.verify(
            manifest_path(cfg.archive_root, stamped or latest), ots_file
        )
        print(f"OpenTimestamps: {status.upper()} — {detail}")
    events = read_events(cfg.paths.collection_log)
    last_verify = next((e for e in reversed(events) if e.event == "verify_run"), None)
    if last_verify:
        print(
            f"Last verify: {last_verify.ts_utc} — {last_verify.details.get('result')} "
            f"({last_verify.details.get('mode')}, {last_verify.details.get('files')} files)"
        )
    return 0


def _cmd_spn_status(args) -> int:
    cfg = _vault_cfg(args)
    keys = load_env_keys(cfg.env_file)
    access, secret = keys.get("IA_ACCESS_KEY"), keys.get("IA_SECRET_KEY")
    if not (access and secret):
        print("error: IA_ACCESS_KEY/IA_SECRET_KEY not configured", file=sys.stderr)
        return 1
    log = _make_log(cfg)
    events = read_events(cfg.paths.collection_log)
    confirmed = {
        e.details.get("job_id") for e in events if e.event == "spn_updated"
        and e.details.get("status") == "ARCHIVED"
    }
    rc, found = 0, 0
    for item in _iter_items(cfg):
        capture_file = item / "data" / "capture.json"
        if not capture_file.exists():
            continue
        record = CaptureRecord.model_validate_json(capture_file.read_bytes())
        for url, receipt in (record.archive_urls.get("wayback") or {}).items():
            if not isinstance(receipt, dict) or receipt.get("status") != "PENDING":
                continue
            job_id = spn_mod.extract_job_id(receipt)
            if not job_id or job_id in confirmed:
                continue
            found += 1
            try:
                response = spn_mod.job_status(job_id, access, secret)
            except OSError as exc:
                print(f"{item.name}: poll failed for {job_id}: {exc}")
                rc = 1
                continue
            updated = spn_mod.update_receipt(receipt, response)
            state = updated.get("status")
            print(f"{item.name}: {url} -> {state} {updated.get('snapshot') or ''}")
            if state != "PENDING":
                # Sealed items are never edited; the confirmation lives in the log.
                log.event(
                    "spn_updated",
                    item=item.name,
                    job_id=job_id,
                    status=state,
                    snapshot=updated.get("snapshot"),
                )
    if not found:
        print("no pending Save Page Now jobs")
    return rc


def _cmd_drift(args) -> int:
    cfg = _vault_cfg(args)
    results = check_drift(cfg, hash_check=args.hash)
    log = _make_log(cfg)
    log.event(
        "drift_check",
        hashed=args.hash,
        added=sum(len(d.added) for d in results),
        removed=sum(len(d.removed) for d in results),
        modified=sum(len(d.modified) for d in results),
    )
    print(render_drift(results))
    return 0 if all(d.clean for d in results) else 1


def _cmd_log(args) -> int:
    cfg = _vault_cfg(args)
    if args.note:
        _make_log(cfg).event("note", text=args.note)
        print("note recorded")
        return 0
    for e in read_events(cfg.paths.collection_log, tail=args.tail):
        details = json.dumps(e.details, sort_keys=True, ensure_ascii=False)
        if len(details) > 140:
            details = details[:137] + "..."
        print(f"{e.ts_utc}  {e.event:<26} {details}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="earch",
        description="Canonical evidence vault: add sources iteratively, each sealed as a "
        "verifiable BagIt package under a timestamped manifest chain.",
    )
    parser.add_argument("--version", action="version", version=f"earch {__version__}")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="turn a folder into an earch vault")
    p.add_argument("path", nargs="?", default=".", help="folder to initialize (default: here)")
    p.add_argument("--id", help="archive identifier (default: derived from folder name)")

    p = sub.add_parser("add", help="add one evidence item (file, folder, URL, or YouTube URL)")
    p.add_argument("target", help="file path, folder path, or URL")
    kind = p.add_mutually_exclusive_group()
    kind.add_argument("--file", action="store_true")
    kind.add_argument("--folder", action="store_true")
    kind.add_argument("--url", action="store_true")
    kind.add_argument("--youtube", action="store_true")
    p.add_argument("--slug", help="override the human part of the item directory name")
    p.add_argument("--notes", default="")
    p.add_argument("--allow-duplicate", action="store_true")
    p.add_argument("--no-spn", action="store_true", help="skip Wayback submission for captures")
    p.add_argument("--wget", action="store_true", help="force the wget requisites mirror")
    p.add_argument("--no-wget", action="store_true")
    p.add_argument(
        "--page-only",
        action="store_true",
        help="for URLs: capture just the one page + its assets "
        "(default is a full same-host crawl with a WARC)",
    )
    p.add_argument("--crawl", action="store_true", help=argparse.SUPPRESS)  # default; kept for compat
    p.add_argument("--depth", type=int, default=5, help="crawl link depth (default 5)")

    p = sub.add_parser("rm", help="remove an item (logged with reason; new manifest version chained)")
    p.add_argument("item", help="item dirname, bare EVID-NNNNNN id, or path to the item folder")
    p.add_argument("--reason", required=True, help="why it is being removed (recorded in the log)")
    p.add_argument("--purge", action="store_true",
                   help="delete outright instead of moving to .earch/trash/")
    p.add_argument("-y", "--yes", action="store_true", help="skip the confirmation prompt")

    p = sub.add_parser("verify", help="verify items, manifest chain, and timestamp proofs")
    p.add_argument("items", nargs="*", help="specific item dirnames (default: all)")
    p.add_argument("--deep", action="store_true", help="rehash every payload byte")
    p.add_argument("--manifest-version", type=int)

    p = sub.add_parser("timestamp", help="anchor the latest manifest (RFC 3161 + OpenTimestamps)")
    p.add_argument("--rfc3161", action="store_true")
    p.add_argument("--ots", action="store_true")

    sub.add_parser("upgrade-timestamps", help="upgrade pending OpenTimestamps proofs")
    sub.add_parser("list", help="list vault items")
    sub.add_parser("status", help="vault overview")
    sub.add_parser("spn-status", help="poll pending Save Page Now jobs (results go to the log)")

    p = sub.add_parser("drift", help="compare original sources against what was vaulted")
    p.add_argument("--hash", action="store_true")

    p = sub.add_parser("log", help="show or annotate the vault log")
    p.add_argument("--tail", type=int, default=20)
    p.add_argument("--note")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    handlers = {
        "init": _cmd_init,
        "add": _cmd_add,
        "rm": _cmd_rm,
        "verify": _cmd_verify,
        "timestamp": _cmd_timestamp,
        "upgrade-timestamps": _cmd_upgrade,
        "list": _cmd_list,
        "status": _cmd_status,
        "spn-status": _cmd_spn_status,
        "drift": _cmd_drift,
        "log": _cmd_log,
    }
    try:
        return handlers[args.command](args)
    except NotAVaultError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

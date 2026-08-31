"""The `evidence` command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from dataclasses import asdict
from pathlib import Path

from . import __version__, timestamp_ots, timestamp_rfc3161
from . import spn as spn_mod
from .capture import CaptureError, list_captures, load_env_keys, write_capture_record
from .capture_web import capture_url
from .capture_youtube import capture_youtube
from .config import (
    DEFAULT_ARCHIVE,
    DEFAULT_INBOX,
    DEFAULT_OPENSSL,
    DEFAULT_SOURCE,
    TSA_SERVICES,
    RunConfig,
    iso_utc,
)
from .drift import check_drift, render_drift
from .freeze import StagingConflictError, build_plans, dry_run_summary, run_freeze
from .hashing import IntegrityError
from .inventory import SymlinkFoundError
from .ioutil import write_new_text
from .log import CollectionLog, read_events
from .manifest import find_versions, manifest_filename, manifest_path, resolve_manifest_file
from .models import canonical_json
from .preflight import hard_failures, render_checks, run_preflight
from .progress import make_progress
from .verify import render_report, verify_archive


def _make_log(cfg: RunConfig, run_id: str) -> CollectionLog:
    cfg.paths.ensure()
    return CollectionLog(cfg.paths.collection_log, cfg.actor, run_id, cfg.clock)


def _snapshot_run_config(cfg: RunConfig, run_id: str, command: str, argv: list[str]) -> None:
    ts = iso_utc(cfg.clock()).replace(":", "")
    path = cfg.paths.logs / f"run-{ts}-{run_id}.config.json"
    if not path.exists():
        write_new_text(
            path,
            canonical_json(
                {
                    "command": command,
                    "argv": argv,
                    "tool_version": __version__,
                    "source": str(cfg.source),
                    "archive": str(cfg.archive_root),
                    "inbox": str(cfg.inbox),
                    "openssl": cfg.openssl,
                    "ts_utc": iso_utc(cfg.clock()),
                }
            ),
        )


def _cmd_preflight(cfg: RunConfig, args) -> int:
    checks = run_preflight(cfg)
    print(render_checks(checks))
    return 1 if hard_failures(checks) else 0


def _cmd_freeze(cfg: RunConfig, args) -> int:
    collections = set(args.collection) if args.collection else None
    try:
        plans = build_plans(
            cfg,
            collections,
            include_captures=args.include_captures,
            captures_only=args.captures_only,
        )
    except (RuntimeError, FileNotFoundError, SymlinkFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.dry_run:
        summary = dry_run_summary(cfg, plans)
        if cfg.json_output:
            print(json.dumps(asdict(summary), indent=2))
        else:
            print(f"{'Bag':<42}{'Files':>7}{'Bytes':>16}{'Excl':>6}  Sealed?")
            for b in summary.bags:
                print(
                    f"{b['bag_id']:<42}{b['files']:>7}{b['bytes']:>16,}{b['excluded']:>6}"
                    f"  {'yes' if b['already_sealed'] else 'no'}"
                )
            print(
                f"\nTotals: {len(summary.bags)} bags, {summary.total_files:,} files, "
                f"{summary.total_bytes:,} bytes, {summary.excluded} excluded"
            )
            if summary.size_duplicate_groups:
                print(f"\nSize-identical candidate duplicate groups (>=1KB): "
                      f"{len(summary.size_duplicate_groups)}")
                for group in summary.size_duplicate_groups[:15]:
                    print("  " + "  |  ".join(group))
            print("\nDry run — nothing was written.")
        return 0

    need_bytes = sum(p.walk.total_bytes for p in plans)
    checks = run_preflight(cfg, need_bytes=need_bytes)
    failures = hard_failures(checks)
    print(render_checks(checks), file=sys.stderr)
    if failures:
        print("preflight failed; aborting", file=sys.stderr)
        return 1

    run_id = uuid.uuid4().hex[:12]
    log = _make_log(cfg, run_id)
    _snapshot_run_config(cfg, run_id, "freeze", sys.argv[1:])
    log.event("run_started", command="freeze", argv=sys.argv[1:])
    log.event("preflight_completed", checks={c.name: c.ok for c in checks})

    try:
        with make_progress(cfg.json_output) as progress:
            outcome = run_freeze(
                cfg,
                log,
                plans,
                resume=args.resume,
                paranoid=args.paranoid,
                cross_check=not args.no_cross_check,
                progress=progress,
            )
    except StagingConflictError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except (IntegrityError, SymlinkFoundError, OSError) as exc:
        log.event("bag_failed", error=str(exc))
        print(f"freeze aborted: {exc}", file=sys.stderr)
        return 1

    if cfg.json_output:
        print(
            json.dumps(
                {
                    "manifest_version": outcome.manifest_version,
                    "manifest_sha256": outcome.manifest_sha256,
                    "frozen": outcome.frozen_bag_ids,
                    "already_sealed": outcome.skipped_bag_ids,
                    "rolled_captures": outcome.rolled_capture_ids,
                },
                indent=2,
            )
        )
    else:
        print(f"\nFroze {len(outcome.frozen_bag_ids)} bag(s): {', '.join(outcome.frozen_bag_ids) or '-'}")
        if outcome.skipped_bag_ids:
            print(f"Already sealed: {', '.join(outcome.skipped_bag_ids)}")
        if outcome.rolled_capture_ids:
            print(f"Rolled captures: {', '.join(outcome.rolled_capture_ids)}")
        print(
            f"Master manifest {manifest_filename(outcome.manifest_version)} "
            f"sha256={outcome.manifest_sha256}"
        )
        print("Next: run `evidence timestamp` to obtain RFC 3161 + OpenTimestamps proofs.")
    return 0


def _cmd_verify(cfg: RunConfig, args) -> int:
    try:
        with make_progress(cfg.json_output) as progress:
            report = verify_archive(
                cfg,
                bag_ids=args.bag_ids or None,
                deep=args.deep,
                manifest_version=args.manifest_version,
                progress=progress,
            )
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    run_id = uuid.uuid4().hex[:12]
    log = _make_log(cfg, run_id)
    log.event(
        "verify_run",
        mode="deep" if args.deep else "shallow",
        manifest_version=report.manifest_version,
        result="PASS" if report.passed else "FAIL",
        files=report.files_verified,
    )
    if cfg.json_output:
        print(json.dumps(asdict(report) | {"passed": report.passed}, indent=2, default=str))
    else:
        print(render_report(report))
    return 0 if report.passed else 1


def _cmd_timestamp(cfg: RunConfig, args) -> int:
    versions = find_versions(cfg.archive_root)
    if not versions:
        print("error: no master manifest to timestamp (run `evidence freeze` first)", file=sys.stderr)
        return 1
    version = versions[-1]
    manifest_file = manifest_path(cfg.archive_root, version)
    do_rfc = args.rfc3161 or not args.ots
    do_ots = args.ots or not args.rfc3161

    run_id = uuid.uuid4().hex[:12]
    log = _make_log(cfg, run_id)
    _snapshot_run_config(cfg, run_id, "timestamp", sys.argv[1:])
    log.event("run_started", command="timestamp", argv=sys.argv[1:])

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
            status = "OK " if outcome.ok else "FAIL"
            print(f"rfc3161 [{tsa.tsa_id}] {status} {outcome.detail}")
            if outcome.ok:
                log.event(
                    "timestamp_rfc3161_obtained",
                    tsa=outcome.tsa_id,
                    url=outcome.url,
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
            print(f"ots stamped -> {target.name} (PENDING; run `evidence upgrade-timestamps` "
                  f"in a day or so)")
        except timestamp_ots.AlreadyTimestampedError as exc:
            print(f"ots: {exc}")
        except RuntimeError as exc:
            print(f"ots: FAILED: {exc}", file=sys.stderr)
            rc = rc or 1
    return rc


def _cmd_upgrade_timestamps(cfg: RunConfig, args) -> int:
    ots_dir = cfg.paths.ts_ots
    files = sorted(ots_dir.glob("*.ots")) if ots_dir.exists() else []
    if not files:
        print("no OpenTimestamps proofs found")
        return 0
    run_id = uuid.uuid4().hex[:12]
    log = _make_log(cfg, run_id)
    rc = 0
    for ots_file in files:
        manifest_file = resolve_manifest_file(cfg.archive_root, ots_file.name[: -len(".ots")])
        if manifest_file is None:
            print(f"{ots_file.name}: matching manifest missing; skipping")
            continue
        status, detail = timestamp_ots.upgrade(manifest_file, ots_file)
        print(f"{ots_file.name}: {status} — {detail}")
        if status == "confirmed":
            log.event("timestamp_ots_upgraded", ots_file=ots_file.name, detail=detail)
        elif status == "error":
            rc = 1
    return rc


def _cmd_drift(cfg: RunConfig, args) -> int:
    results = check_drift(cfg, hash_check=args.hash)
    run_id = uuid.uuid4().hex[:12]
    log = _make_log(cfg, run_id)
    log.event(
        "drift_check",
        hashed=args.hash,
        added=sum(len(d.added) for d in results),
        removed=sum(len(d.removed) for d in results),
        modified=sum(len(d.modified) for d in results),
    )
    if cfg.json_output:
        print(json.dumps([asdict(d) for d in results], indent=2))
    else:
        print(render_drift(results))
    return 0 if all(d.clean for d in results) else 1


def _cmd_status(cfg: RunConfig, args) -> int:
    paths = cfg.paths
    bags = sorted(p.name for p in paths.bags.iterdir() if p.is_dir()) if paths.bags.exists() else []
    staging = (
        sorted(p.name for p in paths.staging.iterdir() if p.is_dir())
        if paths.staging.exists()
        else []
    )
    versions = find_versions(cfg.archive_root)
    captures = list_captures(cfg)
    unrolled = [c for c in captures if not c[2]]
    pending_spn = sum(
        1
        for _, record, _ in captures
        for receipt in (record.archive_urls.get("wayback") or {}).values()
        if isinstance(receipt, dict) and receipt.get("status") == "PENDING"
    )

    print(f"Archive: {cfg.archive_root}")
    print(f"Bags sealed: {len(bags)}" + (f" ({', '.join(bags)})" if bags else ""))
    if staging:
        print(f"Staging (interrupted!): {', '.join(staging)} — run `evidence freeze --resume`")
    if versions:
        version = versions[-1]
        print(f"Master manifest: v{version} ({manifest_filename(version)})")
        stem = f"master-manifest.v{version}"
        tokens = sorted(paths.ts_rfc3161.glob(f"{stem}.*.tsr"))
        print(
            "RFC 3161 tokens: "
            + (", ".join(t.name.split(".")[-2] for t in tokens) if tokens else
               "none — run `evidence timestamp`")
        )
        ots_file = paths.ts_ots / f"{manifest_filename(version)}.ots"
        if ots_file.exists():
            status, detail = timestamp_ots.verify(
                manifest_path(cfg.archive_root, version), ots_file
            )
            print(f"OpenTimestamps: {status.upper()} — {detail}")
        else:
            print("OpenTimestamps: none — run `evidence timestamp`")
    else:
        print("Master manifest: none — run `evidence freeze`")
    print(f"Captures in inbox: {len(captures)} ({len(unrolled)} not yet rolled into a bag)")
    if pending_spn:
        print(f"SPN submissions pending: {pending_spn} — run `evidence capture status --all`")
    events = read_events(paths.collection_log)
    last_verify = next((e for e in reversed(events) if e.event == "verify_run"), None)
    if last_verify:
        print(
            f"Last verify: {last_verify.ts_utc} — {last_verify.details.get('result')} "
            f"({last_verify.details.get('mode')}, {last_verify.details.get('files')} files)"
        )
    return 0


def _cmd_log(cfg: RunConfig, args) -> int:
    if args.note:
        run_id = uuid.uuid4().hex[:12]
        log = _make_log(cfg, run_id)
        log.event("note", text=args.note)
        print("note recorded")
        return 0
    events = read_events(cfg.paths.collection_log, tail=args.tail)
    for e in events:
        details = json.dumps(e.details, sort_keys=True, ensure_ascii=False)
        if len(details) > 140:
            details = details[:137] + "..."
        print(f"{e.ts_utc}  {e.event:<28} {details}")
    return 0


def _cmd_capture_url(cfg: RunConfig, args) -> int:
    run_id = uuid.uuid4().hex[:12]
    log = _make_log(cfg, run_id)
    _snapshot_run_config(cfg, run_id, "capture-url", sys.argv[1:])
    use_wget = True if args.wget else (False if args.no_wget else None)
    try:
        capture_id, record = capture_url(
            cfg,
            log,
            args.url,
            slug=args.slug,
            use_wget=use_wget,
            use_spn=not args.no_spn,
            notes=args.notes,
            crawl=args.crawl,
            depth=args.depth,
        )
    except CaptureError as exc:
        print(f"capture failed: {exc}", file=sys.stderr)
        return 1
    print(f"captured {capture_id}")
    print(f"  http {record.http_status}  {record.content_type or ''}")
    print(f"  body sha256 {record.body_sha256}")
    for url, receipt in (record.archive_urls.get("wayback") or {}).items():
        print(f"  wayback [{receipt.get('status')}] {receipt.get('detail')}")
    print(f"  files: {len(record.files)}  — roll into the archive with "
          f"`evidence freeze --captures-only`")
    return 0


def _cmd_capture_youtube(cfg: RunConfig, args) -> int:
    run_id = uuid.uuid4().hex[:12]
    log = _make_log(cfg, run_id)
    _snapshot_run_config(cfg, run_id, "capture-youtube", sys.argv[1:])
    try:
        capture_id, record = capture_youtube(
            cfg, log, args.url, slug=args.slug, use_spn=not args.no_spn, notes=args.notes
        )
    except CaptureError as exc:
        print(f"capture failed: {exc}", file=sys.stderr)
        return 1
    video = record.video or {}
    print(f"captured {capture_id}")
    print(f"  video {video.get('video_id')}  {video.get('title')!r}")
    print(f"  files: {len(record.files)}  — roll into the archive with "
          f"`evidence freeze --captures-only`")
    return 0


def _cmd_capture_status(cfg: RunConfig, args) -> int:
    keys = load_env_keys(cfg.env_file)
    access, secret = keys.get("IA_ACCESS_KEY"), keys.get("IA_SECRET_KEY")
    if not (access and secret):
        print("error: IA_ACCESS_KEY/IA_SECRET_KEY not configured", file=sys.stderr)
        return 1
    run_id = uuid.uuid4().hex[:12]
    log = _make_log(cfg, run_id)
    targets = list_captures(cfg)
    if args.capture_id:
        targets = [t for t in targets if t[0] == args.capture_id]
        if not targets:
            print(f"error: capture not found: {args.capture_id}", file=sys.stderr)
            return 1
    rc = 0
    for capture_id, record, rolled in targets:
        wayback = record.archive_urls.get("wayback") or {}
        changed = False
        for url, receipt in wayback.items():
            if not isinstance(receipt, dict) or receipt.get("status") != "PENDING":
                continue
            job_id = spn_mod.extract_job_id(receipt)
            if not job_id:
                continue
            try:
                response = spn_mod.job_status(job_id, access, secret)
            except OSError as exc:
                print(f"{capture_id}: poll failed for {job_id}: {exc}")
                rc = 1
                continue
            updated = spn_mod.update_receipt(receipt, response)
            if updated != receipt:
                wayback[url] = updated
                record.spn_history.append(
                    {
                        "ts_utc": iso_utc(cfg.clock()),
                        "status": updated["status"],
                        "detail": updated.get("snapshot") or updated.get("detail", ""),
                    }
                )
                changed = True
                log.event(
                    "spn_updated",
                    capture_id=capture_id,
                    job_id=job_id,
                    status=updated["status"],
                    snapshot=updated.get("snapshot"),
                )
            print(f"{capture_id}: {url} -> {wayback[url].get('status')} "
                  f"{wayback[url].get('snapshot') or ''}")
        if changed:
            if rolled:
                print(f"{capture_id}: note — already rolled; the sealed bag keeps the "
                      f"state-as-of-freeze, the inbox copy now has the update")
            write_capture_record(cfg.inbox / capture_id, record)
    return rc


def _cmd_capture_list(cfg: RunConfig, args) -> int:
    captures = list_captures(cfg)
    if not captures:
        print("no captures in inbox")
        return 0
    for capture_id, record, rolled in captures:
        state = "rolled" if rolled else "unrolled"
        print(f"{capture_id:<50} {record.kind:<8} {state:<9} {record.source_url}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="evidence",
        description="Iron-clad, reproducible evidence preservation "
        "(BagIt + SHA-256/512 + RFC 3161 + OpenTimestamps).",
    )
    parser.add_argument("--version", action="version", version=f"evidence-archiver {__version__}")
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE, help="source corpus root")
    parser.add_argument("--archive", type=Path, default=DEFAULT_ARCHIVE, help="archive root")
    parser.add_argument("--inbox", type=Path, default=DEFAULT_INBOX, help="capture inbox")
    parser.add_argument("--openssl", default=DEFAULT_OPENSSL, help="path to genuine OpenSSL")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("preflight", help="environment checks")

    p = sub.add_parser("freeze", help="freeze source collections into sealed BagIt bags")
    p.add_argument("--collection", action="append", help="only this collection (name or slug)")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--resume", action="store_true")
    p.add_argument("--paranoid", action="store_true", help="rehash journaled files on resume")
    p.add_argument("--no-cross-check", action="store_true")
    p.add_argument("--include-captures", action="store_true")
    p.add_argument("--captures-only", action="store_true")

    p = sub.add_parser("verify", help="verify the archive")
    p.add_argument("bag_ids", nargs="*", help="specific bags (default: all)")
    p.add_argument("--all", action="store_true", help="verify all bags (default)")
    p.add_argument("--deep", action="store_true", help="rehash every payload byte")
    p.add_argument("--manifest-version", type=int)

    p = sub.add_parser("timestamp", help="obtain RFC 3161 + OpenTimestamps proofs")
    p.add_argument("--rfc3161", action="store_true", help="RFC 3161 only")
    p.add_argument("--ots", action="store_true", help="OpenTimestamps only")

    sub.add_parser("upgrade-timestamps", help="upgrade pending OpenTimestamps proofs")

    p = sub.add_parser("drift", help="compare live working copies against frozen inventories")
    p.add_argument("--hash", action="store_true", help="rehash sources (authoritative)")

    sub.add_parser("status", help="archive status overview")

    p = sub.add_parser("log", help="show or annotate the collection log")
    p.add_argument("--tail", type=int, default=20)
    p.add_argument("--note", help="append a note event")

    cap = sub.add_parser("capture", help="acquire new evidence into the inbox")
    cap_sub = cap.add_subparsers(dest="capture_command", required=True)

    p = cap_sub.add_parser("url", help="capture a public web page")
    p.add_argument("url")
    p.add_argument("--slug")
    p.add_argument("--wget", action="store_true", help="force the wget requisites mirror")
    p.add_argument("--no-wget", action="store_true")
    p.add_argument("--no-spn", action="store_true", help="skip Wayback submission")
    p.add_argument("--crawl", action="store_true", help="recursive same-host mirror + WARC")
    p.add_argument("--depth", type=int, default=5)
    p.add_argument("--notes", default="")

    p = cap_sub.add_parser("youtube", help="capture a video via yt-dlp")
    p.add_argument("url")
    p.add_argument("--slug")
    p.add_argument("--no-spn", action="store_true")
    p.add_argument("--notes", default="")

    p = cap_sub.add_parser("status", help="poll pending Save Page Now jobs")
    p.add_argument("capture_id", nargs="?")
    p.add_argument("--all", action="store_true")

    cap_sub.add_parser("list", help="list inbox captures")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = RunConfig(
        source=args.source,
        archive_root=args.archive,
        inbox=args.inbox,
        openssl=args.openssl,
        json_output=args.json,
    )
    handlers = {
        "preflight": _cmd_preflight,
        "freeze": _cmd_freeze,
        "verify": _cmd_verify,
        "timestamp": _cmd_timestamp,
        "upgrade-timestamps": _cmd_upgrade_timestamps,
        "drift": _cmd_drift,
        "status": _cmd_status,
        "log": _cmd_log,
    }
    if args.command == "capture":
        capture_handlers = {
            "url": _cmd_capture_url,
            "youtube": _cmd_capture_youtube,
            "status": _cmd_capture_status,
            "list": _cmd_capture_list,
        }
        return capture_handlers[args.capture_command](cfg, args)
    return handlers[args.command](cfg, args)


if __name__ == "__main__":
    sys.exit(main())

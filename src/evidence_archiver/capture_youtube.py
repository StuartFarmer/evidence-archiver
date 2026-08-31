"""`evidence capture youtube`: yt-dlp acquisition of video + metadata + subs + thumbnail."""

from __future__ import annotations

import json
import shutil
import subprocess
from typing import Any, Optional

from . import __version__, spn
from .capture import (
    CaptureError,
    hash_capture_files,
    load_env_keys,
    new_capture_dir,
    write_capture_record,
)
from .config import RunConfig, iso_utc
from .inventory import slugify
from .log import CollectionLog
from .models import CaptureRecord


def _find_ytdlp() -> str:
    found = shutil.which("yt-dlp")
    if not found:
        raise CaptureError("yt-dlp not installed (uv tool install yt-dlp)")
    return found


def _ytdlp_version(ytdlp: str) -> str:
    proc = subprocess.run([ytdlp, "--version"], capture_output=True, text=True, timeout=30)
    return proc.stdout.strip() or "unknown"


def capture_youtube(
    cfg: RunConfig,
    log: CollectionLog,
    url: str,
    slug: Optional[str] = None,
    use_spn: bool = True,
    notes: str = "",
) -> tuple[str, CaptureRecord]:
    ytdlp = _find_ytdlp()
    requested_at = iso_utc(cfg.clock())

    probe_argv = [ytdlp, "--dump-single-json", "--no-download", "--no-warnings", "--no-playlist", url]
    probe = subprocess.run(probe_argv, capture_output=True, text=True, timeout=300)
    if probe.returncode != 0:
        raise CaptureError(f"yt-dlp probe failed: {probe.stderr.strip()[:500]}")
    try:
        info = json.loads(probe.stdout)
    except json.JSONDecodeError as exc:
        raise CaptureError(f"yt-dlp probe returned unparseable JSON: {exc}") from exc

    title = info.get("title") or info.get("id") or "video"
    capture_id, item_dir = new_capture_dir(cfg, slug or slugify(title)[:60])
    log.event("capture_started", kind="youtube", url=url, capture_id=capture_id)

    download_argv = [
        ytdlp,
        "--no-playlist",
        "--no-overwrites",
        "--write-info-json",
        "--write-description",
        "--write-subs",
        "--write-auto-subs",
        # "en.*" would match every auto-TRANSLATED track (en-de, en-fr, …) and
        # trigger rate limiting; capture original + English only.
        "--sub-langs",
        "en,en-orig",
        "--write-thumbnail",
        "--write-comments",
        # Unbounded comment extraction hangs for hours on popular videos;
        # cap it — the exact argv (including this cap) is recorded in provenance.
        "--extractor-args",
        "youtube:max_comments=1000,all,all,all",
        "--paths",
        "home:video",
        "-o",
        "%(title)s [%(id)s].%(ext)s",
        url,
    ]
    proc = subprocess.run(
        download_argv, cwd=item_dir, capture_output=True, text=True, timeout=3600
    )
    if proc.returncode != 0:
        errors = [l for l in proc.stderr.splitlines() if "ERROR" in l] or (
            proc.stderr.strip().splitlines()[-3:]
        )
        detail = " | ".join(errors)[:1000]
        log.event("capture_failed", capture_id=capture_id, error=detail)
        raise CaptureError(f"yt-dlp download failed (exit {proc.returncode}): {detail}")

    video: dict[str, Any] = {
        "video_id": info.get("id"),
        "title": info.get("title"),
        "uploader": info.get("uploader"),
        "channel_id": info.get("channel_id"),
        "upload_date": info.get("upload_date"),
        "duration_s": info.get("duration"),
        "screenshot": "placeholder-not-captured-v1",
    }

    wayback: dict[str, Any] = {}
    if use_spn:
        keys = load_env_keys(cfg.env_file)
        access, secret = keys.get("IA_ACCESS_KEY"), keys.get("IA_SECRET_KEY")
        submitted_at = iso_utc(cfg.clock())
        if access and secret:
            try:
                receipt = spn.receipt_from_submit(submitted_at, spn.submit(url, access, secret))
            except OSError as exc:
                receipt = spn.receipt_error(submitted_at, f"submit failed: {exc}")
        else:
            receipt = spn.receipt_skipped("no IA_ACCESS_KEY/IA_SECRET_KEY configured")
        wayback[url] = receipt
        job_id = spn.extract_job_id(receipt)
        if job_id:
            log.event("spn_submitted", url=url, job_id=job_id, capture_id=capture_id)

    files = hash_capture_files(item_dir, cfg.chunk_size)
    record = CaptureRecord(
        capture_id=capture_id,
        kind="youtube",
        source_url=url,
        requested_at_utc=requested_at,
        collector=cfg.collector,
        tool_versions={
            "evidence_archiver": __version__,
            "yt_dlp": _ytdlp_version(ytdlp),
        },
        commands=[probe_argv, download_argv],
        video=video,
        archive_urls={"wayback": wayback, "perma": None},
        spn_history=[
            {"ts_utc": iso_utc(cfg.clock()), "status": r["status"], "detail": r["detail"]}
            for r in wayback.values()
        ],
        files=files,
        notes=notes,
    )
    write_capture_record(item_dir, record)
    log.event(
        "capture_completed",
        capture_id=capture_id,
        files=len(files),
        bytes=sum(f.byte_size for f in files),
    )
    return capture_id, record

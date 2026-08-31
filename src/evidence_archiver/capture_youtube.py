"""`evidence capture youtube`: yt-dlp acquisition of video + metadata + subs + thumbnail."""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from typing import Any, Callable, Optional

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


def _stream_download(
    argv: list[str],
    cwd,
    timeout_s: int,
    report: Callable[[str], None],
) -> tuple[Optional[int], list[str]]:
    """Run yt-dlp streaming its progress to the live status; returns (rc, all lines)."""
    start = time.monotonic()
    lines: list[str] = []
    proc = subprocess.Popen(
        argv,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
    )
    assert proc.stdout is not None
    for line in proc.stdout:
        stripped = line.rstrip()
        lines.append(stripped)
        if stripped.startswith(("[download]", "[info]", "[Merger]", "[youtube]")):
            report(stripped[:120])
        if time.monotonic() - start > timeout_s:
            proc.kill()
            proc.wait()
            lines.append(f"[evidence-archiver] killed after {timeout_s}s timeout")
            return None, lines
    return proc.wait(), lines


def capture_youtube(
    cfg: RunConfig,
    log: CollectionLog,
    url: str,
    slug: Optional[str] = None,
    use_spn: bool = True,
    notes: str = "",
    reporter: Optional[Callable[[str], None]] = None,
) -> tuple[str, CaptureRecord]:
    report = reporter or (lambda _msg: None)
    ytdlp = _find_ytdlp()
    requested_at = iso_utc(cfg.clock())

    report(f"probing video metadata: {url}")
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

    report(f"downloading: {title}")
    download_argv = [
        ytdlp,
        "--newline",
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
    returncode, output_lines = _stream_download(download_argv, item_dir, 3600, report)
    if returncode != 0:
        errors = [l for l in output_lines if "ERROR" in l] or output_lines[-3:]
        detail = " | ".join(errors)[:1000]
        log.event("capture_failed", capture_id=capture_id, error=detail)
        raise CaptureError(f"yt-dlp download failed (exit {returncode}): {detail}")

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
        report("submitting watch URL to Internet Archive Save Page Now…")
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

    report("hashing captured files (SHA-256 + SHA-512)…")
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

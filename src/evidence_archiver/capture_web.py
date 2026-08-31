"""`evidence capture url`: raw HTTP acquisition + optional wget requisites mirror + SPN."""

from __future__ import annotations

import hashlib
import subprocess
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Optional

from . import __version__, spn
from .capture import (
    CaptureError,
    hash_capture_files,
    load_env_keys,
    new_capture_dir,
    write_capture_record,
)
from .config import USER_AGENT, RunConfig, iso_utc
from .inventory import slugify
from .ioutil import write_new_bytes, write_new_text
from .log import CollectionLog
from .models import CaptureRecord, canonical_json


class _RecordingRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self) -> None:
        self.hops: list[dict[str, Any]] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.hops.append(
            {
                "url": req.full_url,
                "status": code,
                "location": newurl,
                "headers": list(headers.items()),
            }
        )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def default_slug(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    return slugify(f"{parsed.netloc} {parsed.path}")[:60] or "capture"


def _wget_version(wget: str) -> str:
    try:
        proc = subprocess.run([wget, "--version"], capture_output=True, text=True, timeout=10)
        return proc.stdout.splitlines()[0] if proc.stdout else "unknown"
    except OSError:
        return "unavailable"


def capture_url(
    cfg: RunConfig,
    log: CollectionLog,
    url: str,
    slug: Optional[str] = None,
    use_wget: Optional[bool] = None,
    use_spn: bool = True,
    notes: str = "",
    crawl: bool = False,
    depth: int = 5,
) -> tuple[str, CaptureRecord]:
    capture_id, item_dir = new_capture_dir(cfg, slug or default_slug(url))
    log.event("capture_started", kind="url", url=url, capture_id=capture_id)
    requested_at = iso_utc(cfg.clock())

    try:
        handler = _RecordingRedirectHandler()
        opener = urllib.request.build_opener(handler)
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        with opener.open(req, timeout=60) as resp:
            body = resp.read()
            status = resp.status
            reason = getattr(resp, "reason", "")
            final_url = resp.geturl()
            headers = list(resp.headers.items())
    except OSError as exc:
        log.event("capture_failed", capture_id=capture_id, error=str(exc))
        raise CaptureError(f"fetch failed for {url}: {exc}") from exc

    raw_dir = item_dir / "raw"
    raw_dir.mkdir()
    write_new_bytes(raw_dir / "response.body", body)
    header_text = f"HTTP {status} {reason}\nX-Final-URL: {final_url}\n" + "".join(
        f"{name}: {value}\n" for name, value in headers
    )
    write_new_text(raw_dir / "response.headers.txt", header_text)
    write_new_text(raw_dir / "redirects.json", canonical_json(handler.hops))

    content_type = next((v for k, v in headers if k.lower() == "content-type"), None)
    commands: list[list[str]] = []
    tool_versions = {"evidence_archiver": __version__}
    wget_info: Optional[dict[str, Any]] = None
    run_wget = crawl or (
        use_wget
        if use_wget is not None
        else bool(content_type and content_type.split(";")[0].strip() == "text/html")
    )
    if run_wget:
        wget_bin = cfg.wget if Path(cfg.wget).exists() else "wget"
        (item_dir / "wget").mkdir()
        # Never --convert-links: evidence must be as-received, not rewritten.
        # A crawl also writes a WARC (raw request/response records) alongside the
        # mirror tree — browse it offline with replayweb.page.
        argv = [
            wget_bin,
            "--page-requisites",
            "--no-parent",
            "--user-agent",
            USER_AGENT,
            "--timeout",
            "30",
            "--tries",
            "2",
            "--directory-prefix",
            "wget",
            "--output-file",
            "wget/wget.log",
        ]
        if crawl:
            argv += [
                "--recursive",
                "--level",
                str(depth),
                "-e",
                "robots=off",
                "--wait",
                "0.5",
                "--random-wait",
                "--warc-file",
                "wget/crawl",
                "--warc-cdx",
                "on",
            ]
        argv.append(final_url)
        try:
            proc = subprocess.run(
                argv, cwd=item_dir, capture_output=True, text=True,
                timeout=7200 if crawl else 600,
            )
            wget_info = {
                "enabled": True,
                "mode": "crawl" if crawl else "page-requisites",
                "depth": depth if crawl else None,
                "exit_status": proc.returncode,
            }
            tool_versions["wget"] = _wget_version(wget_bin)
            commands.append(argv)
        except (OSError, subprocess.TimeoutExpired) as exc:
            wget_info = {"enabled": True, "exit_status": None, "error": str(exc)}

    wayback: dict[str, Any] = {}
    if use_spn:
        keys = load_env_keys(cfg.env_file)
        access, secret = keys.get("IA_ACCESS_KEY"), keys.get("IA_SECRET_KEY")
        submitted_at = iso_utc(cfg.clock())
        if access and secret:
            try:
                response = spn.submit(url, access, secret)
                receipt = spn.receipt_from_submit(submitted_at, response)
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
        kind="url",
        source_url=url,
        requested_at_utc=requested_at,
        collector=cfg.collector,
        tool_versions=tool_versions,
        commands=commands,
        http_status=status,
        final_url=final_url,
        content_type=content_type,
        body_sha256=hashlib.sha256(body).hexdigest(),
        redirect_chain=handler.hops,
        wget=wget_info,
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
        body_sha256=record.body_sha256,
    )
    return capture_id, record

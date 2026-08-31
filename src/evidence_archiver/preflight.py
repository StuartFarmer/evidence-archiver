"""Environment checks run before anything that matters."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .config import RunConfig
from . import timestamp_ots


@dataclass
class Check:
    name: str
    ok: Optional[bool]  # None = warning only
    detail: str


def _openssl_check(openssl: str) -> Check:
    try:
        proc = subprocess.run([openssl, "version"], capture_output=True, text=True, timeout=10)
    except OSError as exc:
        return Check("openssl", False, f"{openssl}: {exc}")
    version = proc.stdout.strip()
    if not version.startswith("OpenSSL"):
        return Check(
            "openssl",
            False,
            f"{openssl} reports {version!r} — LibreSSL is not supported for `ts`; "
            "install genuine OpenSSL (brew install openssl) and point --openssl at it",
        )
    return Check("openssl", True, f"{openssl} ({version})")


def _icloud_check(*roots: Path) -> Check:
    icloud_desktop = Path.home() / "Library/Mobile Documents/com~apple~CloudDocs/Desktop"
    if icloud_desktop.exists():
        touched = [str(r) for r in roots if str(r).startswith(str(Path.home() / "Desktop"))]
        if touched:
            return Check(
                "icloud",
                None,
                "Desktop appears iCloud-synced; sync churn/eviction is a hazard for "
                f"{touched} — consider a non-synced location",
            )
    return Check("icloud", True, "no iCloud Desktop sync detected")


def run_preflight(cfg: RunConfig, need_bytes: int | None = None) -> list[Check]:
    checks: list[Check] = []
    checks.append(_openssl_check(cfg.openssl))

    ots = timestamp_ots.find_ots()
    checks.append(
        Check("ots", True, f"{ots} ({timestamp_ots.ots_version(ots)})")
        if ots
        else Check("ots", None, "ots not installed — needed for `evidence timestamp` "
                   "(uv tool install opentimestamps-client)")
    )

    ytdlp = shutil.which("yt-dlp")
    checks.append(
        Check("yt-dlp", True, ytdlp)
        if ytdlp
        else Check("yt-dlp", None, "yt-dlp not installed — needed for `evidence capture youtube` "
                   "(uv tool install yt-dlp)")
    )
    deno = shutil.which("deno")
    checks.append(
        Check("deno", True, deno)
        if deno
        else Check("deno", None, "deno not installed — yt-dlp needs a JS runtime for YouTube "
                   "extraction (brew install deno)")
    )

    wget = cfg.wget if Path(cfg.wget).exists() else shutil.which("wget")
    checks.append(
        Check("wget", True, str(wget))
        if wget
        else Check("wget", None, "wget not installed — `capture url --wget` mirrors unavailable")
    )

    if cfg.source.is_dir():
        checks.append(Check("source", True, str(cfg.source)))
    else:
        checks.append(Check("source", False, f"source root missing: {cfg.source}"))

    if need_bytes is not None:
        target = cfg.archive_root if cfg.archive_root.exists() else cfg.archive_root.parent
        try:
            free = shutil.disk_usage(target).free
            need = int(need_bytes * 1.25)
            checks.append(
                Check(
                    "disk",
                    free >= need,
                    f"free {free / 1e9:.1f} GB, need ≥ {need / 1e9:.1f} GB (1.25 × corpus)",
                )
            )
        except OSError as exc:
            checks.append(Check("disk", False, str(exc)))

    checks.append(_icloud_check(cfg.source, cfg.archive_root, cfg.inbox))
    return checks


def render_checks(checks: list[Check]) -> str:
    lines = []
    for c in checks:
        status = {True: "OK  ", False: "FAIL", None: "WARN"}[c.ok]
        lines.append(f"{status}  {c.name:<10} {c.detail}")
    return "\n".join(lines)


def hard_failures(checks: list[Check]) -> list[Check]:
    return [c for c in checks if c.ok is False]

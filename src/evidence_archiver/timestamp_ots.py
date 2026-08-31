"""OpenTimestamps proofs via the `ots` CLI (examiners re-run the exact same commands)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Optional

_BLOCK_RE = re.compile(r"[Bb]itcoin block (\d+)")


class AlreadyTimestampedError(RuntimeError):
    pass


def find_ots() -> Optional[str]:
    found = shutil.which("ots")
    if found:
        return found
    candidate = Path.home() / ".local" / "bin" / "ots"
    return str(candidate) if candidate.exists() else None


def ots_version(ots: str) -> str:
    try:
        proc = subprocess.run([ots, "--version"], capture_output=True, text=True, timeout=15)
        return (proc.stdout or proc.stderr).strip() or "unknown"
    except OSError:
        return "unavailable"


def stamp(manifest_path: Path, ots_dir: Path) -> Path:
    """`ots stamp` writes <manifest>.ots beside the manifest; move it into timestamps/ots/."""
    ots = find_ots()
    if ots is None:
        raise RuntimeError("ots not installed (uv tool install opentimestamps-client)")
    target = ots_dir / (manifest_path.name + ".ots")
    if target.exists():
        raise AlreadyTimestampedError(f"{target.name} already exists; refusing to overwrite")
    produced = manifest_path.with_name(manifest_path.name + ".ots")
    if produced.exists():
        raise RuntimeError(f"stray {produced} already exists; move it aside first")
    proc = subprocess.run(
        [ots, "stamp", str(manifest_path)], capture_output=True, text=True, timeout=180
    )
    if proc.returncode != 0 or not produced.exists():
        if produced.exists():
            produced.unlink()
        raise RuntimeError(f"ots stamp failed: {(proc.stderr or proc.stdout).strip()}")
    os.rename(produced, target)
    return target


def upgrade(manifest_path: Path, ots_file: Path) -> tuple[str, str]:
    """Try to upgrade a pending proof to a Bitcoin-attested one. Returns (status, detail)."""
    ots = find_ots()
    if ots is None:
        return "unavailable", "ots not installed"
    proc = subprocess.run(
        [ots, "upgrade", str(ots_file)], capture_output=True, text=True, timeout=180
    )
    out = (proc.stdout + "\n" + proc.stderr).strip()
    backup = ots_file.with_name(ots_file.name + ".bak")
    if "Success" in out or proc.returncode == 0:
        status, detail = verify(manifest_path, ots_file)
        if status == "confirmed" and backup.exists():
            return "confirmed", detail
        return status, detail or out
    return "pending", out.splitlines()[-1] if out else "not yet attested"


def verify(manifest_path: Path, ots_file: Path) -> tuple[str, str]:
    """Returns (status, detail) with status in confirmed|pending|unavailable|error."""
    ots = find_ots()
    if ots is None:
        return "unavailable", "ots not installed; proof present but unverified"
    proc = subprocess.run(
        [ots, "verify", "-f", str(manifest_path), str(ots_file)],
        capture_output=True,
        text=True,
        timeout=180,
    )
    out = (proc.stdout + "\n" + proc.stderr).strip()
    m = _BLOCK_RE.search(out)
    if "Success" in out and m:
        return "confirmed", f"Bitcoin block {m.group(1)}"
    if "Pending" in out or "pending" in out:
        return "pending", "PENDING Bitcoin attestation (run `evidence upgrade-timestamps` later)"
    if proc.returncode == 0:
        return "confirmed", out.splitlines()[-1] if out else "verified"
    return "error", out.splitlines()[-1] if out else "ots verify failed"

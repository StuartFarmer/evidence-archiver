"""Shared capture scaffolding: dated item dirs, immediate hashing, capture.json handling."""

from __future__ import annotations

import os
from pathlib import Path

from .bagging import encode_manifest_path
from .config import RunConfig, iso_utc
from .hashing import hash_file
from .inventory import walk_tree
from .ioutil import replace_bytes, write_new_text
from .models import CaptureRecord, CapturedFile

CAPTURE_META_FILES = frozenset({"capture.json", "manifest.sha256", "manifest.sha512", ".rolled"})


class CaptureError(RuntimeError):
    pass


def new_capture_dir(cfg: RunConfig, slug: str) -> tuple[str, Path]:
    cfg.inbox.mkdir(parents=True, exist_ok=True)
    date = iso_utc(cfg.clock())[:10]
    base = f"{date}__{slug}"
    capture_id, n = base, 1
    while True:
        try:
            (cfg.inbox / capture_id).mkdir()
            return capture_id, cfg.inbox / capture_id
        except FileExistsError:
            n += 1
            capture_id = f"{base}-{n}"


def hash_capture_files(item_dir: Path, chunk_size: int) -> list[CapturedFile]:
    """Dual-hash every captured file and write the item's own checksum manifests."""
    files: list[CapturedFile] = []
    for entry in walk_tree(item_dir).entries:
        if entry.relpath in CAPTURE_META_FILES:
            continue
        result = hash_file(item_dir / entry.relpath, chunk_size)
        files.append(
            CapturedFile(
                relpath=entry.relpath,
                byte_size=result.byte_size,
                sha256=result.sha256,
                sha512=result.sha512,
            )
        )
    files.sort(key=lambda f: os.fsencode(f.relpath))
    for algo in ("sha256", "sha512"):
        text = "".join(
            f"{getattr(f, algo)}  {encode_manifest_path(f.relpath)}\n" for f in files
        )
        target = item_dir / f"manifest.{algo}"
        if target.exists():
            target.unlink()
        write_new_text(target, text)
    return files


def write_capture_record(item_dir: Path, record: CaptureRecord) -> None:
    """capture.json is the one deliberately updatable file (SPN status polling)."""
    replace_bytes(item_dir / "capture.json", record.to_canonical_json().encode("utf-8"))


def load_capture_record(item_dir: Path) -> CaptureRecord:
    return CaptureRecord.model_validate_json((item_dir / "capture.json").read_bytes())


def list_captures(cfg: RunConfig) -> list[tuple[str, CaptureRecord, bool]]:
    """(capture_id, record, rolled) for every inbox item carrying a capture.json."""
    if not cfg.inbox.is_dir():
        return []
    out = []
    for item in sorted(cfg.inbox.iterdir(), key=lambda p: os.fsencode(p.name)):
        if item.is_dir() and (item / "capture.json").exists():
            out.append((item.name, load_capture_record(item), (item / ".rolled").exists()))
    return out


def load_env_keys(env_file: Path) -> dict[str, str]:
    """KEY=VALUE lines; os.environ wins. Values must never be logged or persisted."""
    keys: dict[str, str] = {}
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, _, v = line.partition("=")
                keys[k.strip()] = v.strip()
    keys.update({k: v for k, v in os.environ.items() if k.startswith("IA_")})
    return keys

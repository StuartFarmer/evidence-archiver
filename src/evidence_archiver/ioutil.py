"""Never-overwrite, durable file writes."""

from __future__ import annotations

import os
from pathlib import Path


def write_new_bytes(path: Path, data: bytes) -> None:
    """Write to a path that must not already exist; fsync before returning."""
    with open(path, "xb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


def write_new_text(path: Path, text: str) -> None:
    write_new_bytes(path, text.encode("utf-8"))


def replace_bytes(path: Path, data: bytes) -> None:
    """Atomic overwrite via tmp+rename — only for explicitly mutable files (capture.json)."""
    tmp = path.with_name(path.name + ".__tmp")
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

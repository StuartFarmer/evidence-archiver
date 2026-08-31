"""Dual SHA-256/SHA-512 streaming, and copy-with-verification."""

from __future__ import annotations

import hashlib
import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from .config import CHUNK_SIZE, INFLIGHT_SUFFIX

OnChunk = Optional[Callable[[int], None]]


class IntegrityError(RuntimeError):
    pass


@dataclass(frozen=True)
class HashResult:
    sha256: str
    sha512: str
    byte_size: int


def hash_file(path: Path, chunk_size: int = CHUNK_SIZE, on_chunk: OnChunk = None) -> HashResult:
    h256 = hashlib.sha256()
    h512 = hashlib.sha512()
    size = 0
    with open(path, "rb") as fh:
        while chunk := fh.read(chunk_size):
            h256.update(chunk)
            h512.update(chunk)
            size += len(chunk)
            if on_chunk:
                on_chunk(len(chunk))
    return HashResult(h256.hexdigest(), h512.hexdigest(), size)


def copy_and_hash(
    source: Path,
    dest: Path,
    chunk_size: int = CHUNK_SIZE,
    on_chunk: OnChunk = None,
) -> HashResult:
    """Copy source→dest hashing in the same pass, then re-read dest and compare digests.

    Writes to a .__inflight sibling first; the final name only ever appears complete.
    """
    dest = Path(dest)
    if dest.exists():
        raise FileExistsError(str(dest))
    dest.parent.mkdir(parents=True, exist_ok=True)
    inflight = dest.with_name(dest.name + INFLIGHT_SUFFIX)
    h256 = hashlib.sha256()
    h512 = hashlib.sha512()
    size = 0
    with open(source, "rb") as src, open(inflight, "xb") as out:
        while chunk := src.read(chunk_size):
            h256.update(chunk)
            h512.update(chunk)
            out.write(chunk)
            size += len(chunk)
            if on_chunk:
                on_chunk(len(chunk))
        out.flush()
        os.fsync(out.fileno())
    os.rename(inflight, dest)
    shutil.copystat(source, dest, follow_symlinks=False)
    expected = HashResult(h256.hexdigest(), h512.hexdigest(), size)
    actual = hash_file(dest, chunk_size)
    if actual != expected:
        dest.unlink()
        raise IntegrityError(
            f"destination re-read mismatch for {dest}: "
            f"wrote sha256={expected.sha256} read sha256={actual.sha256}"
        )
    return expected

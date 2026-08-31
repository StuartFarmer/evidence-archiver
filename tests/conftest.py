from __future__ import annotations

import os
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from evidence_archiver.config import RunConfig  # noqa: E402

FIXED_CLOCK = lambda: datetime(2026, 8, 31, 12, 0, 0, tzinfo=timezone.utc)  # noqa: E731


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def build_hazard_corpus(source: Path) -> None:
    """A mini corpus exercising every hazard class from the real inventory."""
    alpha = source / "Alpha Docs"
    _write(alpha / "report.pdf", b"pdf-bytes-1" * 100)
    _write(alpha / "notes.txt", b"plain notes\n")
    _write(alpha / "sub dir" / "deep file.txt", b"deep contents\n")
    _write(alpha / ".DS_Store", b"junk")
    _write(alpha / "sub dir" / ".DS_Store", b"junk2")

    bad = source / "Bad: Names (17)"
    _write(bad / "100% legit.txt", b"percent name\n")
    _write(bad / "with:colon.txt", b"colon name\n")
    _write(bad / "file..pdf", b"double dot\n")
    _write(bad / "MiXed.Pdf", b"mixed case ext\n")
    _write(bad / "café-nfd́.txt", b"nfd-ish name\n")
    _write(bad / "威廉.txt", b"cjk name\n")
    _write(bad / "a.zip.zip", b"outer zip file\n")
    _write(bad / "a.zip" / "member.txt", b"inside dir named a.zip\n")

    dupes = source / "Dupes"
    _write(dupes / "copy-one.bin", b"identical-payload" * 64)
    _write(dupes / "copy-two.bin", b"identical-payload" * 64)

    _write(source / "loose-root-file.pdf", b"loose file at root\n")
    _write(source / ".DS_Store", b"junk3")


def make_config(tmp_path: Path) -> RunConfig:
    source = tmp_path / "source"
    source.mkdir(parents=True, exist_ok=True)
    return RunConfig(
        source=source,
        archive_root=tmp_path / "archive",
        inbox=tmp_path / "inbox",
        env_file=tmp_path / "dot.env",
        clock=FIXED_CLOCK,
        json_output=True,
    )


def make_writable(root: Path) -> None:
    if not root.exists():
        return
    for dirpath, dirnames, filenames in os.walk(root):
        os.chmod(dirpath, 0o755)
        for name in filenames:
            p = os.path.join(dirpath, name)
            os.chmod(p, stat.S_IMODE(os.lstat(p).st_mode) | 0o600)


def make_vault(tmp_path: Path, name: str = "vault"):
    """A fresh earch vault with a fixed clock, plus its log."""
    from evidence_archiver.log import CollectionLog
    from evidence_archiver.vault import init_vault, make_run_config

    root = init_vault(tmp_path / name, archive_id="EARCH-TEST")
    config = make_run_config(root, clock=FIXED_CLOCK)
    log = CollectionLog(config.paths.collection_log, config.actor, "test", config.clock)
    return config, log


@pytest.fixture
def cfg(tmp_path):
    config = make_config(tmp_path)
    build_hazard_corpus(config.source)
    yield config
    make_writable(tmp_path)


@pytest.fixture
def log(cfg):
    from evidence_archiver.log import CollectionLog

    cfg.paths.ensure()
    return CollectionLog(cfg.paths.collection_log, cfg.actor, "test-run", cfg.clock)


@pytest.fixture
def fake_ytdlp(tmp_path):
    """An executable stand-in for yt-dlp producing a plausible output layout."""
    script = tmp_path / "bin" / "yt-dlp"
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text(
        """#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
if "--version" in args:
    print("2026.08.01-fake")
    sys.exit(0)
if "--dump-single-json" in args:
    print(json.dumps({"id": "abc123", "title": "Test Video", "uploader": "Chan",
                      "channel_id": "UC1", "upload_date": "20260101", "duration": 61}))
    sys.exit(0)
os.makedirs("video", exist_ok=True)
open("video/Test Video [abc123].mp4", "wb").write(b"fake-video-bytes" * 32)
open("video/Test Video [abc123].info.json", "w").write(json.dumps({"id": "abc123"}))
open("video/Test Video [abc123].description", "w").write("desc")
open("video/Test Video [abc123].en.vtt", "w").write("WEBVTT\\n")
open("video/Test Video [abc123].webp", "wb").write(b"thumb")
sys.exit(0)
""",
    )
    script.chmod(0o755)
    return script

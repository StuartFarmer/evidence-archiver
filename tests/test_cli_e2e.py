from __future__ import annotations

import os

from conftest import build_hazard_corpus, make_writable
from evidence_archiver.cli import main


def _argv(cfg, *rest: str) -> list[str]:
    return [
        "--source", str(cfg.source),
        "--archive", str(cfg.archive_root),
        "--inbox", str(cfg.inbox),
        "--json",
        *rest,
    ]


def test_cli_freeze_verify_tamper_cycle(cfg, capsys):
    assert main(_argv(cfg, "freeze", "--dry-run")) == 0
    out = capsys.readouterr().out
    assert "alpha-docs" in out and "loose-files" in out

    assert main(_argv(cfg, "freeze")) == 0
    assert main(_argv(cfg, "verify", "--deep")) == 0

    target = cfg.paths.bags / "alpha-docs" / "data" / "notes.txt"
    os.chmod(target.parent, 0o755)
    os.chmod(target, 0o644)
    target.write_bytes(b"tampered!!!!")
    assert main(_argv(cfg, "verify", "--deep")) == 1

    assert main(_argv(cfg, "drift")) == 0
    assert main(_argv(cfg, "log", "--note", "e2e cycle done")) == 0
    assert main(_argv(cfg, "status")) == 0
    assert main(_argv(cfg, "capture", "list")) == 0

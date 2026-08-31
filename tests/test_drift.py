from __future__ import annotations

import os

from evidence_archiver.drift import check_drift
from evidence_archiver.freeze import build_plans, run_freeze


def test_drift_clean_after_freeze(cfg, log):
    run_freeze(cfg, log, build_plans(cfg))
    results = check_drift(cfg)
    assert results and all(d.clean for d in results)


def test_drift_detects_added_removed_modified(cfg, log):
    run_freeze(cfg, log, build_plans(cfg))
    (cfg.source / "Alpha Docs" / "brand-new.txt").write_bytes(b"new")
    (cfg.source / "Alpha Docs" / "notes.txt").unlink()
    report = cfg.source / "Alpha Docs" / "report.pdf"
    report.write_bytes(b"changed length content")

    results = {d.bag_id: d for d in check_drift(cfg)}
    alpha = results["alpha-docs"]
    assert alpha.added == ["brand-new.txt"]
    assert alpha.removed == ["notes.txt"]
    assert "report.pdf" in alpha.modified
    assert results["dupes"].clean


def test_drift_hash_catches_stealth_edit(cfg, log):
    run_freeze(cfg, log, build_plans(cfg))
    target = cfg.source / "Dupes" / "copy-one.bin"
    st = target.stat()
    original = target.read_bytes()
    target.write_bytes(b"Z" * len(original))  # same size
    os.utime(target, (st.st_atime, st.st_mtime))  # same mtime

    cheap = {d.bag_id: d for d in check_drift(cfg)}
    assert cheap["dupes"].clean, "size+mtime check cannot see a stealth edit"
    hashed = {d.bag_id: d for d in check_drift(cfg, hash_check=True)}
    assert hashed["dupes"].modified == ["copy-one.bin"]

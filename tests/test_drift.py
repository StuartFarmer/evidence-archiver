from __future__ import annotations

import os

from conftest import make_vault
from evidence_archiver.add import add_item
from evidence_archiver.drift import check_drift


def _vaulted(cfg, tmp_path):
    vcfg, vlog = make_vault(tmp_path)
    add_item(vcfg, vlog, str(cfg.source / "Alpha Docs"))
    add_item(vcfg, vlog, str(cfg.source / "Dupes"))
    return vcfg


def test_drift_clean_after_adds(cfg, tmp_path):
    vcfg = _vaulted(cfg, tmp_path)
    results = check_drift(vcfg)
    assert results and all(d.clean for d in results)


def test_drift_detects_added_removed_modified(cfg, tmp_path):
    vcfg = _vaulted(cfg, tmp_path)
    (cfg.source / "Alpha Docs" / "brand-new.txt").write_bytes(b"new")
    (cfg.source / "Alpha Docs" / "notes.txt").unlink()
    (cfg.source / "Alpha Docs" / "report.pdf").write_bytes(b"changed length content")

    results = {d.bag_id: d for d in check_drift(vcfg)}
    alpha = results["EVID-000001__alpha-docs"]
    assert alpha.added == ["brand-new.txt"]
    assert alpha.removed == ["notes.txt"]
    assert "report.pdf" in alpha.modified
    assert results["EVID-000002__dupes"].clean


def test_drift_hash_catches_stealth_edit(cfg, tmp_path):
    vcfg = _vaulted(cfg, tmp_path)
    target = cfg.source / "Dupes" / "copy-one.bin"
    st = target.stat()
    target.write_bytes(b"Z" * len(target.read_bytes()))  # same size
    os.utime(target, (st.st_atime, st.st_mtime))  # same mtime

    cheap = {d.bag_id: d for d in check_drift(vcfg)}
    assert cheap["EVID-000002__dupes"].clean, "size+mtime check cannot see a stealth edit"
    hashed = {d.bag_id: d for d in check_drift(vcfg, hash_check=True)}
    assert hashed["EVID-000002__dupes"].modified == ["copy-one.bin"]

from __future__ import annotations

import os
from pathlib import Path

from evidence_archiver.freeze import build_plans, run_freeze
from evidence_archiver.verify import render_report, verify_archive


def _frozen(cfg, log):
    run_freeze(cfg, log, build_plans(cfg))
    return cfg


def _rewrite(path: Path, data: bytes) -> None:
    os.chmod(path.parent, 0o755)
    os.chmod(path, 0o644)
    path.write_bytes(data)
    os.chmod(path, 0o444)
    os.chmod(path.parent, 0o555)


def test_verify_pass_shallow_and_deep(cfg, log):
    _frozen(cfg, log)
    shallow = verify_archive(cfg, check_timestamps=False)
    assert shallow.passed, render_report(shallow)
    deep = verify_archive(cfg, deep=True, check_timestamps=False)
    assert deep.passed, render_report(deep)
    assert all(b.sha256_ok and b.sha512_ok for b in deep.bags)


def test_byteflip_caught_by_deep_only(cfg, log):
    _frozen(cfg, log)
    target = cfg.paths.bags / "alpha-docs" / "data" / "report.pdf"
    original = target.read_bytes()
    _rewrite(target, b"X" + original[1:])  # same length

    shallow = verify_archive(cfg, check_timestamps=False)
    assert shallow.passed, "shallow verify cannot see same-size content changes (documented)"
    deep = verify_archive(cfg, deep=True, check_timestamps=False)
    assert not deep.passed
    bag = next(b for b in deep.bags if b.bag_id == "alpha-docs")
    assert "data/report.pdf" in bag.modified


def test_truncation_caught_shallow(cfg, log):
    _frozen(cfg, log)
    target = cfg.paths.bags / "alpha-docs" / "data" / "notes.txt"
    _rewrite(target, b"short")
    report = verify_archive(cfg, check_timestamps=False)
    assert not report.passed
    bag = next(b for b in report.bags if b.bag_id == "alpha-docs")
    assert not bag.oxum_ok


def test_stray_file_caught_shallow(cfg, log):
    _frozen(cfg, log)
    data_dir = cfg.paths.bags / "dupes" / "data"
    os.chmod(data_dir, 0o755)
    (data_dir / "stray.txt").write_bytes(b"planted")
    os.chmod(data_dir, 0o555)
    report = verify_archive(cfg, check_timestamps=False)
    assert not report.passed
    bag = next(b for b in report.bags if b.bag_id == "dupes")
    assert bag.unexpected == ["data/stray.txt"]


def test_missing_file_caught_shallow(cfg, log):
    _frozen(cfg, log)
    target = cfg.paths.bags / "dupes" / "data" / "copy-one.bin"
    os.chmod(target.parent, 0o755)
    target.unlink()
    os.chmod(target.parent, 0o555)
    report = verify_archive(cfg, check_timestamps=False)
    assert not report.passed
    bag = next(b for b in report.bags if b.bag_id == "dupes")
    assert bag.missing == ["data/copy-one.bin"]


def test_baginfo_edit_fails_tagmanifest(cfg, log):
    _frozen(cfg, log)
    target = cfg.paths.bags / "alpha-docs" / "bag-info.txt"
    text = target.read_text("utf-8").replace("Stuart", "Someone Else")
    _rewrite(target, text.encode("utf-8"))
    report = verify_archive(cfg, check_timestamps=False)
    bag = next(b for b in report.bags if b.bag_id == "alpha-docs")
    assert not bag.tags_ok
    assert not report.passed


def test_manifest_tamper_fails(cfg, log):
    _frozen(cfg, log)
    manifest = cfg.archive_root / "MASTER-MANIFEST.v1.json"
    data = manifest.read_bytes().replace(b"WH-EVIDENCE", b"XX-EVIDENCE")
    manifest.write_bytes(data)
    report = verify_archive(cfg, check_timestamps=False)
    assert not report.manifest_ok
    assert not report.passed


def test_supersedes_chain_tamper_fails(cfg, log):
    from evidence_archiver.manifest import manifest_path

    run_freeze(cfg, log, build_plans(cfg))
    run_freeze(cfg, log, build_plans(cfg))  # writes v2 superseding v1
    v1 = manifest_path(cfg.archive_root, 1)  # now archived under manifests/
    v1.write_bytes(v1.read_bytes() + b" ")
    report = verify_archive(cfg, check_timestamps=False)  # verifies latest (v2)
    assert not report.chain_ok
    assert not report.passed


def test_unknown_bag_id_is_a_problem(cfg, log):
    _frozen(cfg, log)
    report = verify_archive(cfg, bag_ids=["nonexistent"], check_timestamps=False)
    assert not report.passed
    assert any("unknown bag id" in p for p in report.problems)

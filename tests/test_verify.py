from __future__ import annotations

import os

import pytest

from conftest import make_vault
from evidence_archiver.add import add_item
from evidence_archiver.verify import render_report, verify_archive


@pytest.fixture
def vaulted(cfg, tmp_path):
    """A vault holding two folder items built from the hazard corpus."""
    vcfg, vlog = make_vault(tmp_path)
    add_item(vcfg, vlog, str(cfg.source / "Alpha Docs"))  # EVID-000001__alpha-docs
    add_item(vcfg, vlog, str(cfg.source / "Dupes"))       # EVID-000002__dupes
    return vcfg


def _rewrite(path, data: bytes) -> None:
    os.chmod(path.parent, 0o755)
    os.chmod(path, 0o644)
    path.write_bytes(data)
    os.chmod(path, 0o444)
    os.chmod(path.parent, 0o555)


def test_verify_pass_shallow_and_deep(vaulted):
    shallow = verify_archive(vaulted, check_timestamps=False)
    assert shallow.passed, render_report(shallow)
    deep = verify_archive(vaulted, deep=True, check_timestamps=False)
    assert deep.passed, render_report(deep)
    assert all(b.sha256_ok and b.sha512_ok for b in deep.bags)


def test_byteflip_caught_by_deep_only(vaulted):
    target = vaulted.paths.bags / "EVID-000001__alpha-docs" / "data" / "report.pdf"
    original = target.read_bytes()
    _rewrite(target, b"X" + original[1:])  # same length

    shallow = verify_archive(vaulted, check_timestamps=False)
    assert shallow.passed, "shallow verify cannot see same-size content changes (documented)"
    deep = verify_archive(vaulted, deep=True, check_timestamps=False)
    assert not deep.passed
    bag = next(b for b in deep.bags if b.bag_id == "EVID-000001__alpha-docs")
    assert "data/report.pdf" in bag.modified


def test_truncation_caught_shallow(vaulted):
    target = vaulted.paths.bags / "EVID-000001__alpha-docs" / "data" / "notes.txt"
    _rewrite(target, b"short")
    report = verify_archive(vaulted, check_timestamps=False)
    assert not report.passed
    bag = next(b for b in report.bags if b.bag_id == "EVID-000001__alpha-docs")
    assert not bag.oxum_ok


def test_stray_file_caught_shallow(vaulted):
    data_dir = vaulted.paths.bags / "EVID-000002__dupes" / "data"
    os.chmod(data_dir, 0o755)
    (data_dir / "stray.txt").write_bytes(b"planted")
    os.chmod(data_dir, 0o555)
    report = verify_archive(vaulted, check_timestamps=False)
    assert not report.passed
    bag = next(b for b in report.bags if b.bag_id == "EVID-000002__dupes")
    assert bag.unexpected == ["data/stray.txt"]


def test_missing_file_caught_shallow(vaulted):
    target = vaulted.paths.bags / "EVID-000002__dupes" / "data" / "copy-one.bin"
    os.chmod(target.parent, 0o755)
    target.unlink()
    os.chmod(target.parent, 0o555)
    report = verify_archive(vaulted, check_timestamps=False)
    assert not report.passed
    bag = next(b for b in report.bags if b.bag_id == "EVID-000002__dupes")
    assert bag.missing == ["data/copy-one.bin"]


def test_baginfo_edit_fails_tagmanifest(vaulted):
    target = vaulted.paths.bags / "EVID-000001__alpha-docs" / "bag-info.txt"
    text = target.read_text("utf-8").replace("Stuart", "Someone Else")
    _rewrite(target, text.encode("utf-8"))
    report = verify_archive(vaulted, check_timestamps=False)
    bag = next(b for b in report.bags if b.bag_id == "EVID-000001__alpha-docs")
    assert not bag.tags_ok
    assert not report.passed


def test_latest_manifest_tamper_fails(vaulted):
    manifest = vaulted.archive_root / "MASTER-MANIFEST.v2.json"
    manifest.write_bytes(manifest.read_bytes().replace(b"EARCH-TEST", b"XXRCH-TEST"))
    report = verify_archive(vaulted, check_timestamps=False)
    assert not report.manifest_ok
    assert not report.passed


def test_supersedes_chain_tamper_fails(vaulted):
    from evidence_archiver.manifest import manifest_path

    v1 = manifest_path(vaulted.archive_root, 1)  # archived under manifests/
    assert v1.parent.name == "manifests"
    v1.write_bytes(v1.read_bytes() + b" ")
    report = verify_archive(vaulted, check_timestamps=False)  # verifies latest (v2)
    assert not report.chain_ok
    assert not report.passed


def test_unknown_bag_id_is_a_problem(vaulted):
    report = verify_archive(vaulted, bag_ids=["nonexistent"], check_timestamps=False)
    assert not report.passed
    assert any("unknown bag id" in p for p in report.problems)

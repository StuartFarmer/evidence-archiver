from __future__ import annotations

import shutil

import bagit as loc_bagit
import pytest

from conftest import make_vault
from evidence_archiver.add import add_item
from evidence_archiver.bagging import (
    decode_manifest_path,
    encode_manifest_path,
    parse_manifest_text,
    parse_oxum,
)
from evidence_archiver.hashing import hash_file


def test_percent_encoding_roundtrip():
    for name in ("plain.txt", "100% legit.txt", "line\nbreak", "cr\rname"):
        assert decode_manifest_path(encode_manifest_path(name)) == name
    # bagit.py-compatible: only CR/LF are encoded; literal % passes through
    assert encode_manifest_path("a%b\nc\rd") == "a%b%0Ac%0Dd"


def test_ambiguous_literal_pct_sequences_rejected(cfg):
    from evidence_archiver.inventory import AmbiguousNameError, walk_tree

    bad = cfg.source / "Bad: Names (17)" / "literal-%0A-name.txt"
    bad.write_bytes(b"x")
    with pytest.raises(AmbiguousNameError):
        walk_tree(cfg.source / "Bad: Names (17)")
    bad.unlink()


def test_parse_oxum():
    assert parse_oxum("12345.67") == (12345, 67)
    with pytest.raises(ValueError):
        parse_oxum("nope")


def test_our_items_validate_under_loc_bagit(cfg, tmp_path):
    vcfg, vlog = make_vault(tmp_path)
    for name in ("Alpha Docs", "Bad: Names (17)", "Dupes"):
        add_item(vcfg, vlog, str(cfg.source / name))
    items = sorted(p for p in vcfg.paths.bags.iterdir() if p.is_dir())
    assert len(items) == 3
    for item in items:
        loc_bagit.Bag(str(item)).validate()  # raises on any digest/oxum/structure problem


def test_loc_bagit_manifests_parse_with_our_reader(cfg, tmp_path):
    workdir = tmp_path / "loc-bag"
    shutil.copytree(cfg.source / "Alpha Docs", workdir)
    loc_bagit.make_bag(str(workdir), checksums=["sha256"])
    parsed = parse_manifest_text((workdir / "manifest-sha256.txt").read_text("utf-8"))
    assert parsed, "LoC manifest parsed to empty"
    for relpath, digest in parsed.items():
        assert hash_file(workdir / relpath).sha256 == digest

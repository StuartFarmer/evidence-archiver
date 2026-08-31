from __future__ import annotations

import os

import pytest

from evidence_archiver.inventory import (
    LOOSE_FILES_ID,
    SymlinkFoundError,
    plan_collections,
    slugify,
    walk_tree,
)


def test_slugify_conventions():
    assert slugify("AIP_Portfolio") == "aip-portfolio"
    assert slugify("LinkedIn Messages w: William") == "linkedin-messages-w-william"
    assert slugify("WhatsApp Chat - William Huston 威廉 赫斯顿") == (
        "whatsapp-chat-william-huston"
    )
    assert slugify("Google Takeout - stuart@lamden.io Gmail") == (
        "google-takeout-stuart-lamden-io-gmail"
    )
    assert slugify("威廉") == "collection"


def test_walk_excludes_and_sorts(cfg):
    walk = walk_tree(cfg.source / "Alpha Docs")
    rels = [e.relpath for e in walk.entries]
    assert rels == sorted(rels, key=os.fsencode)
    assert ".DS_Store" not in rels
    assert walk.excluded == (".DS_Store", "sub dir/.DS_Store")
    assert "sub dir/deep file.txt" in rels


def test_walk_handles_hazard_names(cfg):
    walk = walk_tree(cfg.source / "Bad: Names (17)")
    rels = {e.relpath for e in walk.entries}
    assert "100% legit.txt" in rels
    assert "with:colon.txt" in rels
    assert "file..pdf" in rels
    assert "a.zip.zip" in rels
    assert "a.zip/member.txt" in rels
    cjk = next(e for e in walk.entries if e.relpath == "威廉.txt")
    assert "non-ascii" in cjk.flags


def test_symlink_is_hard_error(cfg):
    (cfg.source / "Alpha Docs" / "link").symlink_to(cfg.source / "Alpha Docs" / "notes.txt")
    with pytest.raises(SymlinkFoundError):
        walk_tree(cfg.source / "Alpha Docs")


def test_plan_collections(cfg):
    plans = plan_collections(cfg.source)
    by_id = {p.bag_id: p for p in plans}
    assert set(by_id) == {"alpha-docs", "bad-names-17", "dupes", LOOSE_FILES_ID}
    assert by_id["bad-names-17"].source_dirname == "Bad: Names (17)"
    loose = by_id[LOOSE_FILES_ID]
    assert [e.relpath for e in loose.walk.entries] == ["loose-root-file.pdf"]


def test_plan_collections_filter(cfg):
    plans = plan_collections(cfg.source, only={"Alpha Docs"})
    assert [p.bag_id for p in plans] == ["alpha-docs"]
    plans = plan_collections(cfg.source, only={"dupes"})
    assert [p.bag_id for p in plans] == ["dupes"]

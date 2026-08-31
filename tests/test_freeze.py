from __future__ import annotations

import filecmp
import json
import os
from pathlib import Path

import pytest

from conftest import build_hazard_corpus, make_config, make_writable
from evidence_archiver.freeze import StagingConflictError, build_plans, run_freeze
from evidence_archiver.log import CollectionLog, read_events
from evidence_archiver.manifest import load_manifest


def test_freeze_end_to_end(cfg, log):
    plans = build_plans(cfg)
    outcome = run_freeze(cfg, log, plans)
    assert outcome.manifest_version == 1
    assert sorted(outcome.frozen_bag_ids) == ["alpha-docs", "bad-names-17", "dupes", "loose-files"]

    manifest, _ = load_manifest(cfg.archive_root, 1)
    assert manifest.totals.bags == 4
    assert manifest.exclusions.excluded_count == 3  # two in Alpha Docs, one at root... see below

    bag = cfg.paths.bags / "alpha-docs"
    assert (bag / "data" / "sub dir" / "deep file.txt").exists()
    assert not (bag / "data" / ".DS_Store").exists()
    # sealed read-only
    assert not os.access(bag / "data" / "report.pdf", os.W_OK)
    assert (cfg.paths.logs_journal / "alpha-docs.jsonl").exists()
    assert not list(cfg.paths.staging.iterdir())


def test_exclusion_count_covers_all_ds_store(cfg, log):
    outcome = run_freeze(cfg, log, build_plans(cfg))
    manifest, _ = load_manifest(cfg.archive_root, outcome.manifest_version)
    # Alpha Docs has 2; the root .DS_Store is seen by the loose-files (top-level) walk.
    assert manifest.exclusions.excluded_count == 3
    events = read_events(cfg.paths.collection_log)
    excl = [e for e in events if e.event == "exclusions_recorded"]
    recorded = sorted(p for e in excl for p in e.details["paths"])
    assert recorded == [".DS_Store", ".DS_Store", "sub dir/.DS_Store"]


def test_duplicates_recorded_not_deduped(cfg, log):
    run_freeze(cfg, log, build_plans(cfg))
    dupes = json.loads((cfg.paths.logs / "duplicates.v1.json").read_text())
    groups = list(dupes.values())
    assert ["dupes/data/copy-one.bin", "dupes/data/copy-two.bin"] in groups
    assert (cfg.paths.bags / "dupes" / "data" / "copy-one.bin").exists()
    assert (cfg.paths.bags / "dupes" / "data" / "copy-two.bin").exists()


def _tree_bytes(root: Path) -> dict[str, bytes]:
    out = {}
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            p = Path(dirpath) / name
            out[str(p.relative_to(root))] = p.read_bytes()
    return out


def test_determinism_byte_for_byte(tmp_path):
    # Same source frozen into two different destinations must be byte-identical.
    cfg_a = make_config(tmp_path)
    build_hazard_corpus(cfg_a.source)
    cfg_b = make_config(tmp_path)
    cfg_b.archive_root = tmp_path / "archive2"

    for c in (cfg_a, cfg_b):
        c.paths.ensure()
        log = CollectionLog(c.paths.collection_log, c.actor, "run", c.clock)
        run_freeze(c, log, build_plans(c))

    a = _tree_bytes(cfg_a.paths.bags)
    b = _tree_bytes(cfg_b.paths.bags)
    assert a.keys() == b.keys()
    for rel in a:
        assert a[rel] == b[rel], f"nondeterministic output: {rel}"
    assert (cfg_a.archive_root / "MASTER-MANIFEST.v1.json").read_bytes() == (
        cfg_b.archive_root / "MASTER-MANIFEST.v1.json"
    ).read_bytes()
    make_writable(cfg_a.archive_root)
    make_writable(cfg_b.archive_root)


def test_second_freeze_skips_sealed_bags_and_versions_manifest(cfg, log):
    run_freeze(cfg, log, build_plans(cfg))
    outcome2 = run_freeze(cfg, log, build_plans(cfg))
    assert outcome2.frozen_bag_ids == []
    assert outcome2.manifest_version == 2
    manifest2, _ = load_manifest(cfg.archive_root, 2)
    assert manifest2.supersedes is not None
    assert manifest2.supersedes.file == "MASTER-MANIFEST.v1.json"


def test_staging_conflict_requires_resume(cfg, log):
    (cfg.paths.staging).mkdir(parents=True, exist_ok=True)
    (cfg.paths.staging / "alpha-docs").mkdir()
    with pytest.raises(StagingConflictError):
        run_freeze(cfg, log, build_plans(cfg))

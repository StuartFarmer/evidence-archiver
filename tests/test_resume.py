from __future__ import annotations

import os
from pathlib import Path

import pytest

from conftest import build_hazard_corpus, make_config, make_writable
from evidence_archiver import freeze as freeze_mod
from evidence_archiver.freeze import build_plans, run_freeze
from evidence_archiver.hashing import copy_and_hash
from evidence_archiver.log import CollectionLog


class _Bomb(RuntimeError):
    pass


def test_resume_after_midbag_crash(tmp_path, monkeypatch):
    cfg = make_config(tmp_path)
    build_hazard_corpus(cfg.source)
    for dirpath, _d, files in os.walk(cfg.source):
        for name in files:
            os.utime(Path(dirpath) / name, (1700000000, 1700000000))
    cfg.paths.ensure()
    log = CollectionLog(cfg.paths.collection_log, cfg.actor, "run", cfg.clock)

    calls = {"n": 0}

    def exploding_copy(source, dest, chunk_size, on_chunk=None):
        calls["n"] += 1
        if calls["n"] == 4:
            raise _Bomb("simulated crash")
        return copy_and_hash(source, dest, chunk_size, on_chunk)

    monkeypatch.setattr(freeze_mod, "copy_and_hash", exploding_copy)
    with pytest.raises(_Bomb):
        run_freeze(cfg, log, build_plans(cfg))
    assert list(cfg.paths.staging.iterdir()), "expected an interrupted bag in staging"

    # Resume with a counting (non-exploding) copy: completed files are not recopied.
    resumed = {"n": 0}

    def counting_copy(source, dest, chunk_size, on_chunk=None):
        resumed["n"] += 1
        return copy_and_hash(source, dest, chunk_size, on_chunk)

    monkeypatch.setattr(freeze_mod, "copy_and_hash", counting_copy)
    outcome = run_freeze(cfg, log, build_plans(cfg), resume=True)
    assert outcome.manifest_version == 1

    # Reference: an uninterrupted freeze of the same source is byte-identical.
    ref = make_config(tmp_path)
    ref.archive_root = tmp_path / "ref-archive"
    ref.paths.ensure()
    monkeypatch.setattr(freeze_mod, "copy_and_hash", copy_and_hash)
    run_freeze(ref, CollectionLog(ref.paths.collection_log, ref.actor, "run", ref.clock),
               build_plans(ref))

    total_files = sum(
        len(p.walk.entries) for p in build_plans(ref)
    )
    assert calls["n"] - 1 + resumed["n"] == total_files, "a completed file was recopied"

    for dirpath, _dirs, files in os.walk(ref.paths.bags):
        for name in files:
            ref_file = Path(dirpath) / name
            rel = ref_file.relative_to(ref.paths.bags)
            assert (cfg.paths.bags / rel).read_bytes() == ref_file.read_bytes(), rel

    make_writable(cfg.archive_root)
    make_writable(ref.archive_root)


def test_resume_removes_inflight_orphans(tmp_path):
    cfg = make_config(tmp_path)
    build_hazard_corpus(cfg.source)
    cfg.paths.ensure()
    staging_bag = cfg.paths.staging / "alpha-docs"
    (staging_bag / "data").mkdir(parents=True)
    orphan = staging_bag / "data" / "report.pdf.__inflight"
    orphan.write_bytes(b"partial")
    log = CollectionLog(cfg.paths.collection_log, cfg.actor, "run", cfg.clock)
    run_freeze(cfg, log, build_plans(cfg), resume=True)
    bag = cfg.paths.bags / "alpha-docs"
    assert not list(bag.rglob("*.__inflight"))
    assert (bag / "data" / "report.pdf").exists()

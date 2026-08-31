from __future__ import annotations

import http.server
import json
import os
import threading
from pathlib import Path

import pytest

from conftest import FIXED_CLOCK, make_writable
from evidence_archiver import capture_youtube as cyt
from evidence_archiver.add import DuplicateContentError, add_item, infer_kind
from evidence_archiver.earch_cli import main as earch_main
from evidence_archiver.log import CollectionLog
from evidence_archiver.manifest import load_manifest
from evidence_archiver.vault import find_vault, init_vault, make_run_config, NotAVaultError
from evidence_archiver.verify import render_report, verify_archive


@pytest.fixture
def vault(tmp_path):
    root = init_vault(tmp_path / "vault", archive_id="EARCH-TEST")
    cfg = make_run_config(root, clock=FIXED_CLOCK)
    log = CollectionLog(cfg.paths.collection_log, cfg.actor, "test", cfg.clock)
    yield cfg, log
    make_writable(root)


@pytest.fixture
def sources(tmp_path):
    src = tmp_path / "originals"
    (src / "sub").mkdir(parents=True)
    (src / "contract.pdf").write_bytes(b"pdf-contract-bytes" * 50)
    (src / "sub" / "email.eml").write_bytes(b"raw email\n")
    (src / "sub" / ".DS_Store").write_bytes(b"junk")
    return src


def test_init_and_discovery(tmp_path):
    root = init_vault(tmp_path / "v", archive_id="EARCH-X")
    assert (root / ".earch" / "config.json").exists()
    assert (root / "README.txt").exists()
    assert find_vault(root / "items") == root
    with pytest.raises(RuntimeError):
        init_vault(root / "nested")
    with pytest.raises(NotAVaultError):
        find_vault(tmp_path / "elsewhere")


def test_infer_kind(tmp_path):
    f = tmp_path / "x.txt"
    f.write_bytes(b"x")
    assert infer_kind(str(f)) == "file"
    assert infer_kind(str(tmp_path)) == "folder"
    assert infer_kind("https://example.com/a") == "url"
    assert infer_kind("https://www.youtube.com/watch?v=abc") == "youtube"
    assert infer_kind("https://youtu.be/abc") == "youtube"


def test_add_file_seals_and_versions(vault, sources):
    cfg, log = vault
    result = add_item(cfg, log, str(sources / "contract.pdf"))
    assert result.item_id == "EVID-000001"
    assert result.dirname == "EVID-000001__contract"
    assert result.manifest_version == 1

    item = cfg.paths.bags / result.dirname
    assert (item / "data" / "contract.pdf").exists()
    assert not os.access(item / "data" / "contract.pdf", os.W_OK)
    assert (cfg.paths.logs_journal / f"{result.dirname}.jsonl").exists()

    result2 = add_item(cfg, log, str(sources / "sub" / "email.eml"))
    assert result2.item_id == "EVID-000002"
    assert result2.manifest_version == 2
    manifest, _ = load_manifest(cfg.archive_root, 2)
    assert manifest.supersedes.file == "MASTER-MANIFEST.v1.json"
    assert [b.bag_id for b in manifest.bags] == [result.dirname, result2.dirname]

    # Root stays tidy: only the latest manifest pair remains there.
    root_manifests = sorted(p.name for p in cfg.archive_root.glob("MASTER-MANIFEST*"))
    assert root_manifests == ["MASTER-MANIFEST.v2.json", "MASTER-MANIFEST.v2.sha256"]
    assert sorted(p.name for p in (cfg.archive_root / "manifests").iterdir()) == [
        "MASTER-MANIFEST.v1.json",
        "MASTER-MANIFEST.v1.sha256",
    ]
    # Historical versions remain verifiable from their archived location.
    old = verify_archive(cfg, manifest_version=1, check_timestamps=False)
    assert old.passed, render_report(old)

    report = verify_archive(cfg, deep=True, check_timestamps=False)
    assert report.passed, render_report(report)


def test_duplicate_file_refused_then_allowed(vault, sources):
    cfg, log = vault
    add_item(cfg, log, str(sources / "contract.pdf"))
    copy = sources / "contract-copy.pdf"
    copy.write_bytes((sources / "contract.pdf").read_bytes())
    with pytest.raises(DuplicateContentError):
        add_item(cfg, log, str(copy))
    result = add_item(cfg, log, str(copy), allow_duplicate=True)
    assert "duplicate of EVID-000001__contract/data/contract.pdf" in result.duplicate_note


def test_add_folder_excludes_and_inventories(vault, sources):
    cfg, log = vault
    result = add_item(cfg, log, str(sources), slug="originals")
    assert result.dirname == "EVID-000001__originals"
    item = cfg.paths.bags / result.dirname
    assert (item / "data" / "sub" / "email.eml").exists()
    assert not (item / "data" / "sub" / ".DS_Store").exists()
    assert (cfg.paths.logs_inventory / f"{result.dirname}.jsonl").exists()
    report = verify_archive(cfg, deep=True, check_timestamps=False)
    assert report.passed, render_report(report)


def test_add_url_local_server(vault):
    cfg, log = vault
    body = b"<html><body>hello evidence</body></html>"

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/page"
        result = add_item(cfg, log, url, use_spn=False, use_wget=False)
        item = cfg.paths.bags / result.dirname
        assert result.kind == "url"
        assert (item / "data" / "raw" / "response.body").read_bytes() == body
        assert (item / "data" / "capture.json").exists()
        assert not list(cfg.inbox.iterdir()) if cfg.inbox.exists() else True
        report = verify_archive(cfg, deep=True, check_timestamps=False)
        assert report.passed, render_report(report)
    finally:
        server.shutdown()


@pytest.mark.skipif(__import__("shutil").which("wget") is None, reason="wget not installed")
def test_add_url_crawl_follows_links_and_writes_warc(vault):
    cfg, log = vault
    pages = {
        "/": b'<html><a href="/page2.html">two</a><link rel="stylesheet" href="/style.css"></html>',
        "/page2.html": b"<html>second page</html>",
        "/style.css": b"body{}",
    }

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = pages.get(self.path)
            if body is None:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            ctype = "text/html" if self.path != "/style.css" else "text/css"
            self.send_header("Content-Type", ctype)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/"
        result = add_item(cfg, log, url, use_spn=False, crawl=True, depth=3)
        data = cfg.paths.bags / result.dirname / "data"
        mirrored = {p.name for p in (data / "wget").rglob("*") if p.is_file()}
        assert "page2.html" in mirrored, mirrored
        assert "style.css" in mirrored, mirrored
        assert "crawl.warc.gz" in mirrored, mirrored
        report = verify_archive(cfg, deep=True, check_timestamps=False)
        assert report.passed, render_report(report)
    finally:
        server.shutdown()


def test_add_youtube_fake(vault, fake_ytdlp, monkeypatch):
    cfg, log = vault
    monkeypatch.setattr(cyt, "_find_ytdlp", lambda: str(fake_ytdlp))
    result = add_item(cfg, log, "https://www.youtube.com/watch?v=abc123", use_spn=False)
    assert result.kind == "youtube"
    assert result.dirname == "EVID-000001__test-video"
    item = cfg.paths.bags / result.dirname
    assert (item / "data" / "video" / "Test Video [abc123].mp4").exists()
    report = verify_archive(cfg, deep=True, check_timestamps=False)
    assert report.passed, render_report(report)


def test_add_determinism_across_destinations(tmp_path, sources):
    """Same source, same clock, two different vault locations → byte-identical items."""
    import filecmp
    from conftest import make_vault

    cfg_a, log_a = make_vault(tmp_path, "vault-a")
    cfg_b, log_b = make_vault(tmp_path, "vault-b")
    add_item(cfg_a, log_a, str(sources), slug="originals")
    add_item(cfg_b, log_b, str(sources), slug="originals")

    item_a = cfg_a.paths.bags / "EVID-000001__originals"
    item_b = cfg_b.paths.bags / "EVID-000001__originals"
    for path_a in sorted(p for p in item_a.rglob("*") if p.is_file()):
        rel = path_a.relative_to(item_a)
        assert filecmp.cmp(path_a, item_b / rel, shallow=False), f"nondeterministic: {rel}"


def test_tamper_detected(vault, sources):
    cfg, log = vault
    result = add_item(cfg, log, str(sources / "contract.pdf"))
    target = cfg.paths.bags / result.dirname / "data" / "contract.pdf"
    os.chmod(target.parent, 0o755)
    os.chmod(target, 0o644)
    data = bytearray(target.read_bytes())
    data[0] ^= 0xFF
    target.write_bytes(bytes(data))
    report = verify_archive(cfg, deep=True, check_timestamps=False)
    assert not report.passed


def test_drift_on_original(vault, sources):
    from evidence_archiver.drift import check_drift

    cfg, log = vault
    result = add_item(cfg, log, str(sources / "contract.pdf"))
    assert all(d.clean for d in check_drift(cfg))
    (sources / "contract.pdf").write_bytes(b"original was edited after vaulting")
    drifted = {d.bag_id: d for d in check_drift(cfg)}
    assert drifted[result.dirname].modified == ["contract.pdf"]


def test_rm_trashes_rechains_and_frees_dedupe(vault, sources):
    from evidence_archiver.log import read_events
    from evidence_archiver.remove import ItemNotFoundError, remove_item

    cfg, log = vault
    r1 = add_item(cfg, log, str(sources / "contract.pdf"))
    r2 = add_item(cfg, log, str(sources / "sub" / "email.eml"))
    assert r2.manifest_version == 2

    result = remove_item(cfg, log, "EVID-000001", reason="added by mistake")
    assert result.manifest_version == 3
    assert not (cfg.paths.bags / r1.dirname).exists()
    assert result.trashed_to and Path(result.trashed_to).is_dir()

    manifest3, _ = load_manifest(cfg.archive_root, 3)
    assert [b.bag_id for b in manifest3.bags] == [r2.dirname]
    latest = verify_archive(cfg, deep=True, check_timestamps=False)
    assert latest.passed, render_report(latest)
    # Honest history: the old manifest version still names the removed item.
    old = verify_archive(cfg, manifest_version=2, check_timestamps=False)
    assert not old.passed

    events = read_events(cfg.paths.collection_log)
    removal = next(e for e in events if e.event == "item_removed")
    assert removal.details["reason"] == "added by mistake"
    assert removal.details["trashed_to"] == result.trashed_to

    # Dedupe index rebuilt: the same content can be added again.
    r3 = add_item(cfg, log, str(sources / "contract.pdf"))
    assert r3.item_id == "EVID-000003"
    assert r3.manifest_version == 4

    with pytest.raises(ItemNotFoundError):
        remove_item(cfg, log, "EVID-000099", reason="nope")


def test_rm_purge_deletes_outright(vault, sources):
    from evidence_archiver.remove import remove_item

    cfg, log = vault
    r1 = add_item(cfg, log, str(sources / "contract.pdf"))
    result = remove_item(cfg, log, str(cfg.paths.bags / r1.dirname), reason="test purge", purge=True)
    assert result.purged and result.trashed_to is None
    assert not (cfg.paths.bags / r1.dirname).exists()
    assert not (cfg.paths.earch_dir / "trash").exists() or not any(
        (cfg.paths.earch_dir / "trash").iterdir()
    )
    with pytest.raises(ValueError):
        remove_item(cfg, log, r1.dirname, reason="   ")


def test_earch_cli_e2e(tmp_path, sources, monkeypatch, capsys):
    workdir = tmp_path / "cli-vault"
    workdir.mkdir()
    monkeypatch.chdir(workdir)
    try:
        assert earch_main(["init", "--id", "EARCH-CLI"]) == 0
        assert earch_main(["add", str(sources / "contract.pdf")]) == 0
        assert earch_main(["add", str(sources / "contract.pdf")]) == 1  # duplicate refused
        assert earch_main(["verify", "--deep"]) == 0
        assert earch_main(["add", str(sources / "sub" / "email.eml")]) == 0
        assert earch_main(["rm", "EVID-000002", "--reason", "cli test", "--yes"]) == 0
        assert earch_main(["rm", "EVID-000002", "--reason", "gone", "--yes"]) == 1
        assert earch_main(["verify", "--deep"]) == 0
        assert earch_main(["list"]) == 0
        assert earch_main(["status"]) == 0
        assert earch_main(["log", "--note", "cli e2e"]) == 0
        out = capsys.readouterr().out
        assert "EVID-000001__contract" in out
    finally:
        make_writable(workdir)

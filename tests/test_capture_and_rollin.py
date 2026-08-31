from __future__ import annotations

import http.server
import json
import shutil
import threading

import pytest

from evidence_archiver import capture_web, capture_youtube as cyt, spn as spn_mod
from evidence_archiver.capture import load_capture_record
from evidence_archiver.freeze import build_plans, run_freeze
from evidence_archiver.manifest import load_manifest
from evidence_archiver.verify import render_report, verify_archive

HTML = b"<html><head><title>t</title></head><body>evidence page</body></html>"


@pytest.fixture
def http_url():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(HTML)))
            self.end_headers()
            self.wfile.write(HTML)

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}/page"
    server.shutdown()


def test_capture_url_records_everything(cfg, log, http_url):
    capture_id, record = capture_web.capture_url(
        cfg, log, http_url, use_wget=False, use_spn=False, notes="test note"
    )
    item = cfg.inbox / capture_id
    assert (item / "raw" / "response.body").read_bytes() == HTML
    headers = (item / "raw" / "response.headers.txt").read_text()
    assert headers.startswith("HTTP 200")
    assert "Content-Type: text/html" in headers
    assert record.http_status == 200
    assert record.body_sha256 == __import__("hashlib").sha256(HTML).hexdigest()
    assert (item / "manifest.sha256").exists()
    reloaded = load_capture_record(item)
    assert reloaded.source_url == http_url
    assert reloaded.notes == "test note"
    rels = {f.relpath for f in reloaded.files}
    assert "raw/response.body" in rels
    assert "capture.json" not in rels


def test_capture_url_spn_receipt_convention_and_secrecy(cfg, log, http_url, monkeypatch):
    cfg.env_file.write_text("IA_ACCESS_KEY=testaccess\nIA_SECRET_KEY=supersecretvalue\n")
    monkeypatch.setattr(
        spn_mod, "submit", lambda url, a, s: {"url": url, "job_id": "spn2-fake123"}
    )
    capture_id, record = capture_web.capture_url(cfg, log, http_url, use_wget=False)
    receipt = record.archive_urls["wayback"][http_url]
    assert receipt["status"] == "PENDING"
    assert receipt["detail"] == "job_id=spn2-fake123"
    assert receipt["verified"] is False

    # The secret must never land in any written file (inbox or logs).
    for root in (cfg.inbox, cfg.paths.logs):
        for p in root.rglob("*"):
            if p.is_file():
                assert b"supersecretvalue" not in p.read_bytes(), p


def test_capture_youtube_with_fake_ytdlp(cfg, log, fake_ytdlp, monkeypatch):
    monkeypatch.setattr(cyt, "_find_ytdlp", lambda: str(fake_ytdlp))
    capture_id, record = cyt.capture_youtube(
        cfg, log, "https://www.youtube.com/watch?v=abc123", use_spn=False
    )
    item = cfg.inbox / capture_id
    assert (item / "video" / "Test Video [abc123].mp4").exists()
    assert (item / "video" / "Test Video [abc123].info.json").exists()
    assert record.video["video_id"] == "abc123"
    assert record.tool_versions["yt_dlp"] == "2026.08.01-fake"
    assert len(record.commands) == 2
    assert record.commands[1][-1] == "https://www.youtube.com/watch?v=abc123"


def test_roll_in_creates_versioned_manifest_chain(cfg, log, http_url):
    from evidence_archiver.manifest import manifest_path

    run_freeze(cfg, log, build_plans(cfg))
    v1_bytes = (cfg.archive_root / "MASTER-MANIFEST.v1.json").read_bytes()

    capture_id, _ = capture_web.capture_url(
        cfg, log, http_url, use_wget=False, use_spn=False
    )
    outcome = run_freeze(cfg, log, build_plans(cfg, captures_only=True), )
    assert outcome.manifest_version == 2
    assert outcome.rolled_capture_ids == [capture_id]
    assert (cfg.inbox / capture_id / ".rolled").exists()

    captures_bag = next(b for b in outcome.bag_records if b.bag_id.startswith("captures-"))
    bag_dir = cfg.paths.bags / captures_bag.bag_id
    assert (bag_dir / "data" / capture_id / "raw" / "response.body").exists()
    assert (bag_dir / "data" / capture_id / "capture.json").exists()

    manifest2, _ = load_manifest(cfg.archive_root, 2)
    assert manifest2.supersedes.file == "MASTER-MANIFEST.v1.json"
    # v1 was tucked into manifests/ untouched; only the latest stays at root.
    assert manifest_path(cfg.archive_root, 1).read_bytes() == v1_bytes
    assert manifest_path(cfg.archive_root, 1).parent.name == "manifests"
    assert not (cfg.archive_root / "MASTER-MANIFEST.v1.json").exists()

    report = verify_archive(cfg, deep=True, check_timestamps=False)
    assert report.passed, render_report(report)

    # Nothing left to roll: captures-only now fails fast.
    with pytest.raises(RuntimeError):
        build_plans(cfg, captures_only=True)


def test_spn_update_receipt():
    receipt = spn_mod.receipt_from_submit("2026-08-31T12:00:00Z", {"job_id": "spn2-x"})
    updated = spn_mod.update_receipt(
        receipt,
        {"status": "success", "timestamp": "20260831120500", "original_url": "http://e.com/"},
    )
    assert updated["status"] == "ARCHIVED"
    assert updated["snapshot"] == "https://web.archive.org/web/20260831120500/http://e.com/"
    assert updated["verified"] is True
    assert spn_mod.extract_job_id(receipt) == "spn2-x"

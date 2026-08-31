"""RFC 3161 trusted timestamps: openssl ts -query → HTTP POST → openssl ts -verify."""

from __future__ import annotations

import re
import subprocess
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .config import USER_AGENT, RunConfig, TsaService, iso_utc
from .hashing import hash_file
from .ioutil import write_new_bytes, write_new_text
from .models import canonical_json

_GEN_TIME_RE = re.compile(r"Time stamp: (.+)")
_SERIAL_RE = re.compile(r"Serial number: (.+)")


class AlreadyTimestampedError(RuntimeError):
    pass


@dataclass
class TsaOutcome:
    tsa_id: str
    ok: bool
    url: str
    detail: str
    gen_time: Optional[str] = None
    serial: Optional[str] = None
    tsr_sha256: Optional[str] = None


def _run_openssl(openssl: str, args: list[str], timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run([openssl, *args], capture_output=True, text=True, timeout=timeout)


def ensure_tsa_certs(cfg: RunConfig, tsa: TsaService) -> Path:
    """Fetch and pin the TSA's CA chain once; record provenance beside it."""
    cert_dir = cfg.paths.tsa_certs / tsa.tsa_id
    chain = cert_dir / "chain.pem"
    if chain.exists():
        return chain
    cert_dir.mkdir(parents=True, exist_ok=True)
    pems: list[bytes] = []
    provenance: list[str] = [f"fetched_at: {iso_utc(cfg.clock())}"]
    for url in tsa.ca_urls:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = resp.read()
        if b"BEGIN CERTIFICATE" not in data:
            raise RuntimeError(f"{url} did not return a PEM certificate")
        if not data.endswith(b"\n"):
            data += b"\n"
        pems.append(data)
        import hashlib

        provenance.append(f"{url}  sha256={hashlib.sha256(data).hexdigest()}")
    write_new_bytes(chain, b"".join(pems))
    write_new_text(cert_dir / "PROVENANCE.txt", "\n".join(provenance) + "\n")
    return chain


def parse_token_text(openssl: str, tsr: Path) -> tuple[Optional[str], Optional[str]]:
    proc = _run_openssl(openssl, ["ts", "-reply", "-in", str(tsr), "-text"])
    text = proc.stdout + proc.stderr
    gen = _GEN_TIME_RE.search(text)
    serial = _SERIAL_RE.search(text)
    return (gen.group(1).strip() if gen else None, serial.group(1).strip() if serial else None)


def verify_token(openssl: str, data_file: Path, tsr: Path, ca_chain: Path) -> tuple[bool, str]:
    """Verify the token binds to `data_file`'s bytes and chains to the pinned CAs."""
    proc = _run_openssl(
        openssl,
        [
            "ts",
            "-verify",
            "-data",
            str(data_file),
            "-in",
            str(tsr),
            "-CAfile",
            str(ca_chain),
        ],
    )
    ok = proc.returncode == 0 and "Verification: OK" in (proc.stdout + proc.stderr)
    if ok:
        gen_time, serial = parse_token_text(openssl, tsr)
        detail = f"signed {gen_time or 'time unknown'}"
        if serial:
            detail += f"  serial {serial}"
        return True, detail
    text = (proc.stderr or proc.stdout or "").strip()
    return False, text.splitlines()[-1] if text else "verification failed"


def request_timestamp(
    cfg: RunConfig,
    manifest_path: Path,
    version: int,
    tsa: TsaService,
) -> TsaOutcome:
    paths = cfg.paths
    stem = f"master-manifest.v{version}.{tsa.tsa_id}"
    tsq = paths.ts_rfc3161 / f"{stem}.tsq"
    tsr = paths.ts_rfc3161 / f"{stem}.tsr"
    if tsr.exists():
        raise AlreadyTimestampedError(f"{tsr.name} already exists; refusing to overwrite")

    tsq_tmp = tsq.with_name(tsq.name + ".__tmp")
    proc = _run_openssl(
        cfg.openssl,
        [
            "ts",
            "-query",
            "-data",
            str(manifest_path),
            "-sha512",
            "-cert",
            "-out",
            str(tsq_tmp),
        ],
    )
    if proc.returncode != 0:
        return TsaOutcome(tsa.tsa_id, False, tsa.url, f"tsq build failed: {proc.stderr.strip()}")
    import os

    os.replace(tsq_tmp, tsq)

    req = urllib.request.Request(
        tsa.url,
        data=tsq.read_bytes(),
        headers={
            "Content-Type": "application/timestamp-query",
            "Accept": "application/timestamp-reply",
            "User-Agent": USER_AGENT,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read()
    except OSError as exc:
        return TsaOutcome(tsa.tsa_id, False, tsa.url, f"POST failed: {exc}")

    write_new_bytes(tsr, body)
    try:
        chain = ensure_tsa_certs(cfg, tsa)
    except (OSError, RuntimeError) as exc:
        return TsaOutcome(
            tsa.tsa_id, False, tsa.url, f"token stored but CA chain fetch failed: {exc}",
            tsr_sha256=hash_file(tsr).sha256,
        )
    ok, detail = verify_token(cfg.openssl, manifest_path, tsr, chain)
    gen_time, serial = parse_token_text(cfg.openssl, tsr)
    return TsaOutcome(
        tsa.tsa_id,
        ok,
        tsa.url,
        detail,
        gen_time=gen_time,
        serial=serial,
        tsr_sha256=hash_file(tsr).sha256,
    )


def write_acquisition_record(cfg: RunConfig, version: int, outcomes: list[TsaOutcome]) -> Path:
    ts = iso_utc(cfg.clock()).replace(":", "")
    path = cfg.paths.ts_rfc3161 / f"acquisition.v{version}.{ts}.json"
    payload = [
        {
            "tsa_id": o.tsa_id,
            "ok": o.ok,
            "url": o.url,
            "detail": o.detail,
            "gen_time": o.gen_time,
            "serial": o.serial,
            "tsr_sha256": o.tsr_sha256,
        }
        for o in outcomes
    ]
    write_new_text(path, canonical_json(payload))
    return path

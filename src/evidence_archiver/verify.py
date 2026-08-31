"""Shallow/deep archive verification: structure, digests, manifest chain, timestamp proofs."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .bagging import BAGIT_TXT, parse_bag_info, parse_manifest_text, parse_oxum, walk_payload
from .config import RunConfig
from .hashing import hash_file
from .manifest import (
    find_versions,
    load_manifest,
    manifest_filename,
    manifest_path,
    resolve_manifest_file,
    sha_path,
)
from .models import BagRecord, MasterManifest
from . import timestamp_ots, timestamp_rfc3161


@dataclass
class BagVerifyResult:
    bag_id: str
    files: int = 0
    oxum_ok: bool = False
    tags_ok: bool = False
    sha256_ok: Optional[bool] = None  # None = not checked (shallow)
    sha512_ok: Optional[bool] = None
    modified: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    unexpected: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return (
            self.oxum_ok
            and self.tags_ok
            and not self.problems
            and not self.modified
            and not self.missing
            and not self.unexpected
            and self.sha256_ok is not False
            and self.sha512_ok is not False
        )


@dataclass
class TimestampVerifyResult:
    kind: str  # "rfc3161" | "ots"
    label: str
    ok: Optional[bool]  # None = informational (absent / pending / tool unavailable)
    detail: str


@dataclass
class VerifyReport:
    archive_id: str
    archive_root: str
    manifest_version: int
    manifest_ok: bool
    chain_ok: bool
    deep: bool
    timestamps: list[TimestampVerifyResult] = field(default_factory=list)
    bags: list[BagVerifyResult] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def files_verified(self) -> int:
        return sum(b.files for b in self.bags)

    @property
    def passed(self) -> bool:
        return (
            self.manifest_ok
            and self.chain_ok
            and not self.problems
            and all(b.ok for b in self.bags)
            and all(t.ok is not False for t in self.timestamps)
        )


def _verify_manifest_chain(root: Path, manifest: MasterManifest, report: VerifyReport) -> None:
    current = manifest
    seen = {manifest.version}
    while current.supersedes is not None:
        ref = current.supersedes
        prev_path = resolve_manifest_file(root, ref.file)
        if prev_path is None:
            report.problems.append(f"chain: superseded manifest missing: {ref.file}")
            report.chain_ok = False
            return
        actual = hashlib.sha256(prev_path.read_bytes()).hexdigest()
        if actual != ref.sha256:
            report.problems.append(
                f"chain: {ref.file} sha256 {actual} != recorded {ref.sha256}"
            )
            report.chain_ok = False
            return
        current = MasterManifest.model_validate_json(prev_path.read_bytes())
        if current.version in seen:
            report.problems.append("chain: cycle detected in supersedes links")
            report.chain_ok = False
            return
        seen.add(current.version)
    report.chain_ok = True


def verify_bag(
    bags_dir: Path,
    record: BagRecord,
    deep: bool,
    chunk_size: int,
    on_chunk=None,
) -> BagVerifyResult:
    result = BagVerifyResult(bag_id=record.bag_id)
    bag_dir = bags_dir / record.bag_id
    if not bag_dir.is_dir():
        result.problems.append("bag directory missing")
        return result

    try:
        if (bag_dir / "bagit.txt").read_text(encoding="utf-8") != BAGIT_TXT:
            result.problems.append("bagit.txt contents unexpected")
    except OSError as exc:
        result.problems.append(f"bagit.txt unreadable: {exc}")

    # Tag files against tagmanifests, and tagmanifests against the master manifest record.
    tags_ok = True
    try:
        tag256 = parse_manifest_text((bag_dir / "tagmanifest-sha256.txt").read_text("utf-8"))
        for name, digest in tag256.items():
            actual = hash_file(bag_dir / name, chunk_size).sha256
            if actual != digest:
                tags_ok = False
                result.problems.append(f"tag file modified: {name}")
        if hash_file(bag_dir / "tagmanifest-sha256.txt", chunk_size).sha256 != record.tagmanifest_sha256:
            tags_ok = False
            result.problems.append("tagmanifest-sha256.txt does not match master manifest record")
        if hash_file(bag_dir / "tagmanifest-sha512.txt", chunk_size).sha512 != record.tagmanifest_sha512:
            tags_ok = False
            result.problems.append("tagmanifest-sha512.txt does not match master manifest record")
        if hash_file(bag_dir / "metadata.json", chunk_size).sha256 != record.metadata_sha256:
            tags_ok = False
            result.problems.append("metadata.json does not match master manifest record")
    except (OSError, ValueError) as exc:
        tags_ok = False
        result.problems.append(f"tag verification failed: {exc}")
    result.tags_ok = tags_ok

    # Payload manifests vs disk.
    try:
        m256 = parse_manifest_text((bag_dir / "manifest-sha256.txt").read_text("utf-8"))
        m512 = parse_manifest_text((bag_dir / "manifest-sha512.txt").read_text("utf-8"))
    except (OSError, ValueError) as exc:
        result.problems.append(f"payload manifests unreadable: {exc}")
        return result
    if set(m256) != set(m512):
        result.problems.append("manifest-sha256 and manifest-sha512 list different paths")

    disk = walk_payload(bag_dir)
    manifest_paths = set(m256)
    result.files = len(manifest_paths)
    result.missing = sorted(manifest_paths - set(disk))
    result.unexpected = sorted(set(disk) - manifest_paths)

    try:
        info = parse_bag_info((bag_dir / "bag-info.txt").read_text("utf-8"))
        expected_octets, expected_count = parse_oxum(info.get("Payload-Oxum", ""))
        oxum_ok = (
            expected_octets == sum(disk.values())
            and expected_count == len(disk)
            and info.get("Payload-Oxum") == record.payload_oxum
        )
    except (OSError, ValueError):
        oxum_ok = False
    result.oxum_ok = oxum_ok and not result.missing and not result.unexpected

    if deep:
        sha256_ok = sha512_ok = True
        for relpath in sorted(manifest_paths):
            if relpath not in disk:
                continue
            actual = hash_file(bag_dir / relpath, chunk_size, on_chunk)
            if actual.sha256 != m256[relpath]:
                sha256_ok = False
                result.modified.append(relpath)
            if actual.sha512 != m512[relpath]:
                sha512_ok = False
                if relpath not in result.modified:
                    result.modified.append(relpath)
        result.sha256_ok = sha256_ok
        result.sha512_ok = sha512_ok
    return result


def _verify_timestamps(cfg: RunConfig, version: int, report: VerifyReport) -> None:
    root = cfg.archive_root
    manifest_file = manifest_path(root, version)
    paths = cfg.paths
    stem = f"master-manifest.v{version}"

    found_rfc = False
    for tsr in sorted(paths.ts_rfc3161.glob(f"{stem}.*.tsr")):
        found_rfc = True
        tsa_id = tsr.name[len(stem) + 1 : -len(".tsr")]
        chain = paths.tsa_certs / tsa_id / "chain.pem"
        if not chain.exists():
            report.timestamps.append(
                TimestampVerifyResult("rfc3161", tsa_id, False, f"missing CA chain {chain}")
            )
            continue
        ok, detail = timestamp_rfc3161.verify_token(cfg.openssl, manifest_file, tsr, chain)
        report.timestamps.append(TimestampVerifyResult("rfc3161", tsa_id, ok, detail))
    if not found_rfc:
        report.timestamps.append(
            TimestampVerifyResult("rfc3161", "-", None, "no RFC 3161 tokens yet (run the timestamp command)")
        )

    ots_file = paths.ts_ots / f"{manifest_filename(version)}.ots"
    if not ots_file.exists():
        report.timestamps.append(
            TimestampVerifyResult("ots", "-", None, "no OpenTimestamps proof yet (run the timestamp command)")
        )
    else:
        status, detail = timestamp_ots.verify(manifest_file, ots_file)
        ok: Optional[bool] = {"confirmed": True, "pending": None, "unavailable": None}.get(
            status, False
        )
        report.timestamps.append(TimestampVerifyResult("ots", "bitcoin", ok, detail))


def verify_archive(
    cfg: RunConfig,
    bag_ids: list[str] | None = None,
    deep: bool = False,
    manifest_version: int | None = None,
    check_timestamps: bool = True,
    progress=None,
) -> VerifyReport:
    root = cfg.archive_root
    versions = find_versions(root)
    if not versions:
        raise FileNotFoundError(f"no master manifest found in {root}")
    version = manifest_version if manifest_version is not None else versions[-1]

    manifest, raw = load_manifest(root, version)
    report = VerifyReport(
        archive_id=manifest.archive_id,
        archive_root=str(root),
        manifest_version=version,
        manifest_ok=False,
        chain_ok=False,
        deep=deep,
    )

    actual_sha = hashlib.sha256(raw).hexdigest()
    sha_file = sha_path(root, version)
    if sha_file.exists():
        recorded = sha_file.read_text("utf-8").split()[0]
        report.manifest_ok = recorded == actual_sha
        if not report.manifest_ok:
            report.problems.append(
                f"{sha_file.name}: recorded {recorded} != actual {actual_sha}"
            )
    else:
        report.problems.append(f"missing {sha_file.name}")

    _verify_manifest_chain(root, manifest, report)

    records = manifest.bags
    if bag_ids:
        wanted = set(bag_ids)
        known = {r.bag_id for r in records}
        for missing in sorted(wanted - known):
            report.problems.append(f"unknown bag id: {missing}")
        records = [r for r in records if r.bag_id in wanted]

    for record in records:
        on_chunk = None
        if deep and progress is not None:
            octets, _ = parse_oxum(record.payload_oxum)
            on_chunk = progress.bag_task(record.bag_id, octets)
        report.bags.append(
            verify_bag(cfg.paths.bags, record, deep, cfg.chunk_size, on_chunk)
        )

    if check_timestamps:
        _verify_timestamps(cfg, version, report)
    return report


def render_report(report: VerifyReport) -> str:
    lines: list[str] = []
    lines.append(f"{report.archive_id}  —  {report.archive_root}")
    lines.append("")
    mark = "PASS" if report.manifest_ok else "FAIL"
    lines.append(f"{manifest_filename(report.manifest_version) + '  sha256':<42}{mark}")
    lines.append(f"{'Manifest supersedes-chain':<42}{'PASS' if report.chain_ok else 'FAIL'}")
    for ts in report.timestamps:
        status = {True: "PASS", False: "FAIL", None: "INFO"}[ts.ok]
        label = f"RFC 3161 ({ts.label})" if ts.kind == "rfc3161" else "OpenTimestamps"
        lines.append(f"{label:<42}{status}  {ts.detail}")
    lines.append("")
    header = f"{'Bag':<42}{'Files':>7}   {'Oxum':>5}  {'SHA-256':>8}  {'SHA-512':>8}  {'Tags':>5}"
    lines.append(header)
    for b in report.bags:
        s256 = "PASS" if b.sha256_ok else ("FAIL" if b.sha256_ok is False else "-")
        s512 = "PASS" if b.sha512_ok else ("FAIL" if b.sha512_ok is False else "-")
        lines.append(
            f"{b.bag_id:<42}{b.files:>7}   "
            f"{'PASS' if b.oxum_ok else 'FAIL':>5}  {s256:>8}  {s512:>8}  "
            f"{'PASS' if b.tags_ok else 'FAIL':>5}"
        )
        for p in b.problems:
            lines.append(f"    ! {p}")
        for m in b.modified:
            lines.append(f"    ! modified: {m}")
        for m in b.missing:
            lines.append(f"    ! missing: {m}")
        for u in b.unexpected:
            lines.append(f"    ! unexpected: {u}")
    lines.append("")
    modified = sum(len(b.modified) for b in report.bags)
    missing = sum(len(b.missing) for b in report.bags)
    unexpected = sum(len(b.unexpected) for b in report.bags)
    lines.append(
        f"Files verified: {report.files_verified:,}      "
        f"Modified: {modified}      Missing: {missing}      Unexpected: {unexpected}"
    )
    for p in report.problems:
        lines.append(f"! {p}")
    lines.append("")
    lines.append(f"VERIFICATION: {'PASS' if report.passed else 'FAIL'}")
    return "\n".join(lines)

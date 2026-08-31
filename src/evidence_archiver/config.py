"""Defaults, paths, and run configuration."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

CHUNK_SIZE = 1024 * 1024
ARCHIVE_ID = "WH-EVIDENCE-2026"
TOOL_NAME = "evidence-archiver"
INFLIGHT_SUFFIX = ".__inflight"
EXCLUDED_BASENAMES = frozenset({".DS_Store"})
HASH_ALGORITHMS = ("sha256", "sha512")
MANIFEST_STEM = "MASTER-MANIFEST"

UNICODE_POLICY = (
    "paths stored as-is (no normalization applied); per-path NFC status in logs/inventory/"
)
EXCLUSION_RULE = "basename == .DS_Store"

DEFAULT_SOURCE = Path("/Users/stuart/Desktop/Investigation/Vault/Research/00 - Sources")
DEFAULT_ARCHIVE = Path("/Users/stuart/Desktop/Investigation/evidence-archive")
DEFAULT_INBOX = Path("/Users/stuart/Desktop/Investigation/evidence-captures")
DEFAULT_ENV_FILE = Path("/Users/stuart/Desktop/Investigation/.env")
DEFAULT_OPENSSL = "/opt/homebrew/bin/openssl"
DEFAULT_WGET = "/opt/homebrew/bin/wget"

COLLECTOR = "Stuart Lamden <stuart@lamden.io>"
CONTACT_EMAIL = "stuart@lamden.io"
SOURCE_ORGANIZATION = "Stuart Lamden (private investigation)"
USER_AGENT = "evidence-archiver/1.0 (evidence preservation; contact stuart@lamden.io)"

Clock = Callable[[], datetime]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_utc_from_epoch(epoch: float) -> str:
    return iso_utc(datetime.fromtimestamp(epoch, tz=timezone.utc))


@dataclass(frozen=True)
class TsaService:
    tsa_id: str
    url: str
    ca_urls: tuple[str, ...]


TSA_SERVICES: tuple[TsaService, ...] = (
    TsaService(
        "digicert",
        "http://timestamp.digicert.com",
        (
            "https://cacerts.digicert.com/DigiCertTrustedRootG4.crt.pem",
            "https://cacerts.digicert.com/DigiCertTrustedG4RSA4096SHA256TimeStampingCA.crt.pem",
            "https://cacerts.digicert.com/DigiCertAssuredIDRootCA.crt.pem",
        ),
    ),
    TsaService(
        "freetsa",
        "https://freetsa.org/tsr",
        ("https://freetsa.org/files/cacert.pem",),
    ),
)


@dataclass(frozen=True)
class ArchivePaths:
    root: Path

    @property
    def bags(self) -> Path:
        return self.root / "bags"

    @property
    def staging(self) -> Path:
        return self.root / "staging"

    @property
    def timestamps(self) -> Path:
        return self.root / "timestamps"

    @property
    def ts_rfc3161(self) -> Path:
        return self.timestamps / "rfc3161"

    @property
    def ts_ots(self) -> Path:
        return self.timestamps / "ots"

    @property
    def tsa_certs(self) -> Path:
        return self.timestamps / "tsa-certs"

    @property
    def logs(self) -> Path:
        return self.root / "logs"

    @property
    def logs_inventory(self) -> Path:
        return self.logs / "inventory"

    @property
    def logs_journal(self) -> Path:
        return self.logs / "journal"

    @property
    def collection_log(self) -> Path:
        return self.logs / "collection-log.jsonl"

    @property
    def readme(self) -> Path:
        return self.root / "README.txt"

    def ensure(self) -> None:
        for d in (
            self.root,
            self.bags,
            self.staging,
            self.ts_rfc3161,
            self.ts_ots,
            self.tsa_certs,
            self.logs,
            self.logs_inventory,
            self.logs_journal,
        ):
            d.mkdir(parents=True, exist_ok=True)


@dataclass
class RunConfig:
    source: Path = DEFAULT_SOURCE
    archive_root: Path = DEFAULT_ARCHIVE
    inbox: Path = DEFAULT_INBOX
    env_file: Path = DEFAULT_ENV_FILE
    openssl: str = DEFAULT_OPENSSL
    wget: str = DEFAULT_WGET
    chunk_size: int = CHUNK_SIZE
    archive_id: str = ARCHIVE_ID
    collector: str = COLLECTOR
    actor: str = CONTACT_EMAIL
    clock: Clock = field(default=utc_now)
    json_output: bool = False

    @property
    def paths(self) -> ArchivePaths:
        return ArchivePaths(self.archive_root)

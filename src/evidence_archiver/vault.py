"""The earch vault: a self-contained, incrementally-built canonical evidence store.

`earch init` turns a folder into a vault; every `earch add` seals one item
(a mini BagIt bag under items/) and chains a new master-manifest version.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from pydantic import Field

from .config import (
    ARCHIVE_ID,
    COLLECTOR,
    CONTACT_EMAIL,
    ArchivePaths,
    RunConfig,
    iso_utc,
    utc_now,
)
from .inventory import slugify
from .ioutil import write_new_text
from .models import StrictModel

ITEM_ID_RE = re.compile(r"^EVID-(\d{6})__")

EARCH_README = """\
EVIDENCE VAULT — {archive_id}
==============================

This folder is a canonical evidence vault built with `earch`. Every item under
items/ is an independently verifiable BagIt 1.0 (RFC 8493) package that was
sealed read-only the moment it was added; nothing here is ever edited. Each add
also chains a new MASTER-MANIFEST version referencing the previous one by its
SHA-256, and `earch timestamp` anchors the latest manifest with RFC 3161
(DigiCert + freeTSA) and OpenTimestamps (Bitcoin).

Layout
------
- items/EVID-NNNNNN__<slug>/      one BagIt bag per evidence item
- MASTER-MANIFEST.vN.json         the LATEST manifest; commits to every item
                                  (via tagmanifest hashes)
- MASTER-MANIFEST.vN.sha256       SHA-256 of that manifest file
- manifests/                      all superseded manifest versions (moved here
                                  byte-for-byte unchanged; the supersedes chain
                                  still walks them)
- timestamps/                     RFC 3161 tokens, OpenTimestamps proofs,
                                  pinned TSA certificate chains
- logs/                           append-only event log, per-file journals,
                                  source inventories

Independent verification (no special software)
----------------------------------------------
1. One item:      cd items/<id> && shasum -a 256 -c manifest-sha256.txt
                  (or: bagit.py --validate items/<id>)
2. The manifest:  shasum -a 256 -c MASTER-MANIFEST.vN.sha256
3. The manifest commits to the item: compare
                  shasum -a 256 items/<id>/tagmanifest-sha256.txt
                  with that item's "tagmanifest_sha256" in the manifest.
4. Time anchor:   openssl ts -verify -data MASTER-MANIFEST.vN.json \\
                      -in timestamps/rfc3161/master-manifest.vN.<tsa>.tsr \\
                      -CAfile timestamps/tsa-certs/<tsa>/chain.pem
                  ots verify -f MASTER-MANIFEST.vN.json \\
                      timestamps/ots/MASTER-MANIFEST.vN.json.ots

Notes
-----
- Hashes are SHA-256 and SHA-512. Files added from disk are hashed while being
  copied in, then the written copy is re-read and re-verified before sealing.
  Originals outside the vault are never touched.
- Names are preserved byte-for-byte; .DS_Store files are excluded (every
  exclusion is logged); identical content is refused on add unless explicitly
  allowed, and any allowed duplicates are recorded.
- If a digest of an individual low-entropy file must ever be published on its
  own, publish SHA256(random-256-bit-nonce || file-hash) and keep the nonce
  private until disclosure is intended.
"""


class VaultConfigModel(StrictModel):
    archive_id: str
    collector: str = COLLECTOR
    contact_email: str = CONTACT_EMAIL
    created_utc: str
    schema_version: int = Field(default=1, ge=1)


@dataclass(frozen=True)
class EarchPaths(ArchivePaths):
    @property
    def earch_dir(self) -> Path:
        return self.root / ".earch"

    @property
    def config_file(self) -> Path:
        return self.earch_dir / "config.json"

    @property
    def sha_index(self) -> Path:
        return self.earch_dir / "sha-index"

    @property
    def bags(self) -> Path:  # verify/manifest machinery reads "bags"; ours live in items/
        return self.root / "items"

    @property
    def staging(self) -> Path:
        return self.earch_dir / "staging"

    def ensure(self) -> None:
        super().ensure()
        self.sha_index.mkdir(parents=True, exist_ok=True)


@dataclass
class VaultRunConfig(RunConfig):
    @property
    def paths(self) -> EarchPaths:  # type: ignore[override]
        return EarchPaths(self.archive_root)


class NotAVaultError(RuntimeError):
    pass


def find_vault(start: Path) -> Path:
    """Walk up from `start` to the nearest directory containing .earch/config.json."""
    current = start.resolve()
    while True:
        if (current / ".earch" / "config.json").is_file():
            return current
        if current.parent == current:
            raise NotAVaultError(
                f"no earch vault found at or above {start} (run `earch init` first)"
            )
        current = current.parent


def load_vault_config(root: Path) -> VaultConfigModel:
    return VaultConfigModel.model_validate_json(
        (root / ".earch" / "config.json").read_bytes()
    )


def make_run_config(root: Path, json_output: bool = False, **overrides) -> VaultRunConfig:
    vc = load_vault_config(root)
    cfg = VaultRunConfig(
        source=root,
        archive_root=root,
        inbox=root / ".earch" / "capture-scratch",
        archive_id=vc.archive_id,
        collector=vc.collector,
        actor=vc.contact_email,
        json_output=json_output,
    )
    for key, value in overrides.items():
        setattr(cfg, key, value)
    return cfg


def init_vault(path: Path, archive_id: Optional[str] = None) -> Path:
    root = path.resolve()
    try:
        existing = find_vault(root)
    except NotAVaultError:
        existing = None
    if existing is not None:
        raise RuntimeError(f"already inside an earch vault: {existing}")

    root.mkdir(parents=True, exist_ok=True)
    if archive_id is None:
        archive_id = f"EARCH-{slugify(root.name).upper()}" if root.name else ARCHIVE_ID

    paths = EarchPaths(root)
    paths.earch_dir.mkdir()
    paths.ensure()
    write_new_text(
        paths.config_file,
        VaultConfigModel(archive_id=archive_id, created_utc=iso_utc(utc_now())).to_canonical_json(),
    )
    write_new_text(paths.readme, EARCH_README.format(archive_id=archive_id))
    return root


def next_item_id(paths: EarchPaths) -> str:
    highest = 0
    for parent in (paths.bags, paths.staging):
        if parent.exists():
            for entry in parent.iterdir():
                m = ITEM_ID_RE.match(entry.name)
                if m:
                    highest = max(highest, int(m.group(1)))
    return f"EVID-{highest + 1:06d}"

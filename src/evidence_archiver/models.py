"""Validated data models. Every file this tool parses back is untrusted input."""

from __future__ import annotations

import json
import re
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

MANIFEST_FORMAT = "evidence-archiver/master-manifest"

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA512_RE = re.compile(r"^[0-9a-f]{128}$")
_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_OXUM_RE = re.compile(r"^\d+\.\d+$")


def canonical_json(obj: Any) -> str:
    """Canonical JSON: sorted keys, ASCII-only, compact separators, trailing LF."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n"


def check_relpath(value: str) -> str:
    if not value:
        raise ValueError("empty path")
    if value.startswith("/"):
        raise ValueError(f"absolute path not allowed: {value!r}")
    if "\\" in value:
        raise ValueError(f"backslash not allowed in path: {value!r}")
    for part in value.split("/"):
        if part in ("", ".", ".."):
            raise ValueError(f"illegal path component {part!r} in {value!r}")
    return value


def check_sha256(value: str) -> str:
    if not _SHA256_RE.fullmatch(value):
        raise ValueError(f"not a lowercase 64-hex sha256: {value!r}")
    return value


def check_sha512(value: str) -> str:
    if not _SHA512_RE.fullmatch(value):
        raise ValueError(f"not a lowercase 128-hex sha512: {value!r}")
    return value


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    def to_canonical_json(self) -> str:
        return canonical_json(self.model_dump(mode="json"))


class InventoryEntry(StrictModel):
    relpath: str
    byte_size: int = Field(ge=0)
    mtime_utc: str
    mode: str
    is_ascii: bool
    is_nfc: bool
    flags: list[str] = Field(default_factory=list)

    @field_validator("relpath")
    @classmethod
    def _relpath(cls, v: str) -> str:
        return check_relpath(v)


class JournalEntry(StrictModel):
    relpath: str
    byte_size: int = Field(ge=0)
    sha256: str
    sha512: str
    source_mtime_utc: str
    copied_at_utc: str

    @field_validator("relpath")
    @classmethod
    def _relpath(cls, v: str) -> str:
        return check_relpath(v)

    @field_validator("sha256")
    @classmethod
    def _sha256(cls, v: str) -> str:
        return check_sha256(v)

    @field_validator("sha512")
    @classmethod
    def _sha512(cls, v: str) -> str:
        return check_sha512(v)


class BagRecord(StrictModel):
    bag_id: str
    source_dirname: str
    bagit_version: str = "1.0"
    bagging_date: str
    payload_oxum: str
    tagmanifest_sha256: str
    tagmanifest_sha512: str
    metadata_sha256: str

    @field_validator("bag_id")
    @classmethod
    def _bag_id(cls, v: str) -> str:
        if not _SLUG_RE.fullmatch(v):
            raise ValueError(f"not a valid bag id: {v!r}")
        return v

    @field_validator("bagging_date")
    @classmethod
    def _date(cls, v: str) -> str:
        if not _DATE_RE.fullmatch(v):
            raise ValueError(f"not a YYYY-MM-DD date: {v!r}")
        return v

    @field_validator("payload_oxum")
    @classmethod
    def _oxum(cls, v: str) -> str:
        if not _OXUM_RE.fullmatch(v):
            raise ValueError(f"not a Payload-Oxum: {v!r}")
        return v

    @field_validator("tagmanifest_sha256", "metadata_sha256")
    @classmethod
    def _sha256(cls, v: str) -> str:
        return check_sha256(v)

    @field_validator("tagmanifest_sha512")
    @classmethod
    def _sha512(cls, v: str) -> str:
        return check_sha512(v)


class CrossCheck(StrictModel):
    status: Literal["match", "mismatch", "n/a"]
    details: list[str] = Field(default_factory=list)


class ProvenanceMetadata(StrictModel):
    bag_id: str
    archive_id: str
    acquired_at: str
    collector: str
    source_type: str
    source_scope: Literal["directory", "root-files", "captures", "file", "remote"]
    source_path: str
    source_dirname: str
    method: str
    tool_versions: dict[str, str]
    original_manifests: list[str] = Field(default_factory=list)
    cross_check: CrossCheck
    file_count: int = Field(ge=0)
    byte_count: int = Field(ge=0)
    capture_ids: list[str] = Field(default_factory=list)
    notes: str = ""


class ToolInfo(StrictModel):
    name: str
    version: str
    python_version: str
    platform: str
    hash_algorithms: list[str]


class ExclusionInfo(StrictModel):
    rule: str
    excluded_count: int = Field(ge=0)


class Totals(StrictModel):
    bags: int = Field(ge=0)
    payload_files: int = Field(ge=0)
    payload_bytes: int = Field(ge=0)


class ManifestRef(StrictModel):
    file: str
    sha256: str

    @field_validator("sha256")
    @classmethod
    def _sha256(cls, v: str) -> str:
        return check_sha256(v)


class MasterManifest(StrictModel):
    format: Literal["evidence-archiver/master-manifest"] = MANIFEST_FORMAT
    schema_version: int = 1
    version: int = Field(ge=1)
    supersedes: Optional[ManifestRef] = None
    archive_id: str
    created_utc: str
    tool: ToolInfo
    source_roots: list[str]
    exclusions: ExclusionInfo
    unicode_policy: str
    totals: Totals
    bags: list[BagRecord]


class CapturedFile(StrictModel):
    relpath: str
    byte_size: int = Field(ge=0)
    sha256: str
    sha512: str

    @field_validator("relpath")
    @classmethod
    def _relpath(cls, v: str) -> str:
        return check_relpath(v)


class CaptureRecord(StrictModel):
    capture_id: str
    kind: Literal["url", "youtube"]
    source_url: str
    requested_at_utc: str
    collector: str
    tool_versions: dict[str, str]
    commands: list[list[str]] = Field(default_factory=list)
    http_status: Optional[int] = None
    final_url: Optional[str] = None
    content_type: Optional[str] = None
    body_sha256: Optional[str] = None
    redirect_chain: list[dict[str, Any]] = Field(default_factory=list)
    wget: Optional[dict[str, Any]] = None
    video: Optional[dict[str, Any]] = None
    archive_urls: dict[str, Any] = Field(default_factory=dict)
    spn_history: list[dict[str, Any]] = Field(default_factory=list)
    files: list[CapturedFile] = Field(default_factory=list)
    notes: str = ""


class LogEvent(StrictModel):
    event: str
    ts_utc: str
    actor: str
    run_id: str
    details: dict[str, Any] = Field(default_factory=dict)

from __future__ import annotations

import hashlib

import pytest

from evidence_archiver import hashing
from evidence_archiver.hashing import IntegrityError, HashResult, copy_and_hash, hash_file

SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
SHA512_ABC = (
    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
    "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
)
SHA256_EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_known_vectors(tmp_path):
    f = tmp_path / "abc.txt"
    f.write_bytes(b"abc")
    result = hash_file(f)
    assert result.sha256 == SHA256_ABC
    assert result.sha512 == SHA512_ABC
    assert result.byte_size == 3

    empty = tmp_path / "empty"
    empty.write_bytes(b"")
    assert hash_file(empty).sha256 == SHA256_EMPTY


def test_dual_pass_matches_independent_hashlib(tmp_path):
    f = tmp_path / "blob.bin"
    payload = bytes(range(256)) * 5000
    f.write_bytes(payload)
    result = hash_file(f, chunk_size=1024)
    assert result.sha256 == hashlib.sha256(payload).hexdigest()
    assert result.sha512 == hashlib.sha512(payload).hexdigest()


def test_copy_and_hash_roundtrip(tmp_path):
    src = tmp_path / "src.bin"
    src.write_bytes(b"payload-123")
    dest = tmp_path / "out" / "dest.bin"
    result = copy_and_hash(src, dest)
    assert dest.read_bytes() == b"payload-123"
    assert result.sha256 == hashlib.sha256(b"payload-123").hexdigest()
    assert abs(src.stat().st_mtime - dest.stat().st_mtime) < 1e-3


def test_copy_never_overwrites(tmp_path):
    src = tmp_path / "src.bin"
    src.write_bytes(b"x")
    dest = tmp_path / "dest.bin"
    dest.write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        copy_and_hash(src, dest)
    assert dest.read_bytes() == b"existing"


def test_copy_detects_destination_corruption(tmp_path, monkeypatch):
    src = tmp_path / "src.bin"
    src.write_bytes(b"payload")
    dest = tmp_path / "dest.bin"

    def bad_rehash(path, chunk_size=1, on_chunk=None):
        return HashResult("0" * 64, "0" * 128, 7)

    monkeypatch.setattr(hashing, "hash_file", bad_rehash)
    with pytest.raises(IntegrityError):
        copy_and_hash(src, dest)
    assert not dest.exists()
    assert not dest.with_name(dest.name + ".__inflight").exists()

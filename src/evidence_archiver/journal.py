"""Per-bag resume journal: one canonical-JSON line per completed file copy."""

from __future__ import annotations

import os
from pathlib import Path

from .models import JournalEntry, canonical_json


class JournalWriter:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(path, "a", encoding="utf-8")

    def append(self, entry: JournalEntry) -> None:
        self._fh.write(canonical_json(entry.model_dump(mode="json")))
        self._fh.flush()
        os.fsync(self._fh.fileno())

    def close(self) -> None:
        self._fh.close()

    def __enter__(self) -> "JournalWriter":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def load_journal(path: Path) -> list[JournalEntry]:
    if not path.exists():
        return []
    entries: list[JournalEntry] = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                entries.append(JournalEntry.model_validate_json(line))
    return entries

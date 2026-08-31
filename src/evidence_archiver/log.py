"""Append-only collection log. The file is never opened in any mode but append."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from .config import Clock, iso_utc
from .models import LogEvent, canonical_json


class CollectionLog:
    def __init__(self, path: Path, actor: str, run_id: str, clock: Clock):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._path = path
        self._actor = actor
        self._run_id = run_id
        self._clock = clock

    def event(self, event: str, **details: Any) -> None:
        record = LogEvent(
            event=event,
            ts_utc=iso_utc(self._clock()),
            actor=self._actor,
            run_id=self._run_id,
            details=details,
        )
        with open(self._path, "a", encoding="utf-8") as fh:
            fh.write(canonical_json(record.model_dump(mode="json")))
            fh.flush()
            os.fsync(fh.fileno())


def read_events(path: Path, tail: int | None = None) -> list[LogEvent]:
    if not path.exists():
        return []
    events: list[LogEvent] = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                events.append(LogEvent.model_validate_json(line))
    if tail is not None:
        events = events[-tail:]
    return events

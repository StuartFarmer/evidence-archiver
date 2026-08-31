"""Byte-level progress display, kept out of the core modules."""

from __future__ import annotations

import sys
from typing import Callable, Optional


class NullProgress:
    def bag_task(self, bag_id: str, total_bytes: int) -> Optional[Callable[[int], None]]:
        return None

    def __enter__(self) -> "NullProgress":
        return self

    def __exit__(self, *exc) -> None:
        pass


class RichProgress:
    def __init__(self) -> None:
        from rich.progress import (
            BarColumn,
            DownloadColumn,
            Progress,
            TextColumn,
            TimeRemainingColumn,
            TransferSpeedColumn,
        )

        self._progress = Progress(
            TextColumn("[bold blue]{task.description}"),
            BarColumn(),
            DownloadColumn(),
            TransferSpeedColumn(),
            TimeRemainingColumn(),
        )

    def bag_task(self, bag_id: str, total_bytes: int) -> Callable[[int], None]:
        task_id = self._progress.add_task(bag_id, total=total_bytes)

        def on_chunk(n: int) -> None:
            self._progress.advance(task_id, n)

        return on_chunk

    def __enter__(self) -> "RichProgress":
        self._progress.__enter__()
        return self

    def __exit__(self, *exc) -> None:
        self._progress.__exit__(*exc)


def make_progress(json_output: bool):
    if json_output or not sys.stderr.isatty():
        return NullProgress()
    return RichProgress()


class NullReporter:
    def update(self, message: str) -> None:
        pass

    def __enter__(self) -> "NullReporter":
        return self

    def __exit__(self, *exc) -> None:
        pass


class RichReporter:
    """A single live status line: what the capture is doing right now."""

    def __init__(self) -> None:
        from rich.console import Console

        self._status = Console(stderr=True).status("starting…")

    def update(self, message: str) -> None:
        self._status.update(message)

    def __enter__(self) -> "RichReporter":
        self._status.__enter__()
        return self

    def __exit__(self, *exc) -> None:
        self._status.__exit__(*exc)


def make_reporter(json_output: bool):
    if json_output or not sys.stderr.isatty():
        return NullReporter()
    return RichReporter()

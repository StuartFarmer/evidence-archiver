"""Drift detection: the live working copies vs the frozen inventories."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .config import RunConfig
from .hashing import hash_file
from .inventory import walk_tree
from .journal import load_journal
from .models import InventoryEntry, ProvenanceMetadata


@dataclass
class CollectionDrift:
    bag_id: str
    source_path: str
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def clean(self) -> bool:
        return not (self.added or self.removed or self.modified or self.problems)


def _load_inventory(path: Path) -> list[InventoryEntry]:
    entries = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                entries.append(InventoryEntry.model_validate_json(line))
    return entries


def check_drift(cfg: RunConfig, hash_check: bool = False) -> list[CollectionDrift]:
    paths = cfg.paths
    results: list[CollectionDrift] = []
    for inv_file in sorted(paths.logs_inventory.glob("*.jsonl")):
        bag_id = inv_file.stem
        if not (paths.bags / bag_id).exists():
            continue  # removed item: its inventory stays as audit history only
        drift = CollectionDrift(bag_id=bag_id, source_path="")
        results.append(drift)

        meta_path = paths.bags / bag_id / "metadata.json"
        if not meta_path.exists():
            drift.problems.append("bag metadata.json missing; cannot locate source")
            continue
        meta = ProvenanceMetadata.model_validate_json(meta_path.read_bytes())
        source = Path(meta.source_path)
        drift.source_path = str(source)
        if not source.exists():
            drift.problems.append("source path no longer exists")
            continue

        frozen = {e.relpath: e for e in _load_inventory(inv_file)}
        live: dict[str, tuple[int, str]] = {}
        try:
            if meta.source_scope == "file":
                if source.is_file():
                    st = source.stat()
                    only = next(iter(frozen))
                    from .config import iso_utc_from_epoch

                    live[only] = (st.st_size, iso_utc_from_epoch(st.st_mtime))
            elif meta.source_scope == "root-files":
                walk = walk_tree(source, top_level_only=True)
                for e in walk.entries:
                    live[e.relpath] = (e.byte_size, e.mtime_utc)
            elif meta.source_scope == "captures":
                item_ids = sorted({rel.split("/", 1)[0] for rel in frozen})
                for item_id in item_ids:
                    item_dir = source / item_id
                    if not item_dir.is_dir():
                        continue
                    for e in walk_tree(item_dir).entries:
                        if e.relpath == ".rolled":
                            continue
                        live[f"{item_id}/{e.relpath}"] = (e.byte_size, e.mtime_utc)
            else:
                for e in walk_tree(source).entries:
                    live[e.relpath] = (e.byte_size, e.mtime_utc)
        except OSError as exc:
            drift.problems.append(f"walk failed: {exc}")
            continue

        drift.added = sorted(set(live) - set(frozen), key=os.fsencode)
        drift.removed = sorted(set(frozen) - set(live), key=os.fsencode)

        common = sorted(set(live) & set(frozen), key=os.fsencode)
        if hash_check:
            journal = {e.relpath: e for e in load_journal(paths.logs_journal / f"{bag_id}.jsonl")}
            for rel in common:
                recorded = journal.get(rel)
                if recorded is None:
                    drift.problems.append(f"no journal entry for {rel}")
                    continue
                if hash_file(source / rel, cfg.chunk_size).sha256 != recorded.sha256:
                    drift.modified.append(rel)
        else:
            for rel in common:
                size, mtime = live[rel]
                if size != frozen[rel].byte_size or mtime != frozen[rel].mtime_utc:
                    drift.modified.append(rel)
    return results


def render_drift(results: list[CollectionDrift]) -> str:
    lines = [
        "Drift report — working copies vs frozen inventories",
        "(the working copy is EXPECTED to drift; this shows exactly what changed)",
        "",
        f"{'Collection':<42}{'Added':>7}{'Removed':>9}{'Modified':>10}",
    ]
    for d in results:
        lines.append(
            f"{d.bag_id:<42}{len(d.added):>7}{len(d.removed):>9}{len(d.modified):>10}"
        )
        for label, items in (("added", d.added), ("removed", d.removed), ("modified", d.modified)):
            for rel in items[:10]:
                lines.append(f"    {label}: {rel}")
            if len(items) > 10:
                lines.append(f"    ... {len(items) - 10} more {label}")
        for p in d.problems:
            lines.append(f"    ! {p}")
    clean = all(d.clean for d in results)
    lines.append("")
    lines.append("DRIFT: none" if clean else "DRIFT: detected (see above)")
    return "\n".join(lines)

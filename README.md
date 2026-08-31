# evidence-archiver

Iron-clad, reproducible evidence preservation for the Investigation corpus.

Two CLIs share one engine:

- **`earch`** — the go-forward canonical vault: `earch init` a folder, then add
  sources iteratively; every add is sealed and manifested immediately.
- **`evidence`** — the batch tool that produced the frozen 2026-08-31 snapshot
  of the Vault corpus (`evidence-archive/`), still used to verify/maintain it.

## earch: the canonical vault

```bash
earch init                     # in the folder that becomes the vault
earch add ./whatsapp-export/   # folder  → EVID-000001__whatsapp-export
earch add ./contract.pdf       # file    → EVID-000002__contract
earch add https://site.com     # DEFAULT: full same-host crawl [--depth N, default 5]
                               # + WARC written during the crawl — browse the
                               # .warc.gz offline with replayweb.page (no evidence
                               # bytes are rewritten); Wayback submission included
earch add https://site.com/x --page-only   # just that page + its assets
earch add https://youtube.com/watch?v=…   # yt-dlp capture
earch rm EVID-000003 --reason "added by mistake"   # or the item folder path
                               # confirmation prompted; --purge deletes outright
                               # (default moves to .earch/trash/, recoverable)
earch list                     # what's in the vault
earch verify --deep            # rehash everything; PASS/FAIL
earch timestamp                # anchor the latest manifest (RFC 3161 + OTS)
earch upgrade-timestamps       # a day later: Bitcoin attestation
earch status                   # incl. "manifest not timestamped yet" warnings
earch drift [--hash]           # originals vs what was vaulted
earch spn-status               # poll pending Wayback jobs (results → log)
```

Every `earch add`:
1. copies the source in with hash-while-copy, then **re-reads and re-verifies**
   the written copy (originals are never touched); URL/YouTube adds run the
   capture pipeline with full provenance in `data/capture.json`;
2. seals the item read-only as its own BagIt bag (`items/EVID-NNNNNN__slug/`),
   independently checkable with `bagit.py --validate` or `shasum -c`;
3. chains a new `MASTER-MANIFEST.vN.json` committing to every item — offline,
   instant; `earch timestamp` anchors the latest version whenever you choose;
4. refuses content already in the vault (`--allow-duplicate` to override) and
   appends everything to the tamper-evident log.

Removal is honest, never silent: `earch rm` requires a `--reason`, records the
removal in the append-only log, and chains a new manifest version without the
item — earlier (timestamped) manifest versions still truthfully record that the
item existed. The dedupe index is rebuilt so the content can be re-added later.

Freezes `Vault/Research/00 - Sources/` into an immutable, independently verifiable
archive of BagIt (RFC 8493) bags — one per source collection — committed to by a
single versioned master manifest that is timestamped with **RFC 3161** (DigiCert +
freeTSA) and **OpenTimestamps** (Bitcoin). Also captures new evidence (web pages,
YouTube videos) with full provenance and rolls it into the archive append-only.

The Vault is **never modified**. The archive is **never edited** — new material
only ever appears as new bags plus a new manifest version chained to the previous
one by SHA-256.

## Install

```bash
uv sync --group dev          # package + test deps
uv tool install opentimestamps-client   # `ots`
uv tool install yt-dlp                  # for `evidence capture youtube`
```

Requires genuine OpenSSL (not LibreSSL) for `openssl ts`; the default is
`/opt/homebrew/bin/openssl` (override with `--openssl`).

## Everyday commands

```bash
uv run evidence preflight                  # environment checks
uv run evidence freeze --dry-run           # show the plan, write nothing
uv run evidence freeze                     # freeze all collections into bags
uv run evidence timestamp                  # RFC 3161 + OpenTimestamps on the manifest
uv run evidence upgrade-timestamps         # a day later: Bitcoin attestation
uv run evidence verify --deep              # re-hash every byte; PASS/FAIL report
uv run evidence drift                      # what changed in the Vault since the freeze
uv run evidence status                     # where everything stands
uv run evidence log --note "..."           # annotate the append-only log

uv run evidence capture url https://…      # archive a page (+ Wayback submission)
uv run evidence capture youtube https://…  # yt-dlp video + metadata + subs
uv run evidence capture status --all       # poll pending Save Page Now jobs
uv run evidence freeze --captures-only     # seal captures into a new bag + manifest vN+1
uv run evidence timestamp                  # then timestamp the new manifest version
```

Defaults (override with `--source/--archive/--inbox`):

| Zone | Path | Mutability |
|---|---|---|
| Source corpus | `…/Vault/Research/00 - Sources/` | read-only to this tool, forever |
| Capture inbox | `…/Investigation/evidence-captures/` | written by `evidence capture` |
| Archive | `…/Investigation/evidence-archive/` | immutable; append-only versions |

## How trust is established

1. Every file is copied with a **single-pass SHA-256+SHA-512** hash, then the
   written copy is **re-read and re-hashed** before the bag seals.
2. Each bag's payload manifests are covered by tagmanifests; the master manifest
   records every bag's tagmanifest hashes — so timestamping the one manifest
   commits to every payload byte in the archive.
3. `MASTER-MANIFEST.vN.json` is timestamped by two independent RFC 3161 TSAs
   (tokens verified against CA chains pinned inside the archive) and by
   OpenTimestamps (Bitcoin-anchored). Only the manifest hash ever leaves the
   machine — never any evidence content.
4. Verification needs **no special software** — see the examiner instructions in
   the archive's own `README.txt` (`shasum -c`, `bagit.py --validate`,
   `openssl ts -verify`, `ots verify`).

Sealed bags are chmod-locked (files 0444, dirs 0555); duplicates are preserved
and reported, never deduplicated; `.DS_Store` files are excluded with every
exclusion logged; file names are copied byte-for-byte with no Unicode
normalization (NFC status recorded per path in `logs/inventory/`).

## Tests

```bash
uv run pytest
```

The suite covers hash vectors, deterministic double-freeze (byte-for-byte),
crash/resume, tamper detection (byte flips, truncation, planted/removed files,
tag edits, manifest-chain tampering), BagIt interop with the Library of Congress
`bagit.py` in both directions, hazard filenames (CJK, `:`, `%`, dotted,
mixed-case), capture pipelines (mocked HTTP/yt-dlp/SPN), and secret-leak checks.

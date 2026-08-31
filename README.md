# evidence-archiver

`earch` — a canonical evidence vault. Initialize a folder, add sources
iteratively; every item is sealed read-only as an independently verifiable
BagIt (RFC 8493) package under a hash-chained, timestampable manifest.

## Install

```bash
uv tool install -e ~/Desktop/Investigation/evidence-archiver   # `earch` on PATH
uv tool install opentimestamps-client                          # `ots`
uv tool install yt-dlp && brew install deno                    # YouTube capture
```

Requires genuine OpenSSL (not LibreSSL) for `openssl ts`; default
`/opt/homebrew/bin/openssl`.

## Usage

```bash
earch init                     # in the folder that becomes the vault
earch add ./contract.pdf       # file    → items/EVID-000001__contract/
earch add ./whatsapp-export/   # folder  → one sealed item, tree preserved
earch add https://site.com     # DEFAULT: full same-host crawl [--depth N] with a
                               # WARC written during the crawl (offline-viewable
                               # via replayweb.page) + Wayback submission
earch add https://site.com/x --page-only     # just that page + its assets
earch add https://youtube.com/watch?v=…      # yt-dlp video + metadata + subs
earch rm EVID-000003 --reason "added by mistake"   # logged; --purge to delete
                               # (default moves to .earch/trash/, recoverable)
earch list                     # what's in the vault
earch verify --deep            # rehash everything; PASS/FAIL report
earch timestamp                # anchor the latest manifest (RFC 3161 + OTS)
earch upgrade-timestamps       # a day later: Bitcoin attestation
earch status                   # incl. "manifest not timestamped yet" warnings
earch drift [--hash]           # originals vs what was vaulted
earch spn-status               # poll pending Wayback jobs (results → log)
earch log [--note TEXT]        # read or annotate the append-only log
```

## How trust is established

1. Every `earch add` copies the source in with a **single-pass SHA-256+SHA-512**
   hash, then **re-reads and re-hashes** the written copy before sealing.
   Originals outside the vault are never touched. URL/YouTube adds run capture
   pipelines with full provenance (`data/capture.json`: exact argv, tool
   versions, HTTP headers, Wayback receipts).
2. Each item is its own BagIt bag, chmod-locked (0444/0555), independently
   checkable with `bagit.py --validate` or `shasum -c manifest-sha256.txt`.
3. Every add chains a new `MASTER-MANIFEST.vN.json` committing (via tagmanifest
   hashes — nothing is rehashed) to every item, referencing the previous version
   by SHA-256. Only the latest lives at the vault root; superseded versions move
   byte-unchanged into `manifests/`. Nothing is ever edited in place.
4. `earch timestamp` anchors the latest manifest with two independent RFC 3161
   TSAs (DigiCert + freeTSA, tokens verified against CA chains pinned in the
   vault) and OpenTimestamps (Bitcoin). Only the manifest hash ever leaves the
   machine — never evidence content. One stamp covers everything added since
   the last one.
5. Identical content is refused on add (`--allow-duplicate` to override);
   removal (`earch rm`) requires a reason, is appended to the tamper-evident
   log, and chains a new manifest version — earlier timestamped versions still
   truthfully record what existed. Verification needs no special software: see
   the examiner instructions in the vault's own `README.txt`.

## The frozen 2026-08-31 snapshot

`Investigation/evidence-archive/` is a completed, RFC 3161- and OTS-timestamped
freeze of the Vault corpus (14 bags, 1,986 files). It is deliberately
self-sufficient: verify and maintain it with standard tools only, per its
`README.txt` (`shasum -c`, `bagit.py --validate`, `openssl ts -verify`,
`ots verify` / `ots upgrade`). No part of this package is required for it.

## Tests

```bash
uv run pytest
```

Covers hash vectors, deterministic adds (byte-for-byte across destinations),
tamper detection (byte flips, truncation, planted/removed files, tag edits,
manifest-chain tampering), two-way BagIt interop with the Library of Congress
`bagit.py`, hazard filenames (CJK, `:`, `%`, dotted, mixed-case), capture
pipelines (mocked HTTP/yt-dlp/SPN), crawl + WARC, removal semantics, and
secret-leak checks.

Yes. I would build this as an **evidence-preservation system**, not merely an archive.

The key principle is:

> **You cannot guarantee William leaves something online. You can make his deletion irrelevant by preserving an independently verifiable copy before he has a reason to remove it.**

For material that matters, you ideally want four independent properties: the original data, evidence of where it came from, cryptographic proof it has not changed, and independent evidence of when you possessed it. That lines up closely with SWGDE's current recommendations: preserve the acquired content, hash it, retain an archival copy and a working copy, and contemporaneously record source, acquisition time, tools, filenames and hashes. ([SWGDE - SWGDE][1])

## The system I would use

| Evidence                   | Primary preservation                                                 | Independent corroboration                      | Keep privately? |
| -------------------------- | -------------------------------------------------------------------- | ---------------------------------------------- | --------------- |
| Public website             | WARC + screenshot/PDF + metadata                                     | Internet Archive + Perma.cc                    | Usually no      |
| YouTube                    | actual video + metadata JSON + captions + thumbnails + webpage WARC  | Internet Archive / Perma + possibly Page Vault | Usually no      |
| Public social media        | WARC/browser capture + screenshot + metadata                         | Page Vault / Perma where possible              | Depends         |
| Email                      | raw MBOX/EML + attachments + headers                                 | hash + trusted timestamp                       | **Yes**         |
| WhatsApp                   | forensic phone acquisition ideally; export + media as secondary copy | hash + trusted timestamp                       | **Yes**         |
| Documents/files            | original binary file                                                 | hash + trusted timestamp                       | Usually yes     |
| Entire evidence collection | BagIt-style manifests                                                | RFC 3161 + OpenTimestamps + WORM storage       | **Yes**         |

### 1. Public websites: use three layers, not just Archive.org

For every important public URL, I would immediately do:

**Internet Archive → Perma.cc → your own WARC capture.**

Internet Archive's Save Page Now expressly lets you capture the current page for future citation, and can also save screenshots and provide a WACZ archive. ([Wayback Machine][2])

Perma.cc is especially useful because it creates both a WARC capture and screenshot. It can also maintain private records where appropriate. ([Perma][3])

But I would **also retain your own actual archive**.

WARC is an established web-archiving format designed to preserve HTTP resources along with request/response and associated metadata. ([Library of Congress][4])

For your workflow, I would probably use **ArchiveBox** or **Browsertrix**.

ArchiveBox is particularly attractive for what you're building because one URL can produce:

* WARC
* original HTML/resources
* SingleFile HTML
* screenshot
* PDF
* HTTP headers
* page metadata
* video/audio
* subtitles
* `yt-dlp` metadata
* an Internet Archive permalink

It is self-hosted, so sensitive captures never need to leave infrastructure you control. ([docs.archivebox.io][5])

Browsertrix is more focused specifically on high-fidelity web archiving and produces portable WACZ archives plus crawl logs and crawl configuration information. ([docs.browsertrix.com][6])

For **extremely important pages**, I would consider having a third party make a capture too. Page Vault is designed specifically for legal web preservation and says its captures include the URL, timestamp, capturing account, SHA-256 hash, and optional affidavits. ([Page Vault][7])

That doesn't magically make something admissible—the court still decides that—but having a disinterested third-party collector who can authenticate the process can make your foundation much cleaner.

---

## 2. YouTube: preserve the video itself

Do **not** assume archiving the YouTube URL preserves the video.

For every important William video, I would preserve:

```text
youtube/
    video.mp4
    video.info.json
    description.txt
    subtitles/
    thumbnails/
    comments.json
    webpage.warc.gz
    screenshot.png
    metadata.json
```

`yt-dlp` can preserve the actual media along with info JSON, metadata and comments; it can also preserve subtitles/live chat in supported cases. ([GitHub][8])

The YouTube Data API can separately document things like:

* video ID
* channel ID
* title
* description
* `publishedAt`

which gives you another provider-originated metadata source. ([Google for Developers][9])

So I would preserve **both**:

> what YouTube says the video is

and

> the actual bytes of the video.

Then hash both.

For especially dispositive videos, having Page Vault or another forensic collector acquire them as well is worth considering.

---

# 3. Email: save the raw messages, not PDFs

For Gmail, do a **Google Takeout now**, preferably of the entire relevant mailbox/labels.

Google says the Gmail export includes:

* message content
* headers
* attachments
* Gmail labels

among other information. ([Google Help][10])

The raw email is enormously better evidence than:

> screenshot → PDF → printed PDF.

Preserve:

```text
email/
    original-mailbox.mbox
    key-emails/
        message-001.eml
        message-002.eml
    attachments/
```

For important messages, extract the original `.eml`/RFC822 message including all headers.

Headers can preserve things such as:

* Message-ID
* From
* To
* Date
* Received chain
* DKIM signatures
* mail server information

Those provide corroborating evidence beyond "I have a screenshot saying William emailed me this."

PDF renders should be **derivatives for lawyers to read**, not your canonical evidence.

---

# 4. WhatsApp deserves special treatment

This is probably the category where I would spend money on a forensic professional **before service** if some messages are central to the case.

A WhatsApp "Export Chat" file is useful, but I would not make that the only canonical evidence.

The stronger hierarchy is:

**Best**

> forensic acquisition of the phone by a qualified mobile-device examiner

**Then additionally**

> full device backup + WhatsApp chat export with media + screenshots/screen recording

SWGDE's current mobile-device standard emphasizes documenting the device, its state, displayed time, network state, examiner interactions, identifiers and chain of custody, and using validated acquisition methods. ([SWGDE - SWGDE][11])

A forensic acquisition may preserve underlying databases and artifacts that a plain text export throws away.

For particularly damaging conversations I would therefore do something like:

```text
EVID-WA-001/
    forensic-acquisition/
    whatsapp-export/
    media/
    screen-recording.mov
    screenshots/
    metadata.json
    hashes/
```

The screen recording is useful because you can visibly:

1. open WhatsApp;
2. show the contact;
3. show their phone number/profile;
4. enter the relevant conversation;
5. slowly scroll through it;
6. open relevant media;
7. show message timestamps.

But it is **supplementary evidence**, not the original.

---

# 5. Your cryptographic idea is exactly how I would handle private material

There are three different claims you want to prove:

**Integrity**

> "These bytes haven't changed."

Use a cryptographic hash.

**Existence at a particular time**

> "I possessed these bytes no later than August 31, 2026."

Use a trusted timestamp.

**Provenance**

> "These bytes actually came from William's WhatsApp/email/site."

That requires acquisition metadata, headers, device artifacts, witness testimony, service records, provider records, etc.

A hash proves the first claim. It does **not** by itself prove the third.

That distinction matters enormously.

---

# 6. Use RFC 3161 for private evidence

RFC 3161 is an established **Trusted Timestamp Authority** protocol.

Instead of sending the private document to the timestamp service, you calculate its hash and send the **message imprint/hash**. The TSA returns a signed timestamp token binding that digest to a time. ([rfc-editor.org][12])

Commercial certificate authorities operate RFC 3161 TSAs. DigiCert, for example, documents its RFC 3161 timestamp service specifically as providing evidence that data existed at a particular time and has not changed since timestamping. ([DigiCert Knowledge Base][13])

So you can have:

```text
william-whatsapp-export.zip
william-whatsapp-export.zip.sha256
william-whatsapp-export.zip.tsr
```

without the TSA ever receiving the WhatsApp archive itself.

### I would additionally use OpenTimestamps

OpenTimestamps creates independently verifiable timestamp proofs anchored in Bitcoin.

The basic workflow is literally:

```bash
ots stamp evidence-manifest.json
```

which creates:

```text
evidence-manifest.json.ots
```

and later:

```bash
ots verify evidence-manifest.json.ots
```

can verify that the file existed before the Bitcoin block containing the commitment. ([GitHub][14])

OpenTimestamps says remote calendars receive opaque commitments rather than the file contents. ([GitHub][14])

I would use **both**:

> RFC 3161 commercial TSA
>
> * OpenTimestamps/Bitcoin

They're independent trust mechanisms.

---

# 7. Don't timestamp 100,000 individual files

Instead create an **evidence manifest**.

For example:

```text
CASE-WH-2026/
│
├── data/
│   ├── EVID-000001/
│   ├── EVID-000002/
│   ├── EVID-000003/
│   └── ...
│
├── manifest-sha256.txt
├── manifest-sha512.txt
├── evidence-index.json
├── collection-log.jsonl
│
├── timestamps/
│   ├── manifest.rfc3161.tsr
│   └── manifest.ots
│
└── README.txt
```

And:

```text
manifest-sha256.txt
```

might contain:

```text
ba73...  data/EVID-000001/original/email.eml
50a1...  data/EVID-000001/metadata.json
9d12...  data/EVID-000002/original/video.mp4
299a...  data/EVID-000002/video.info.json
...
```

Then timestamp **the manifest**.

That effectively commits the entire collection.

This is conceptually similar to **BagIt**, an established digital-preservation packaging format from the Library of Congress/California Digital Library ecosystem. BagIt explicitly supports cryptographic manifests such as `manifest-sha256.txt` for reliable storage and transfer. ([RFC Editor][15])

I think BagIt is actually a very good foundation for your Investigation vault.

---

# 8. Store the originals somewhere you cannot accidentally modify them

I would make an immutable evidence repository separate from Obsidian.

For example:

```text
Investigation/
    evidence-originals/      ← NEVER EDIT
    evidence-working/        ← analysis/transcripts/etc
    obsidian/                ← your investigation graph
```

And put `evidence-originals` into **WORM storage**.

Amazon S3 Object Lock is built specifically around a write-once-read-many model. In **Compliance mode**, an object version cannot be overwritten or deleted during its retention period even by the AWS root user. ([AWS Documentation][16])

So a strong architecture is:

```text
                    ┌────────────────────┐
                    │ Evidence acquisition│
                    └─────────┬──────────┘
                              │
                         SHA-256/512
                              │
                    ┌─────────▼──────────┐
                    │ Immutable original │
                    │     evidence       │
                    └─────────┬──────────┘
                              │
             ┌────────────────┼────────────────┐
             │                │                │
        RFC3161 TSA      OpenTimestamps      S3 WORM
             │                │                │
             └────────────────┼────────────────┘
                              │
                    independently verifiable
```

I'd still keep another encrypted offline copy.

---

# 9. Give every item provenance metadata

This is just as important as the hashes.

Something like:

```json
{
  "evidence_id": "EVID-000184",
  "acquired_at": "2026-08-31T07:31:42Z",
  "collector": "Stuart",
  "source_type": "youtube",
  "source_url": "https://youtube.com/watch?v=...",
  "source_account": "...",
  "method": "yt-dlp + Browsertrix",
  "tool_versions": {
    "yt-dlp": "...",
    "browsertrix": "..."
  },
  "original_filename": "...",
  "notes": "Publicly accessible without authentication"
}
```

Never silently overwrite that metadata.

Corrections should be appended:

```text
collection-log.jsonl
```

rather than editing history.

---

# 10. Have a verification command anyone can run

Ultimately I would make your evidence repository capable of doing:

```bash
evidence verify EVID-000184
```

and returning something like:

```text
EVID-000184

SHA-256                PASS
SHA-512                PASS
BagIt manifest          PASS
RFC3161 timestamp       PASS
Timestamp time          2026-08-31 07:33:09 UTC
OpenTimestamps          PASS
Bitcoin proof           block XXXXXXX
S3 Object Lock          retained until 2036-08-31

Files:                  14
Modified files:         0
Missing files:          0

VERIFICATION: PASS
```

This is straightforward to build in Python.

The verification software isn't what establishes the trust; the standardized hashes, TSA signature, timestamp proof and immutable copies do.

---

# 11. One subtle privacy improvement

I would **not publish the raw SHA-256 hash of every individual short WhatsApp message**.

Something predictable like:

```text
"I never told you about the account"
```

has a relatively small enough space of plausible texts that someone could theoretically test guesses against its published digest.

Instead either timestamp your complete evidence package/manifest—which already contains lots of entropy—or use a commitment such as:

```text
file_hash = SHA256(file)

commitment =
    SHA256(
        random_256_bit_nonce
        ||
        file_hash
    )
```

Publish/timestamp:

```text
commitment
```

but keep:

```text
nonce
```

private.

Later you reveal:

```text
file
+
nonce
```

and anyone can reproduce the commitment.

OpenTimestamps itself also uses nonce-based commitments to help protect the underlying file digest from its remote timestamping infrastructure. ([GitHub][14])

---

# 12. This also has a direct evidentiary rationale

This isn't merely cryptographic neatness.

In federal court, FRE 902(14) specifically provides a mechanism for self-authenticating copied electronic data when it is authenticated through a process of digital identification and certified by a qualified person. The advisory notes explicitly identify **matching hash values** as the ordinary mechanism used for this. ([Legal Information Institute][17])

California similarly requires authentication of a writing before it can be admitted, defining authentication as evidence sufficient to support a finding that the writing is what you claim it is. ([LegInfo][18]) California also gives printed representations of computer information and digital images certain rebuttable accuracy presumptions. ([LegInfo][19])

So you're building toward an eventual expert being able to say:

> I acquired this data using this procedure.
> Its SHA-256 was X.
> It was timestamped by an independent TSA on date Y.
> The archive has remained immutable.
> I recalculated the hash today and it remains X.

That's much stronger than:

> Stuart took this screenshot in 2026.

---

# 13. And address deletion on **his** side legally too

This should happen in parallel with technical preservation.

Tell your litigation counsel **before service** that you're specifically concerned about destruction of digital evidence.

Counsel can determine the appropriate timing and scope of a formal preservation/litigation-hold notice, and whether circumstances warrant seeking a preservation order or other relief.

In federal litigation, Rule 37(e) expressly addresses electronically stored information that should have been preserved in anticipation or conduct of litigation but was lost because reasonable preservation steps weren't taken. The rule can permit remedial measures, and intentional destruction intended to deprive the other party of the evidence can support substantially more serious consequences. ([Legal Information Institute][20])

That doesn't substitute for preserving what you already possess—but it creates a **second line of defense**.

---

## What I would actually do before serving him

If this were my technical preservation checklist for a high-value civil case, the sequence would be:

1. **Freeze the current evidence set immediately.** Don't reorganize the originals first.
2. **Forensically acquire the phone** containing the important WhatsApp conversations if those conversations materially matter.
3. **Export the Gmail account/mailboxes** and retain raw MBOX/EML.
4. **Enumerate every known public URL** involving William/entities/issues in the case.
5. Submit each public URL to **Internet Archive + Perma.cc**.
6. Run every URL through **ArchiveBox or Browsertrix** locally.
7. Download every material **YouTube/video asset plus metadata, subtitles and comments**.
8. Have **Page Vault or a forensic examiner independently capture the handful of most important public items**.
9. Package the evidence into **BagIt-style evidence directories** with SHA-256 and SHA-512 manifests.
10. Timestamp the top-level manifest using **RFC 3161 + OpenTimestamps**.
11. Upload the evidence package to **S3 Object Lock Compliance/WORM storage** and an independent encrypted backup.
12. Never conduct analysis against the originals. Clone them into a **working evidence** directory.
13. Have counsel address the **preservation notice/order issue before or contemporaneously with service**, depending on litigation strategy.

That would give you a very strong architecture.

And importantly, it fits extremely well with the Obsidian investigation structure you've been building: **Obsidian should contain references and analysis; the immutable evidence store should contain the canonical bytes.** Your note might point to `EVID-000184`, while that ID resolves to an immutable package containing the original, metadata, capture artifacts, hashes and timestamp proofs.

If you want, I can next design the actual **`evidence/` directory schema + metadata JSON schema + Python `ingest`/`verify` CLI** so you can start running something like `evidence ingest whatsapp_export.zip` or `evidence ingest-url https://...` and have all of this happen automatically.

[1]: https://www.swgde.org/documents/published-complete-listing/21-f-001-best-practices-for-acquiring-online-content/?utm_source=chatgpt.com "Best Practices for Acquiring Online Content - SWGDE"
[2]: https://web.archive.org/save/ "Wayback Machine"
[3]: https://perma.cc/docs/perma-link-creation?utm_source=chatgpt.com "Perma.cc | Docs"
[4]: https://www.loc.gov/preservation/digital/formats/fdd/fdd000236.shtml?utm_source=chatgpt.com "WARC, Web ARChive file format"
[5]: https://docs.archivebox.io/latest/README.html?utm_source=chatgpt.com "Key Features — ArchiveBox 0.9.35rc302 documentation"
[6]: https://docs.browsertrix.com/user-guide/archived-items/?utm_source=chatgpt.com "Intro to Archived Items - Browsertrix Docs"
[7]: https://www.page-vault.com/webpage-capture-software/?utm_source=chatgpt.com "Legal Web Capture Software — Page Vault Browser - Page Vault"
[8]: https://github.com/yt-dlp/yt-dlp?utm_source=chatgpt.com "GitHub - yt-dlp/yt-dlp: A feature-rich command-line audio/video downloader · GitHub"
[9]: https://developers.google.com/youtube/v3/docs/videos?utm_source=chatgpt.com "Videos  |  YouTube Data API  |  Google for Developers"
[10]: https://support.google.com/mail/answer/10016932?hl=en&utm_source=chatgpt.com "Export your data from Gmail - Gmail Help"
[11]: https://www.swgde.org/documents/published-complete-listing/18-f-003-2/?utm_source=chatgpt.com "Best Practices for Mobile Device Evidence Collection & Preservation Handling and Acquisition - SWGDE"
[12]: https://www.rfc-editor.org/rfc/rfc3161 "RFC 3161: Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP) | RFC Editor"
[13]: https://knowledge.digicert.com/general-information/rfc3161-compliant-time-stamp-authority-server?utm_source=chatgpt.com "RFC3161 compliant Time Stamp Authority (TSA) server"
[14]: https://github.com/opentimestamps/opentimestamps-client?utm_source=chatgpt.com "GitHub - opentimestamps/opentimestamps-client: OpenTimestamps client · GitHub"
[15]: https://www.rfc-editor.org/info/rfc8493/?utm_source=chatgpt.com "RFC 8493: The BagIt File Packaging Format (V1.0) | RFC Editor"
[16]: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html?utm_source=chatgpt.com "Locking objects with Object Lock - Amazon Simple Storage Service"
[17]: https://www.law.cornell.edu/rules/fre/rule_902 "Rule 902. Evidence That Is Self-Authenticating | Federal Rules of Evidence | US Law | LII / Legal Information Institute"
[18]: https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=EVID&sectionNum=1400. "California Code, EVID 1400."
[19]: https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=EVID&sectionNum=1552. "California Code, EVID 1552."
[20]: https://www.law.cornell.edu/rules/frcp/rule_37 "Rule 37. Failure to Make Disclosures or to Cooperate in Discovery; Sanctions | Federal Rules of Civil Procedure | US Law | LII / Legal Information Institute"


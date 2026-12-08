# Reference-file scanning

Scans data files bound for the MIP (CSV, Excel, PDF, archives, genomic formats
and anything else a team submits) for content risks. Data files have no CVEs;
the risks are malware, hidden executables and macros, booby-trapped archives,
secrets, and content that executes when opened.

Status: engine and CLI, run locally. Not yet wired into the AWS pipeline.
Cyber approved the evidence set (inventory, findings, coverage, summary, source
verification) on 8 Dec 2026; the finding-by-finding policy is still the
provisional default.

## Run it

```bash
python3 scripts/scan-reference-files.py <folder-or-file> --out <evidence-dir> [--policy policy.json] [--workdir <scratch>]
```

Exit status: `0` PASS, `3` REVIEW (a person must look), `4` FAIL (blocked),
`2` usage error. `--workdir` must have room for the unpacked contents of any
archives.

## How it decides

1. **Inventory.** Every file, including files inside archives, gets a manifest
   row with size and SHA-256. Members are named `archive.zip!/inner/file`.
2. **Safe unpacking.** zip, tar (plain, gz, bz2, xz, Unix compress `.Z`) and single gz/bz2/xz/Z files
   are unpacked recursively. Members are streamed with a running byte count, so
   archives that lie about their sizes still stop at the limits (depth 5,
   200,000 members, ratio 200:1, 2 TiB total by default). Absolute or `../`
   paths, links, devices and encrypted members are refused and reported.
   7z, RAR and zstd are not unpacked and are reported as unchecked. `.Z` is
   read by streaming through `gzip -dc` (Python has no LZW decoder); without
   gzip it is reported as unsupported.
3. **Identification by content**, never by extension: about 40 signatures
   covering archives, OOXML and legacy Office, PDF, ELF/PE/Mach-O executables,
   scripts, Python pickle and PyTorch checkpoints, FASTA, FASTQ, VCF, BAM (also
   inside BGZF), CRAM, HDF5, Parquet, SQLite, images, HTML, JSON and CSV/TSV. A
   known extension on different content is a `TYPE_MISMATCH`. This catches the
   most common bad download: a server returning an error or maintenance web
   page that gets saved under the data file's name (seen on two real sources in
   the first sample run). HTML is not on the default allow list, so saved web
   pages always get a person's look.
4. **Checks by format.**

| Check | Applies to | Finding codes |
|---|---|---|
| Malware (ClamAV, one pass over everything unpacked) | all files | `MALWARE_DETECTED`; `MALWARE_NOT_SCANNED` when ClamAV is missing or a file exceeds its limits |
| Code-bearing types | executables, scripts, pickle, PyTorch checkpoints | `EXECUTABLE`, `SCRIPT`, `PICKLE` |
| Office (OOXML) | xlsx/xlsm, docx, pptx | `OFFICE_MACROS`, `OFFICE_EXTERNAL_LINK`, `OFFICE_EMBEDDED_OBJECT`, `OFFICE_REMOTE_TEMPLATE`, `OFFICE_DDE` |
| Office (legacy) | xls, doc, ppt (needs `oletools`) | `OFFICE_MACROS`; `LEGACY_OFFICE_UNCHECKED` without oletools |
| PDF active content | pdf | `PDF_ACTIVE_CONTENT` (JavaScript, OpenAction, Launch, EmbeddedFile ...), `PDF_ENCRYPTED` |
| Formula injection | csv, tsv (also gzipped) | `CSV_FORMULA` (cells starting `=`, `+`, `-`, `@` that are not numbers; cells of only `+`/`-`, such as DNA strand columns, are ignored) |
| Source checksums | every submitted file named in a published checksum file | `SOURCE_CHECKSUM_MISMATCH` (blocks) |
| Secrets | text, tabular and code files up to 20 GiB; not genomic data | `SECRET` (private keys, AWS keys, tokens, password assignments) |
| Allowed types | every file | `TYPE_NOT_ALLOWED` for kinds not on the allow list |
| Archives | every archive | `ARCHIVE_TRAVERSAL`, `ARCHIVE_LINK`, `ARCHIVE_SPECIAL`, `ARCHIVE_ENCRYPTED`, `ARCHIVE_LIMIT`, `ARCHIVE_CORRUPT`, `ARCHIVE_UNSUPPORTED` |

5. **Policy.** Each finding code maps to `block`, `review` or `info`
   (`package_scanner/reference_files/policy.py`). Unknown codes default to
   `review`; a file kind not on the allow list needs review. A JSON file
   overrides either:

```json
{"name": "example monthly feed", "actions": {"CSV_FORMULA": "info"}, "allowed_kinds": ["csv", "tsv", "vcf", "bam"]}
```

6. **Verdict.** A file is FAIL if any finding blocks, REVIEW if any needs
   review, otherwise PASS; the submission takes the worst file verdict.

## Evidence

| File | Contents |
|---|---|
| `manifest.csv` | Every file: path, parent archive, size, SHA-256, kind, family |
| `findings.csv` | Every finding with its policy action |
| `coverage.csv` | Every file: verdict, checks run, checks not run and why |
| `source-verification.csv` | Every submitted file: `MATCH`, `MISMATCH` or `NO_PUBLISHED_CHECKSUM` against the checksum its source published, the algorithm, both digests and which checksum file listed it |
| `summary.json` | Verdict, counts by verdict, code and kind, files not fully checked, source-verification counts, malware scanner version, the policy used |

## Source checksums

Public sources often publish checksums beside the data. Include those files in
the submission (Kym's `wget -A '*.md5'` commands already download them) and the
scanner verifies every file they name. Recognised: `x.md5` / `x.sha256` /
`x.sha512` beside `x`; folder lists named `md5checksums.txt` (NCBI genomes),
`MD5SUMS`, `SHA256SUMS` and similar; GNU (`hash  name`) and BSD
(`MD5 (name) = hash`) lines. A list naming files that were deliberately not
downloaded is normal (NCBI lists every file in an assembly folder); those are
counted as `listed_but_not_submitted`, not flagged. Files with no published
checksum are reported as such; whether that needs review is a policy choice.

Nothing passes silently: a missing scanner, a file too large for ClamAV, an
unreadable file or an unrecognised type all appear as findings and in
`coverage.csv`.

## Large files

Every step streams in 8 MB chunks; a 2 GB CSV peaked at 61 MB of memory.
Throughput was about 23 MB/s on a laptop, dominated by the formula and secrets
checks, so a 10 GB file takes minutes and a 170 GB file about two hours.
ClamAV cannot scan files above roughly 4 GB; such files are reported as
`MALWARE_NOT_SCANNED`, and how to treat them is a policy decision for Cyber.

## Open items

- Cyber's finding-by-finding criteria (which findings block, which types may
  pass). The evidence set itself is approved.
- `.LIB` and gzipped legacy Excel (`.xls.gz`) from the biobank format list are
  not yet handled specifically.
- An intake step for approved public sources: incremental sync, recording each
  file's source URL and download time, and keeping the published checksum
  files with the data.
- Files over ClamAV's ~4 GB limit: proposal for Cyber is published-checksum
  match plus format validation for genomic data.
- ClamAV and `oletools` in the scan image; offline signature database updates
  for the MIP.
- Wiring into the pipeline: its own container image and ECS task with large
  ephemeral storage, input from S3, evidence to the evidence bucket.
- Faster formula and secrets checks if large-file throughput matters.

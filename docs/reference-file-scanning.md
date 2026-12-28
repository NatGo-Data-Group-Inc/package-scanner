# Reference-file scanning

Scans data files bound for the MIP (CSV, Excel, PDF, archives, genomic formats
and anything else a team submits) for content risks. Data files have no CVEs;
the risks are malware, hidden executables and macros, booby-trapped archives,
secrets, and content that executes when opened.

Status: engine and CLI; approved-source loads run in AWS (below).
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
   2,000,000 members, ratio 200:1, 2 TiB total by default). Absolute or `../`
   paths, links, devices and encrypted members are refused and reported.
   7z, RAR and zstd are not unpacked and are reported as unchecked. `.Z` is
   read by streaming through `gzip -dc` (Python has no LZW decoder); without
   gzip it is reported as unsupported.
3. **Identification by content**, never by extension: about 40 signatures
   covering archives, OOXML and legacy Office, PDF, ELF/PE/Mach-O executables,
   scripts, Python pickle and PyTorch checkpoints, FASTA, FASTQ, VCF, BAM (also
   inside BGZF), CRAM, HDF5, Parquet, SQLite, images, HTML, JSON and CSV/TSV.
   Kraken2, DIAMOND, BLAST, LMDB, Bowtie 2, HMMER, skani and NCBI `.bna` files are recognised only when the
   counts and offsets inside them agree with the size of the file or its
   companion files (`formats.py`); anything else stays `unknown`. A
   known extension on different content is a `TYPE_MISMATCH`. This catches the
   most common bad download: a server returning an error or maintenance web
   page that gets saved under the data file's name (seen on two real sources in
   the first sample run). HTML is not on the default allow list, so saved web
   pages always get a person's look.
4. **Checks by format.**

| Check | Applies to | Finding codes |
|---|---|---|
| Malware (ClamAV, one pass over everything unpacked, then in pieces for anything over its limits) | all files | `MALWARE_DETECTED`; `MALWARE_NOT_SCANNED` when ClamAV is missing or any part of a file could not be scanned |
| Code-bearing types | executables, scripts, pickle, PyTorch checkpoints | `EXECUTABLE`, `SCRIPT`, `PICKLE`, `PICKLE_DATA_ONLY`, `PICKLE_NO_REFERENCES` |
| Office (OOXML) | xlsx/xlsm, docx, pptx | `OFFICE_MACROS`, `OFFICE_EXTERNAL_LINK`, `OFFICE_EMBEDDED_OBJECT`, `OFFICE_REMOTE_TEMPLATE`, `OFFICE_DDE` |
| Office (legacy) | xls, doc, ppt (needs `oletools`) | `OFFICE_MACROS`; `LEGACY_OFFICE_UNCHECKED` without oletools |
| PDF active content | pdf | `PDF_ACTIVE_CONTENT` (JavaScript, OpenAction, Launch, EmbeddedFile ...), `PDF_ENCRYPTED` |
| Formula injection | csv, tsv (also gzipped) | `CSV_FORMULA` (review): cells starting `=`, `+`, `-`, `@` that contain a function call, a DDE link (`\|`) or an outside reference (`!`). `FORMULA_LIKE_TEXT` (info): cells that start that way but cannot run anything, such as phone numbers. Numbers and cells of only `+`/`-` are ignored |
| Source checksums | every submitted file named in a published checksum file | `SOURCE_CHECKSUM_MISMATCH` (blocks) |
| Secrets | text, tabular and code files up to 20 GiB; not genomic data | `SECRET` (private keys, AWS keys, tokens, password assignments). In GenBank records an AWS key ID must contain a digit, because protein sequences in capitals can otherwise look like one |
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
| `summary.json` | Verdict, counts by verdict, code and kind, files not fully checked, how many files were malware-scanned whole, in pieces, by their contents, or not at all, source-verification counts, malware scanner version, the policy used |

## Source checksums

Public sources often publish checksums beside the data. Include those files in
the submission (the requesting team's `wget -A '*.md5'` commands already download them) and the
scanner verifies every file they name. Recognised: `x.md5` / `x.sha256` /
`x.sha512` beside `x`; folder lists named `md5checksums.txt` (NCBI genomes),
`MD5SUMS`, `SHA256SUMS` and similar; GNU (`hash  name`) and BSD
(`MD5 (name) = hash`) lines. A list naming files that were deliberately not
downloaded is normal (NCBI lists every file in an assembly folder); those are
counted as `listed_but_not_submitted`, not flagged. Files with no published
checksum are reported as such; whether that needs review is a policy choice.

Nothing passes silently: a missing scanner, a file that could not be fully
malware-scanned, an unreadable file or an unrecognised type all appear as findings and in
`coverage.csv`.

## Large files

Every step streams in 8 MB chunks; a 2 GB CSV peaked at 61 MB of memory.

Work runs side by side, one job per processor (`--jobs`, which needs about
1.5 GB of memory each): files are checked in separate processes, ClamAV runs as
several processes with the files split evenly between them, and the pieces of a
large file are scanned at the same time. The loader also downloads several files
at once (`--downloads`, default 4 per source) and keeps downloading while a
batch is scanned. The evidence is identical however many jobs run. ClamAV must
report a result for every file; one it says nothing about is held as
`MALWARE_NOT_SCANNED`. `summary.json` records the timings, and the load log
prints the speed of each batch.

ClamAV cannot scan more than 2 GiB of any one file, whatever its settings say.
No file passes without a malware scan, so a file over ClamAV's size or time
limits is scanned another way, recorded in `coverage.csv`. Archives holding more
than 256 MB go straight to this route, so their contents are not unpacked twice:

| Over-limit file | How it is scanned | Recorded as |
|---|---|---|
| Data file | In 1.9 GB pieces, each repeating the last 16 MB of the one before, so nothing can hide across a cut. A piece over ClamAV's total limit is cut into four smaller overlapping parts | `malware-pieces(N)` |
| Gzipped sequence data | The compressed file in pieces, then everything it unpacks to in pieces | also `malware-unpacked-pieces(N)` |
| Archive | Every file inside is scanned on its own, and the archive's own bytes in pieces. Only if it unpacked completely and everything inside was scanned | `malware-contents+pieces(N)` |
| Office, PDF, programs, pickle, 7z/RAR/zstd, encrypted | Not scanned in pieces, because ClamAV has to read these whole or they cannot be opened | held as `MALWARE_NOT_SCANNED` |

One limit of scanning in pieces: a signature that depends on the whole file (a
hash of it, or a position measured from its end) cannot match a piece. Pieces
are used only for data files, where such signatures do not apply in practice.

## Python pickle files

Loading a pickle can run code, so it is never loaded. The scanner reads the
pickle's instructions and lists every class or function it refers to.
`PICKLE_NO_REFERENCES` (info) means it refers to none at all, only numbers, text
and collections, so loading it cannot run anything.
`PICKLE_DATA_ONLY` (review) means only plain data types such as numpy arrays and
dictionaries; `PICKLE` (blocks) means anything else, or a reference that cannot
be read for certain. The last two list the references in `findings.csv`.

## Approved-source loads (AWS)

Monthly loads of public reference data run in AWS from an **approved source
list**: a JSON file, reviewed like code, naming each source's URL, which files
to take, and where they go (`config/reference-sources.example.json`). The task
only downloads from URLs on the list. It never runs shell commands from a
spreadsheet, and it refuses redirects to another host (a server's maintenance
or login page is the usual culprit).

Each load (`scripts/run-reference-load.py`, `package_scanner/reference_files/load.py`):

1. **Fetches only what changed** since the last load. The per-source state in
   `s3://<data-bucket>/state/<source>.json` records each file's index date and
   size, HTTP headers and SHA-256. Published checksum files are always fetched.
   Several files download at once. A broken download continues where it stopped
   if the source still has the same version. A file that differs from its
   published checksum is downloaded again with that checksum, up to twice,
   because sources replace files during a load; if it still differs, it is blocked.
2. **Scans in batches** (`--batch-gib`, default 200) so a multi-terabyte source
   fits on one data volume. Checksum files are fetched first and copied into
   every batch they cover, so verification doesn't depend on batch boundaries.
3. **Publishes:** files whose verdict is PASS go to
   `s3://<data-bucket>/loads/<load>/data/`. Anything REVIEW or FAIL goes to
   `.../held/` and is not recorded as loaded, so it is fetched and scanned
   again next time.
4. **Writes evidence** per batch to
   `s3://<evidence-bucket>/evidence/reference/<load>/<source>/batch-NNNN/`: the
   five approved files plus `provenance.csv` (URL, final URL, http/https,
   remote date, size, SHA-256, verdict, data or held). A load summary goes to
   `.../<load>/load-summary.json` and `loads/<load>/load-summary.json`.

Exit status: 0 PASS, 3 REVIEW (files held), 4 FAIL, 5 some downloads failed
(the rest of the load still ran), 6 ClamAV signatures could not be refreshed.

`--plan` lists what a load would fetch and roughly how big it is, without
downloading. Use it to scope a new source.

A source whose checksums live in another folder names them in `checksums`, and
the file name may hold a `*`. RefSeq does this: its catalog is
`.../refseq/release/release-catalog/release*.files.installed`.

Two source types cover data that isn't in a plain directory index:

- `"type": "s3-listing"` reads a public S3 bucket folder from the bucket's own
  listing, for example BUSCO's official copy at
  `https://busco-data.s3.amazonaws.com/lineages/`. Sizes and dates come from S3,
  so unchanged files are skipped without downloading. BUSCO's
  `file_versions.tsv` (named in `checksums`) is read as a checksum list: each
  dataset and date maps to its dated archive, matched by file name.
- `"type": "ncbi-assemblies"` takes genomes from an NCBI `assembly_summary_*.txt`
  report: every row whose `assembly_level` is listed and whose version is
  `latest`, the files named by `files` (suffixes such as `_genomic.fna.gz`) and
  that folder's `md5checksums.txt`, so each genome is checked against the
  checksum NCBI publishes for it. Folders must be on the report's own host under
  `/genomes/all/`. `"skip_identical_refseq": true` leaves out assemblies NCBI marks
  as identical to a RefSeq one; `"limit": N` takes only the first N, for a trial.
  A genome's folder name carries its version, so a genome already loaded is not
  downloaded again.

A source with `"unpack": true` is published as the files inside its archives
instead of the archives. A list such as `"unpack": ["gtdbtk_*.tar.gz"]` does
this only for the archives it names. `"leave_out": ["*.py", "*.sh"]` then drops files nobody
needs on the MIP, such as a database's install scripts. Each dropped file is
listed in `left-out.csv` with its SHA-256, its archive's SHA-256 and the rule
that matched. An archive that does not unpack cleanly, or fails its checksum, is
never unpacked this way.

A source can carry a `policy` override (`actions`, `allowed_kinds_add`) for
decisions Cyber makes about that source, such as binary index files from an
approved source with a checksum match.

### AWS resources (`deployment/cfn/reference-ecs-stack.yaml`)

Up to three ECS-on-EC2 workers (`--max-workers`; m7i.4xlarge by default: 16
processors, 64 GB), each with an encrypted 2 TB gp3 data volume at `/data`,
deleted with the instance. There are none between loads: each load gets its own
worker, which removes itself after 10 idle minutes, so nothing has to stay
connected while a load runs. To run loads side by side, start each with its own
`--load-id` and different sources (`--only`); a large source can be split into
several entries with different `include` patterns. Also: the task definition (pinned image tag), a private
TLS-only data bucket (retained if the stack is deleted), an immutable-tag ECR
repository, a log group, and a CodeBuild project that builds the image from
`git archive HEAD`. The task role can write only to the data bucket and to
`evidence/reference/` in the evidence bucket, and cannot delete.

```bash
P=AdministratorAccess-807497180525
# 1. create or update the stack, pointing the task at the commit you will build
scripts/deploy-reference-ecs-cfn.sh --profile $P --expected-account-id 807497180525 --image-tag $(git rev-parse --short=7 HEAD)
# 2. build and push that commit's image in CodeBuild (no local Docker)
scripts/build-reference-image.sh --profile $P
# 3. run a load (--no-wait returns at once); the worker switches itself off afterwards
scripts/start-reference-load.sh --profile $P --sources sources.json --load-id 2026-12 [--only id1,id2]
```

## Open items

- Cyber's finding-by-finding criteria (which findings block, which types may
  pass). The evidence set itself is approved.
- `.LIB` and gzipped legacy Excel (`.xls.gz`) from the biobank format list are
  not yet handled specifically.
- The final approved source list: the revised list (28 sources) is pending Cyber
  approval; GenBank is still to come. VFDB sits behind an anti-bot firewall and
  cannot be fetched automatically.
- A schedule for monthly loads (today they are started by hand).
- NCBI GenBank genomes: a recursive listing of genomes/all/GCA is millions of
  folders; enumerating from assembly_summary_genbank.txt would be faster.
- Cyber's view on scanning in pieces, and on `PICKLE_DATA_ONLY` files.
- ClamAV and `oletools` in the scan image; offline signature database updates
  for the MIP.
- Wiring into the pipeline: its own container image and ECS task with large
  ephemeral storage, input from S3, evidence to the evidence bucket.
- Faster formula and secrets checks if large-file throughput matters.

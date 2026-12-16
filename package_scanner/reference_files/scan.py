"""Scan a reference-file submission: inventory, unpack, identify, check, decide, report.

    result = scan_submission(Path("incoming"), Path("out"))

Writes to the output directory:
  manifest.csv   every file, including those found inside archives (path, size, sha256, type)
  findings.csv   every finding with the action the policy assigns
  coverage.csv   for every file, which checks ran and which did not, and why
  source-verification.csv
                 every submitted file checked against the checksums its source
                 published (MATCH, MISMATCH, NO_PUBLISHED_CHECKSUM, CHECKSUM_FILE)
  summary.json   overall verdict, counts, policy, tool versions
"""
from __future__ import annotations

import csv
import datetime
import gzip
import hashlib
import json
import multiprocessing
import tempfile
import time
import zlib
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from . import checks, extract, sources
from .identify import FileType, extension_mismatch, identify
from .policy import Policy, verdict_for

TOOL_VERSION = "0.6"
SPLITTABLE = {"zip", "tar", "gzip", "bzip2", "xz", "compress"}


@dataclass
class FileRecord:
    path: str                  # relative to the submission; members as archive.tar!/inner/file
    size: int
    sha256: str
    file_type: FileType
    parent: str = ""
    md5: str = ""
    findings: list[checks.Finding] = field(default_factory=list)
    ran: list[str] = field(default_factory=list)
    skipped: dict[str, str] = field(default_factory=dict)


def hash_file(path: Path, algorithms: tuple[str, ...] = ("sha256", "md5")) -> dict[str, str]:
    """Hash a file once for several algorithms (md5 is what most sources publish)."""
    digests = {name: hashlib.new(name) for name in algorithms}
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(checks.CHUNK)
            if not chunk:
                break
            for digest in digests.values():
                digest.update(chunk)
    return {name: digest.hexdigest() for name, digest in digests.items()}


def sha256_file(path: Path) -> str:
    return hash_file(path, ("sha256",))["sha256"]


@dataclass
class Item:
    """One file waiting to be checked."""
    real: Path
    display: str
    parent: str = ""
    depth: int = 0


class FileChecker:
    """Inventories, unpacks and checks one file at a time. Runs in the scanner's process or in a worker."""

    def __init__(self, policy: Policy, limits: extract.Limits, workdir: Path, budget: extract.Budget):
        self.policy = policy
        self.limits = limits
        self.workdir = workdir
        self.budget = budget

    def process(self, item: Item) -> tuple[FileRecord, list[Item]]:
        """Return the file's record and the files unpacked from it, which are then processed the same way."""
        real, display, parent, depth = item.real, item.display, item.parent, item.depth
        ft = identify(real)
        size = real.stat().st_size
        digests = hash_file(real)
        record = FileRecord(display, size, digests["sha256"], ft, parent, md5=digests["md5"])

        mismatch = extension_mismatch(real, ft)
        if ft.kind == "empty" and parent:
            record.findings.append(checks.Finding("EMPTY_FILE", "zero-byte file inside an archive"))
        elif mismatch:
            record.findings.append(checks.Finding("TYPE_MISMATCH", mismatch))

        container = ft.kind in SPLITTABLE or (ft.detail.startswith("gzip") and ft.family in {"tabular", "text"})
        if container:
            return record, self.unpack(real, record, ft, display, depth)
        if ft.kind in {"7z", "rar", "zstd"}:
            record.findings.append(checks.Finding("ARCHIVE_UNSUPPORTED", f"{ft.kind} archives are not unpacked; contents unchecked"))
        self.check_file(real, record, ft)
        return record, []

    def unpack(self, real: Path, record: FileRecord, ft: FileType, display: str, depth: int) -> list[Item]:
        record.ran.append("unpack")
        if depth >= self.limits.max_depth:
            record.findings.append(checks.Finding("ARCHIVE_LIMIT", f"nested deeper than {self.limits.max_depth} levels; not unpacked"))
            return []
        target = Path(tempfile.mkdtemp(prefix="unpack-", dir=self.workdir))
        try:
            if ft.kind == "zip":
                result = extract.extract_zip(real, target, self.budget, self.limits)
            elif ft.kind == "tar":
                result = extract.extract_tar(real, target, self.budget, self.limits, unix_compress=ft.detail.startswith("compress"))
            else:
                result = extract.decompress_single(real, "gzip" if ft.detail.startswith("gzip") else ft.kind, target, self.budget, self.limits)
        except extract.LimitExceeded as error:
            record.findings.append(checks.Finding("ARCHIVE_LIMIT", str(error)))
            return []
        for issue in result.issues:
            record.findings.append(checks.Finding(issue.code, issue.message, issue.member))
        inside = []
        for member in sorted(result.extracted):
            if not extract.is_within(member, target):
                record.findings.append(checks.Finding("ARCHIVE_TRAVERSAL", "member resolved outside the unpack directory", str(member)))
                continue
            inside.append(Item(member, f"{display}!/{member.relative_to(target).as_posix()}", display, depth + 1))
        return inside

    # -- per-file checks ---------------------------------------------------------
    def check_file(self, real: Path, record: FileRecord, ft: FileType) -> None:
        result = checks.CheckResult()
        if ft.family == "code":
            checks.check_code(ft, result, real)
        elif ft.kind in {"xlsx", "docx", "pptx", "ooxml"}:
            checks.check_ooxml(real, result)
        elif ft.kind == "ole2":
            checks.check_ole2(real, result)
        elif ft.kind == "pdf":
            checks.check_pdf(real, result)
        if ft.kind in {"csv", "tsv"}:
            opener = (lambda: gzip.open(real, "rb")) if ft.detail.startswith("gzip") else None
            checks.check_tabular(real, ft, result, opener)
        if ft.family in {"text", "tabular", "code", "genomic"} and not ft.detail.startswith("gzip"):
            checks.check_secrets(real, ft, result, record.size)   # records its own skip reason for genomic data
        if ft.kind not in self.policy.allowed_kinds and ft.family != "code":
            result.findings.append(checks.Finding("TYPE_NOT_ALLOWED", f"{ft.kind} is not on the list of types allowed to pass automatically"))
        record.findings.extend(result.findings)
        record.ran.extend(result.ran)
        record.skipped.update(result.skipped)


_worker: FileChecker | None = None      # set once in each worker process


def _start_worker(policy: Policy, limits: extract.Limits, workdir: Path, counter) -> None:
    global _worker
    _worker = FileChecker(policy, limits, workdir, extract.SharedBudget(limits, counter))


def _process_in_worker(item: Item) -> tuple[FileRecord, list[Item]]:
    return _worker.process(item)


class Scanner:
    def __init__(self, policy: Policy, limits: extract.Limits, malware: checks.MalwareScanner, workdir: Path, jobs: int = 1):
        self.policy = policy
        self.limits = limits
        self.malware = malware
        self.workdir = workdir
        self.jobs = max(1, jobs)
        self.records: list[FileRecord] = []
        self.timings: dict = {}
        self.on_disk: dict[str, Path] = {}     # display path -> real path (for the malware pass)

    # -- inventory and recursion ------------------------------------------------
    def add_all(self, items: list[Item]) -> None:
        """Check every file and everything unpacked from it, `jobs` at a time. Reports keep one order however many run."""
        done: dict[str, tuple[FileRecord, list[Item]]] = {}
        if self.jobs == 1:
            checker = FileChecker(self.policy, self.limits, self.workdir, extract.Budget(self.limits))
            todo = list(items)
            while todo:
                item = todo.pop()
                done[item.display] = checker.process(item)
                todo.extend(done[item.display][1])
        elif items:
            context = multiprocessing.get_context("spawn")       # downloads may be running in threads; fork is unsafe then
            counter = context.Value("q", 0)
            with ProcessPoolExecutor(self.jobs, mp_context=context, initializer=_start_worker,
                                     initargs=(self.policy, self.limits, self.workdir, counter)) as pool:
                todo, running = list(reversed(items)), {}
                while todo or running:
                    while todo and len(running) < self.jobs * 4:     # an archive can hold hundreds of thousands of files
                        item = todo.pop()
                        running[pool.submit(_process_in_worker, item)] = item
                    finished, _ = wait(running, return_when=FIRST_COMPLETED)
                    for future in finished:
                        item = running.pop(future)
                        done[item.display] = future.result()
                        todo.extend(reversed(done[item.display][1]))
        stack = list(reversed(items))
        while stack:
            item = stack.pop()
            record, inside = done[item.display]
            self.records.append(record)
            self.on_disk[item.display] = item.real
            stack.extend(reversed(inside))

    # -- malware pass over everything on disk ------------------------------------
    def malware_pass(self) -> None:
        """ClamAV over every file it can take whole, then the rest another way.

        Over ClamAV's size or time limits, a data file is scanned in overlapping pieces. An archive passes
        only if it was fully unpacked, everything inside was scanned, and its own bytes were scanned in pieces."""
        records = {r.path: r for r in self.records}
        display_of = {real: display for display, real in self.on_disk.items()}
        unpacked: dict[str, int] = {}                            # archive -> bytes found directly inside it
        for record in self.records:
            unpacked[record.parent] = unpacked.get(record.parent, 0) + record.size
        too_big = {real: checks.SIZE_LIMITS[0] for real, display in display_of.items()
                   if records[display].size > checks.WHOLE_FILE_MAX_BYTES
                   or unpacked.get(display, 0) > checks.ARCHIVE_WHOLE_MAX_BYTES}
        infected, unscanned = self.malware.scan_files([real for real in display_of if real not in too_big], self.workdir)
        unscanned.update(too_big)
        over: dict[int, list[tuple[str, str]]] = {}
        for real, display in display_of.items():
            record = records[display]
            if real in infected:
                record.findings.append(checks.Finding("MALWARE_DETECTED", f"ClamAV: {infected[real]}"))
            if real in unscanned:
                over.setdefault(display.count("!/"), []).append((display, unscanned[real]))
            else:
                record.ran.append("malware")
        for depth in sorted(over, reverse=True):                 # contents before the archive they came from
            with ThreadPoolExecutor(self.jobs) as pool:
                list(pool.map(lambda job: self.scan_over_limit(records[job[0]], job[1]), over[depth]))

    def scan_over_limit(self, record: FileRecord, signature: str) -> None:
        real = self.on_disk[record.path]
        whole = lambda: open(real, "rb")  # noqa: E731
        gzipped = record.file_type.detail.startswith("gzip")
        if "unpack" in record.ran and signature.startswith("Heuristics.Limits.Exceeded"):
            inside = [r for r in self.records if r.path.startswith(record.path + "!/")]
            infected = [r.path for r in inside if any(f.code == "MALWARE_DETECTED" for f in r.findings)]
            if infected:
                record.findings.append(checks.Finding("MALWARE_DETECTED", f"{len(infected)} infected file(s) inside", infected[0]))
            if any(f.code.startswith("ARCHIVE_") for r in [record, *inside] for f in r.findings):
                problem = f"{signature}; archive not fully unpacked"
            elif not inside or any("malware" in r.skipped for r in inside):
                problem = f"{signature}; contents not fully scanned"
            else:
                problem = self.run_pieces(record, whole, "malware-contents+pieces", unpack=False)
        elif signature not in checks.SIZE_LIMITS:
            problem = signature
        elif record.file_type.family in {"archive", "compressed"}:
            problem = f"{signature}; contents not unpacked"
        elif record.file_type.family in {"office", "pdf", "code"}:
            problem = f"{signature}; this type must be scanned whole"
        else:
            problem = self.run_pieces(record, whole, "malware-pieces", unpack=not gzipped)
            if not problem and gzipped:                                              # and what it unpacks to
                problem = self.run_pieces(record, lambda: gzip.open(real, "rb"), "malware-unpacked-pieces")
        if problem:
            record.skipped["malware"] = f"not fully scanned ({problem})"
            record.findings.append(checks.Finding("MALWARE_NOT_SCANNED", f"ClamAV could not fully scan: {problem}"))

    def run_pieces(self, record: FileRecord, opener, label: str, unpack: bool = True) -> str | None:
        try:
            with opener() as stream:
                pieces, signature, problem = self.malware.scan_in_pieces(stream, self.workdir, unpack)
        except (OSError, EOFError, zlib.error) as error:
            return f"could not be read in pieces: {error}"
        if signature:
            record.findings.append(checks.Finding("MALWARE_DETECTED", f"ClamAV: {signature}", f"in piece {pieces}"))
        if not problem:
            record.ran.append(f"{label}({pieces})")
        return problem


def scan_submission(source: Path, out_dir: Path, policy: Policy | None = None,
                    limits: extract.Limits | None = None, malware: checks.MalwareScanner | None = None,
                    workdir: Path | None = None, jobs: int = 1) -> dict:
    source = Path(source)
    policy = policy or Policy()
    limits = limits or extract.Limits()
    malware = malware or checks.MalwareScanner.detect()
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    started = datetime.datetime.now(datetime.timezone.utc)

    with tempfile.TemporaryDirectory(prefix="refscan-", dir=workdir) as tmp:
        scanner = Scanner(policy, limits, malware, Path(tmp), jobs)
        clock = time.monotonic()
        if source.is_dir():
            files = sorted(p for p in source.rglob("*") if p.is_file() and not p.is_symlink())
            for link in sorted(p for p in source.rglob("*") if p.is_symlink()):
                scanner.records.append(FileRecord(link.relative_to(source).as_posix(), 0, "", FileType("link", "unknown"),
                                                  findings=[checks.Finding("ARCHIVE_LINK", "symbolic link in submission not followed")]))
            submitted = [(path, path.relative_to(source).as_posix()) for path in files]
        else:
            submitted = [(source, source.name)]
        scanner.add_all([Item(real, rel) for real, rel in submitted])
        checked = time.monotonic()
        scanner.malware_pass()
        scanner.timings = {"jobs": jobs, "file_checks_seconds": round(checked - clock, 1),
                           "malware_scan_seconds": round(time.monotonic() - checked, 1)}
        verification = verify_sources(scanner, submitted)
        summary = write_reports(scanner, out_dir, source, policy, malware, started, verification)
    return summary


def verify_sources(scanner: Scanner, submitted: list[tuple[Path, str]]) -> dict:
    """Check each submitted file against any checksum the submission's checksum files publish for it."""
    expected = sources.collect_expected(submitted)
    real_by_rel = dict((rel, real) for real, rel in submitted)
    records = {r.path: r for r in scanner.records if not r.parent}
    rows = []
    for rel in sorted(real_by_rel):
        record = records.get(rel)
        if record is None:
            continue
        if sources.checksum_algorithm(PurePosixPath(rel)):
            rows.append({"path": rel, "status": "CHECKSUM_FILE", "algorithm": "", "published": "", "computed": "", "listed_in": ""})
            continue
        entry = sources.lookup(expected, rel)
        if entry is None:
            rows.append({"path": rel, "status": "NO_PUBLISHED_CHECKSUM", "algorithm": "", "published": "", "computed": "", "listed_in": ""})
            continue
        if entry.algorithm == "sha256":
            computed = record.sha256
        elif entry.algorithm == "md5":
            computed = record.md5
        else:
            computed = hash_file(real_by_rel[rel], (entry.algorithm,))[entry.algorithm]
        status = "MATCH" if computed == entry.digest else "MISMATCH"
        if status == "MISMATCH":
            record.findings.append(checks.Finding(
                "SOURCE_CHECKSUM_MISMATCH", f"{entry.algorithm} differs from the checksum published in {entry.listed_in}",
                f"published {entry.digest}, computed {computed}"))
        record.ran.append("source-checksum")
        rows.append({"path": rel, "status": status, "algorithm": entry.algorithm, "published": entry.digest,
                     "computed": computed, "listed_in": entry.listed_in})
    listed_not_submitted = sorted(k for k in set(expected) - set(real_by_rel) if not k.startswith("*/"))
    return {"rows": rows, "listed_not_submitted": listed_not_submitted}


def write_reports(scanner: Scanner, out_dir: Path, source: Path, policy: Policy,
                  malware: checks.MalwareScanner, started: datetime.datetime,
                  verification: dict | None = None) -> dict:
    records = scanner.records
    verification = verification or {"rows": [], "listed_not_submitted": []}
    with open(out_dir / "source-verification.csv", "w", newline="", encoding="utf-8") as handle:
        w = csv.DictWriter(handle, fieldnames=["path", "status", "algorithm", "published", "computed", "listed_in"])
        w.writeheader()
        w.writerows(verification["rows"])
    by_status: dict[str, int] = {}
    for row in verification["rows"]:
        by_status[row["status"]] = by_status.get(row["status"], 0) + 1
    with open(out_dir / "manifest.csv", "w", newline="", encoding="utf-8") as handle:
        w = csv.writer(handle)
        w.writerow(["path", "parent", "size_bytes", "sha256", "kind", "family", "detail"])
        for r in records:
            w.writerow([r.path, r.parent, r.size, r.sha256, r.file_type.kind, r.file_type.family, r.file_type.detail])

    file_verdicts = {}
    with open(out_dir / "findings.csv", "w", newline="", encoding="utf-8") as handle:
        w = csv.writer(handle)
        w.writerow(["path", "code", "action", "message", "detail"])
        for r in records:
            actions = []
            for f in r.findings:
                action = policy.action(f.code)
                actions.append(action)
                w.writerow([r.path, f.code, action, f.message, f.detail])
            file_verdicts[r.path] = verdict_for(actions)

    with open(out_dir / "coverage.csv", "w", newline="", encoding="utf-8") as handle:
        w = csv.writer(handle)
        w.writerow(["path", "kind", "verdict", "checks_run", "checks_not_run"])
        for r in records:
            w.writerow([r.path, r.file_type.kind, file_verdicts[r.path], ";".join(sorted(set(r.ran))),
                        "; ".join(f"{k}: {v}" for k, v in sorted(r.skipped.items()))])

    counts = {"files": len(records), "bytes": sum(r.size for r in records)}
    by_verdict: dict[str, int] = {}
    for v in file_verdicts.values():
        by_verdict[v] = by_verdict.get(v, 0) + 1
    by_code: dict[str, int] = {}
    for r in records:
        for f in r.findings:
            by_code[f.code] = by_code.get(f.code, 0) + 1
    by_kind: dict[str, int] = {}
    for r in records:
        by_kind[r.file_type.kind] = by_kind.get(r.file_type.kind, 0) + 1
    not_fully_checked = sorted({r.path for r in records if r.skipped})
    def scanned(label: str) -> int:
        return sum("malware" not in r.skipped and any(x.startswith(label) for x in r.ran) for r in records)

    malware_scan = {
        "scanned_whole": sum("malware" in r.ran for r in records),
        "scanned_in_pieces": scanned("malware-pieces"),
        "scanned_by_contents_and_pieces": scanned("malware-contents+pieces"),
        "not_scanned": sum("malware" in r.skipped for r in records),
    }
    summary = {
        "tool": "reference-file-scanner", "tool_version": TOOL_VERSION,
        "source": str(source),
        "started_at": started.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "finished_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "verdict": verdict_for([{"PASS": "info", "REVIEW": "review", "FAIL": "block"}[v] for v in file_verdicts.values()]),
        "counts": counts, "files_by_verdict": by_verdict, "findings_by_code": dict(sorted(by_code.items())),
        "files_by_kind": dict(sorted(by_kind.items())),
        "coverage": {"files_not_fully_checked": len(not_fully_checked), "examples": not_fully_checked[:20]},
        "malware_scan": malware_scan,
        "timings": scanner.timings,
        "source_verification": {"by_status": dict(sorted(by_status.items())),
                                "listed_but_not_submitted": len(verification["listed_not_submitted"])},
        "malware_scanner": malware.version or ("not installed" if not malware.binary else "clamscan"),
        "policy": policy.to_dict(),
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary

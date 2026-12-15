"""Per-format checks. Each streams its file and returns findings; the policy decides what they mean.

Every check reports what it covered, so the coverage table can show, for each
file, which checks ran and which could not (and why).
"""
from __future__ import annotations

import csv
import io
import pickletools
import re
import shutil
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from .identify import FileType

CHUNK = 8 * 1024 * 1024


@dataclass
class Finding:
    code: str
    message: str
    detail: str = ""


@dataclass
class CheckResult:
    findings: list[Finding] = field(default_factory=list)
    ran: list[str] = field(default_factory=list)
    skipped: dict[str, str] = field(default_factory=dict)   # check -> reason


# ---------------------------------------------------------------- code-bearing types

# What a pickle of plain numbers, arrays and collections refers to. Everything else is treated as code.
PICKLE_DATA_REFERENCES = {
    "collections OrderedDict", "collections defaultdict", "_codecs encode",
    "builtins set", "builtins frozenset", "builtins list", "builtins dict", "builtins tuple", "builtins int",
    "builtins float", "builtins str", "builtins bytes", "builtins bytearray", "builtins complex",
    "datetime datetime", "datetime date", "datetime timedelta",
    "numpy dtype", "numpy ndarray",
    "numpy.core.multiarray scalar", "numpy.core.multiarray _reconstruct",
    "numpy._core.multiarray scalar", "numpy._core.multiarray _reconstruct",
}
PICKLE_REFERENCES_LISTED = 50


def pickle_references(path: Path) -> tuple[set[str], list[str]]:
    """Every class or function a pickle would load, read from its instructions without running them.

    Returns (references, problems). A reference whose name cannot be read for certain is a
    problem, never ignored: only a name pushed by the two instructions right before the
    reference counts, so a pickle cannot show one name and load another.
    """
    references: set[str] = set()
    problems: list[str] = []
    with open(path, "rb") as handle:
        while True:
            start = handle.tell()
            if not handle.read(1):
                break
            handle.seek(start)
            memo: dict[int, str | None] = {}
            recent: list[str | None] = []          # what the latest instructions pushed; None = not a plain string
            try:
                for op, arg, _pos in pickletools.genops(handle):
                    name = op.name
                    if name in {"PROTO", "FRAME"}:
                        continue
                    if name == "MEMOIZE":
                        memo[len(memo)] = recent[-1] if recent else None
                        continue
                    if name in {"PUT", "BINPUT", "LONG_BINPUT"}:
                        memo[arg] = recent[-1] if recent else None
                        continue
                    pushed = None
                    if name in {"GLOBAL", "INST"}:
                        references.add(arg)
                    elif name == "STACK_GLOBAL":
                        if len(recent) == 2 and None not in recent:
                            references.add(" ".join(recent))
                        else:
                            problems.append("a reference whose name is built at load time")
                    elif name in {"EXT1", "EXT2", "EXT4"}:
                        problems.append("a reference through the extension registry")
                    elif name in {"PERSID", "BINPERSID"}:
                        problems.append("a reference to an outside object")
                    elif name in {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE"}:
                        pushed = arg
                    elif name in {"GET", "BINGET", "LONG_BINGET"}:
                        pushed = memo.get(arg)
                    recent = (recent + [pushed])[-2:]
                    if len(problems) >= PICKLE_REFERENCES_LISTED or len(references) >= 10_000:
                        return references, problems
            except Exception as error:             # pickletools raises many types on malformed input
                problems.append(f"instructions could not be read ({type(error).__name__})")
                break
    return references, problems


def check_pickle(path: Path, ft: FileType, result: CheckResult) -> None:
    """Pickles can run code when loaded. Report exactly what this one would load."""
    result.ran.append("pickle-contents")
    references, problems = pickle_references(path)
    outside = sorted(references - PICKLE_DATA_REFERENCES)
    if outside or problems:
        listed = outside[:PICKLE_REFERENCES_LISTED] + sorted(set(problems))
        result.findings.append(Finding("PICKLE", f"serialized Python objects that can run code when loaded ({ft.detail})",
                                       "refers to: " + "; ".join(listed)))
    else:
        used = ", ".join(r.replace(" ", ".") for r in sorted(references)) or "nothing"
        result.findings.append(Finding("PICKLE_DATA_ONLY", f"{ft.detail}; inspected without loading it: plain data only",
                                       f"refers to: {used}"))


def check_code(ft: FileType, result: CheckResult, path: Path | None = None) -> None:
    result.ran.append("code-type")
    if ft.kind == "executable":
        result.findings.append(Finding("EXECUTABLE", f"executable program ({ft.detail})"))
    elif ft.kind == "script":
        result.findings.append(Finding("SCRIPT", "script with an interpreter line (#!)"))
    elif ft.kind == "pickle" and path is not None:
        check_pickle(path, ft, result)
    elif ft.kind in {"pickle", "pytorch-model"}:
        result.findings.append(Finding("PICKLE", f"serialized Python objects run code when loaded ({ft.detail})"))


# ---------------------------------------------------------------- Office

OOXML_DDE = re.compile(rb"DDEAUTO|\bDDE\b|ddeService|<ddeLink", re.I)


def check_ooxml(path: Path, result: CheckResult) -> None:
    result.ran.append("office")
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            macros = [n for n in names if n.lower().endswith("vbaproject.bin")]
            if macros:
                result.findings.append(Finding("OFFICE_MACROS", "contains VBA macros", ", ".join(macros)))
            ext_links = [n for n in names if "externallink" in n.lower()]
            if ext_links:
                result.findings.append(Finding("OFFICE_EXTERNAL_LINK", "links to external workbooks", ", ".join(ext_links[:5])))
            embedded = [n for n in names if "/embeddings/" in n.lower() or "oleobject" in n.lower()]
            if embedded:
                result.findings.append(Finding("OFFICE_EMBEDDED_OBJECT", "contains embedded OLE objects", ", ".join(embedded[:5])))
            for name in names:
                if name.endswith(".rels"):
                    data = zf.read(name)
                    if b'TargetMode="External"' in data and b"attachedTemplate" in data:
                        result.findings.append(Finding("OFFICE_REMOTE_TEMPLATE", "loads a remote template", name))
                if name.endswith(".xml") and (name.startswith(("xl/", "word/"))):
                    with zf.open(name) as handle:
                        if OOXML_DDE.search(handle.read(16 * 1024 * 1024)):
                            result.findings.append(Finding("OFFICE_DDE", "dynamic data exchange (DDE) field", name))
                            break
    except (zipfile.BadZipFile, OSError) as error:
        result.findings.append(Finding("UNREADABLE", f"Office file could not be read: {error}"))


def check_ole2(path: Path, result: CheckResult) -> None:
    """Legacy .xls/.doc/.ppt: use oletools if installed, otherwise report the gap."""
    try:
        from oletools.olevba import VBA_Parser  # type: ignore
    except ImportError:
        result.skipped["office-legacy"] = "oletools not installed"
        result.findings.append(Finding("LEGACY_OFFICE_UNCHECKED", "legacy Office file not inspected for macros (oletools missing)"))
        return
    result.ran.append("office-legacy")
    parser = VBA_Parser(str(path))
    try:
        if parser.detect_vba_macros():
            result.findings.append(Finding("OFFICE_MACROS", "contains VBA macros (legacy format)"))
    finally:
        parser.close()


# ---------------------------------------------------------------- PDF

PDF_KEYWORDS = [b"/JavaScript", b"/JS", b"/OpenAction", b"/AA", b"/Launch", b"/EmbeddedFile", b"/RichMedia", b"/XFA", b"/SubmitForm", b"/GoToR"]


def check_pdf(path: Path, result: CheckResult) -> None:
    result.ran.append("pdf-active-content")
    found: set[bytes] = set()
    encrypted = False
    tail = b""
    pattern = re.compile(b"(" + b"|".join(re.escape(k) for k in PDF_KEYWORDS + [b"/Encrypt"]) + rb")(?![A-Za-z])")
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(CHUNK)
            if not chunk:
                break
            data = tail + chunk
            for match in pattern.finditer(data):
                if match.group(1) == b"/Encrypt":
                    encrypted = True
                else:
                    found.add(match.group(1))
            tail = data[-32:]
    if found:
        result.findings.append(Finding("PDF_ACTIVE_CONTENT", "active or auto-run content markers",
                                       ", ".join(sorted(k.decode() for k in found))))
    if encrypted:
        result.findings.append(Finding("PDF_ENCRYPTED", "encrypted PDF: content could not be inspected"))


# ---------------------------------------------------------------- CSV / TSV

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
# A cell of only signs ("+", "-", "--") is not evaluated by spreadsheets; genomic
# tables use "+"/"-" for DNA strand and "-" for missing values.
SIGN_ONLY = re.compile(r"^[+-]+$")
NUMERIC = re.compile(r"^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$")


def check_tabular(path: Path, ft: FileType, result: CheckResult, opener=None) -> None:
    """Cells that a spreadsheet would execute as a formula when the file is opened."""
    result.ran.append("formula-injection")
    delimiter = "\t" if ft.kind == "tsv" else ","
    hits, first = 0, []
    raw = opener() if opener else open(path, "rb")
    with raw, io.TextIOWrapper(raw, encoding="utf-8", errors="replace", newline="") as text:
        csv.field_size_limit(16 * 1024 * 1024)
        try:
            for row_number, row in enumerate(csv.reader(text, delimiter=delimiter), start=1):
                for col_number, cell in enumerate(row, start=1):
                    if cell and cell.startswith(FORMULA_PREFIXES) and not NUMERIC.match(cell.strip()) and not SIGN_ONLY.match(cell):
                        hits += 1
                        if len(first) < 5:
                            first.append(f"row {row_number} col {col_number}: {cell[:40]!r}")
        except csv.Error as error:
            result.findings.append(Finding("UNREADABLE", f"tabular file could not be parsed: {error}"))
    if hits:
        result.findings.append(Finding("CSV_FORMULA", f"{hits} cell(s) would be treated as formulas by a spreadsheet",
                                       "; ".join(first)))


# ---------------------------------------------------------------- secrets

SECRET_PATTERNS = {
    "private key": re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY( BLOCK)?-----"),
    "AWS access key id": re.compile(rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(rb"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "Slack token": re.compile(rb"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    "password assignment": re.compile(rb"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key)\s*[:=]\s*['\"]?[^\s'\"]{8,}"),
}
SECRET_SCAN_MAX_BYTES = 20 * 1024 ** 3   # skip secret scanning above 20 GiB of text; reported in coverage


def check_secrets(path: Path, ft: FileType, result: CheckResult, size: int) -> None:
    if ft.family == "genomic":
        result.skipped["secrets"] = "not applied to genomic sequence data"
        return
    if size > SECRET_SCAN_MAX_BYTES:
        result.skipped["secrets"] = f"file larger than {SECRET_SCAN_MAX_BYTES // 1024 ** 3} GiB"
        return
    result.ran.append("secrets")
    found: dict[str, int] = {}
    tail = b""
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(CHUNK)
            if not chunk:
                break
            data = tail + chunk
            for label, pattern in SECRET_PATTERNS.items():
                count = len(pattern.findall(data))
                if count:
                    found[label] = found.get(label, 0) + count
            tail = data[-256:]
    for label, count in sorted(found.items()):
        result.findings.append(Finding("SECRET", f"possible {label}", f"{count} match(es)"))


# ---------------------------------------------------------------- malware

# ClamAV cannot scan more than 2 GiB - 1 byte of any file, whatever its settings say.
PIECE_BYTES = 1_900_000_000
# Each piece repeats the end of the one before, so nothing can hide across a cut.
PIECE_OVERLAP = 16 * 1024 * 1024
SIZE_LIMITS = ("Heuristics.Limits.Exceeded.MaxFileSize", "Heuristics.Limits.Exceeded.MaxScanSize",
               "Heuristics.Limits.Exceeded.MaxScanTime")


@dataclass
class MalwareScanner:
    """Runs ClamAV once over a directory, then again in pieces on whatever was over its limits.
    Files it could not fully scan are reported, not passed."""
    binary: str | None = None
    max_filesize: str = "2000M"
    version: str = ""
    piece_bytes: int = PIECE_BYTES
    piece_overlap: int = PIECE_OVERLAP

    @classmethod
    def detect(cls) -> "MalwareScanner":
        binary = shutil.which("clamscan")
        scanner = cls(binary)
        if binary:
            try:
                scanner.version = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=60).stdout.strip()
            except (OSError, subprocess.SubprocessError):
                scanner.version = "unknown"
        return scanner

    def scan_tree(self, root: Path) -> tuple[dict[str, str], dict[str, str], str | None]:
        """Return ({path: signature}, {path: reason not fully scanned}, error)."""
        if not self.binary:
            return {}, {}, "ClamAV (clamscan) not installed"
        cmd = [self.binary, "--recursive", "--infected", "--no-summary", "--stdout",
               f"--max-filesize={self.max_filesize}", f"--max-scansize={self.max_filesize}",
               "--alert-exceeds-max=yes", "--alert-encrypted=yes", str(root)]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True)
        except OSError as error:
            return {}, {}, f"ClamAV failed to run: {error}"
        if proc.returncode not in (0, 1):
            return {}, {}, f"ClamAV error (exit {proc.returncode}): {proc.stderr.strip()[:300]}"
        infected, limited = {}, {}
        for line in proc.stdout.splitlines():
            if not line.endswith(" FOUND") or ": " not in line:
                continue
            path, signature = line[: -len(" FOUND")].rsplit(": ", 1)
            if signature.startswith("Heuristics.Limits.Exceeded") or signature.startswith("Heuristics.Encrypted"):
                limited[path] = signature
            else:
                infected[path] = signature
        return infected, limited, None

    def scan_in_pieces(self, stream, workdir: Path, unpack: bool = True) -> tuple[int, str | None, str | None]:
        """Scan every byte of a stream in overlapping pieces; return (pieces, signature, problem).

        With unpack=False ClamAV does not open archives, for an archive whose contents are scanned separately."""
        if not self.binary:
            return 0, None, "ClamAV (clamscan) not installed"
        if not 0 <= self.piece_overlap < self.piece_bytes:
            raise ValueError("piece overlap must be smaller than the piece")
        pieces, tail = 0, b""
        with tempfile.TemporaryDirectory(prefix="pieces-", dir=workdir) as tmp:
            piece = Path(tmp) / "piece"
            while True:
                size, fresh = len(tail), 0
                with open(piece, "wb") as out:
                    out.write(tail)
                    while size < self.piece_bytes:
                        chunk = stream.read(min(CHUNK, self.piece_bytes - size))
                        if not chunk:
                            break
                        out.write(chunk)
                        size += len(chunk)
                        fresh += len(chunk)
                if pieces and not fresh:
                    return pieces, None, None
                cmd = [self.binary, "--infected", "--no-summary", "--stdout", f"--max-filesize={self.max_filesize}",
                       f"--max-scansize={self.max_filesize}", "--max-scantime=0", "--alert-exceeds-max=yes"]
                if not unpack:
                    cmd.append("--scan-archive=no")
                proc = subprocess.run(cmd + [str(piece)], capture_output=True, text=True)
                pieces += 1
                found = [line[: -len(" FOUND")].rsplit(": ", 1)[-1] for line in proc.stdout.splitlines() if line.endswith(" FOUND")]
                malware = [s for s in found if not s.startswith("Heuristics.Limits.Exceeded")]
                if malware:
                    return pieces, malware[0], None
                if found:
                    return pieces, None, f"piece {pieces}: {found[0]}"
                if proc.returncode != 0:
                    return pieces, None, f"piece {pieces}: ClamAV error (exit {proc.returncode}): {proc.stderr.strip()[:300]}"
                if size < self.piece_bytes:
                    return pieces, None, None
                with open(piece, "rb") as handle:
                    handle.seek(size - self.piece_overlap)
                    tail = handle.read()

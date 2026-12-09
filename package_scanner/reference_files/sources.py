"""Verify downloaded files against the checksums their source publishes.

Public sources often ship checksums next to the data: NCBI puts `x.tar.gz.md5`
beside `x.tar.gz` and an `md5checksums.txt` in each genome directory; others
use `MD5SUMS` or `SHA256SUMS`. When a submission includes those files, every
file they name is checked. A match proves the file is the copy the source
published; a mismatch blocks the submission.

Recognised layouts:
  x.md5 / x.sha256 / x.sha512 beside x     one hash, or "hash  name" lines
  md5checksums.txt, MD5SUMS, SHA256SUMS ... "hash  name" lines for the folder
  BSD style lines                           "MD5 (name) = hash"
  release###.files.installed                NCBI RefSeq's catalog: "md5<TAB>name" for every
                                            file in the release; it lives in release-catalog/,
                                            not beside the data, so entries match by file name
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

SIDECAR_ALGOS = {".md5": "md5", ".sha256": "sha256", ".sha512": "sha512"}
LIST_NAMES = {
    "md5checksums.txt": "md5", "md5sums": "md5", "md5sum.txt": "md5", "checksums.md5": "md5",
    "sha256sums": "sha256", "sha256sum.txt": "sha256", "checksums.sha256": "sha256",
    "sha512sums": "sha512",
}
HEX_LEN = {"md5": 32, "sha256": 64, "sha512": 128}
LINE = re.compile(r"^([0-9a-fA-F]{32,128})\s+[* ]?(.+?)\s*$")
BSD_LINE = re.compile(r"^(MD5|SHA256|SHA512)\s*\((.+)\)\s*=\s*([0-9a-fA-F]{32,128})\s*$", re.I)
CHECKSUM_FILE_MAX_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True)
class Expected:
    algorithm: str
    digest: str
    listed_in: str        # the checksum file, relative to the submission


CATALOG = re.compile(r"^release\d+\.files\.installed$", re.I)


def is_catalog(path: PurePosixPath) -> bool:
    return bool(CATALOG.match(path.name))


def checksum_algorithm(path: PurePosixPath) -> str | None:
    """The algorithm a file publishes checksums in, or None if it is not a checksum file."""
    name = path.name.lower()
    if is_catalog(path):
        return "md5"
    if name in LIST_NAMES:
        return LIST_NAMES[name]
    return SIDECAR_ALGOS.get(path.suffix.lower())


def _normalise(name: str) -> str:
    parts = [p for p in PurePosixPath(name.strip().replace("\\", "/")).parts if p not in ("", ".")]
    return "/".join(parts)


def parse_checksum_file(real: Path, rel: PurePosixPath) -> dict[str, Expected]:
    """Map each file the checksum file names (relative to the submission) to its expected digest."""
    algorithm = checksum_algorithm(rel)
    if algorithm is None or real.stat().st_size > CHECKSUM_FILE_MAX_BYTES:
        return {}
    folder = rel.parent
    sidecar_target = rel.with_suffix("") if rel.suffix.lower() in SIDECAR_ALGOS else None
    entries: dict[str, Expected] = {}
    text = real.read_text(encoding="utf-8", errors="replace")
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        algo, name, digest = algorithm, None, None
        bsd = BSD_LINE.match(line)
        plain = LINE.match(line)
        if bsd:
            algo, name, digest = bsd.group(1).lower(), bsd.group(2), bsd.group(3)
        elif plain:
            digest, name = plain.group(1), plain.group(2)
        elif sidecar_target is not None and re.fullmatch(r"[0-9a-fA-F]{32,128}", line):
            digest, name = line, sidecar_target.name
        if not digest or not name or len(digest) != HEX_LEN.get(algo, -1):
            continue
        target = _normalise((folder / _normalise(name)).as_posix())
        if sidecar_target is not None and PurePosixPath(target).name != sidecar_target.name:
            # a sidecar names its own file; tolerate a differing directory prefix in the listed name
            target = _normalise((folder / PurePosixPath(_normalise(name)).name).as_posix())
        entries[target] = Expected(algo, digest.lower(), rel.as_posix())
    return entries


def collect_expected(files: list[tuple[Path, str]]) -> dict[str, Expected]:
    """All published checksums in a submission; `files` is (real path, path relative to the submission).

    Entries from a release catalog are also keyed "*/<file name>", because the
    catalog names files without the folder they are downloaded into."""
    expected: dict[str, Expected] = {}
    for real, rel in files:
        posix = PurePosixPath(rel)
        if checksum_algorithm(posix):
            entries = parse_checksum_file(real, posix)
            expected.update(entries)
            if is_catalog(posix):
                for target, entry in entries.items():
                    expected.setdefault("*/" + PurePosixPath(target).name, entry)
    return expected


def lookup(expected: dict[str, Expected], rel: str) -> Expected | None:
    return expected.get(rel) or expected.get("*/" + PurePosixPath(rel).name)

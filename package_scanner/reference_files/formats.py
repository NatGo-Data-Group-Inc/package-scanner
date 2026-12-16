"""Recognise the binary database formats that genomics sources ship, by structure.

Most of these formats have no signature that proves what they are, and a file name
proves nothing. So a file is only recognised when the sizes and offsets recorded
inside it agree with the file itself (or with its companion files). Anything that
does not add up stays "unknown", which needs a person to look.

  kraken2   hash.k2d, opts.k2d, taxo.k2d
  diamond   .dmnd
  blastdb   NCBI BLAST volumes (.nin/.nhr/.nsq, .pin/.phr/.psq) and their lookup files
  lmdb      key-value files, as used by BLAST v5 (.ndb, .pdb, .ntf, .ptf)

These files hold data only: none of the formats has a place for code that the
tools reading them would run. They are still scanned for malware like every other file.
"""
from __future__ import annotations

import struct
from functools import lru_cache
from pathlib import Path

LMDB_MAGIC = 0xBEEFC0DE
DIAMOND_MAGIC = 0x24AF8A415EE186D
BLAST_TAXDB_MAGIC = 0x8739
BLAST_PARTS = {"in", "hr", "sq", "nd", "ni", "pd", "pi", "hd", "hi", "xm", "og", "os", "ot", "to"}


def _read(path: Path, offset: int, size: int) -> bytes:
    with open(path, "rb") as handle:
        handle.seek(offset)
        return handle.read(size)


def _size(path: Path) -> int:
    return path.stat().st_size


def _kraken2(path: Path, head: bytes, size: int) -> str | None:
    if head.startswith(b"K2TAXDAT") and size >= 32:
        nodes, names, ranks = struct.unpack_from("<QQQ", head, 8)
        if size == 32 + nodes * 56 + names + ranks:
            return f"Kraken2 taxonomy, {nodes:,} nodes"
        return None
    if path.suffix.lower() != ".k2d":
        return None
    if size in (56, 64):
        k, l = struct.unpack_from("<QQ", head)
        return f"Kraken2 options, k={k} l={l}" if 1 <= l <= 31 and l <= k <= 255 else None
    if size > 32:
        capacity, used, key_bits, value_bits = struct.unpack_from("<QQQQ", head)
        if key_bits + value_bits == 32 and used <= capacity and size == 32 + capacity * 4:
            return f"Kraken2 hash table, {capacity:,} cells"
    return None


def _diamond(head: bytes, size: int) -> str | None:
    """Header: magic, build, version, sequences, letters, offset of the sequence position array."""
    if len(head) < 40 or struct.unpack_from("<Q", head)[0] != DIAMOND_MAGIC:
        return None
    _build, version, sequences, letters, positions = struct.unpack_from("<IIQQQ", head, 8)
    if letters < size and positions + (sequences + 1) * 16 <= size:
        return f"DIAMOND database v{version}, {sequences:,} sequences"
    return None


def _lmdb(head: bytes, size: int) -> str | None:
    if size >= 8192 and size % 4096 == 0 and len(head) >= 24 and struct.unpack_from("<II", head, 16) == (LMDB_MAGIC, 1):
        return "LMDB key-value file"
    return None


@lru_cache(maxsize=256)
def _blast_index(index: Path, size: int, mtime_ns: int) -> tuple[int, int, int] | None:
    """Parse a .nin/.pin index; return (sequences, header file size, sequence file size) it describes."""
    head = _read(index, 0, 64 * 1024)
    try:
        version, kind = struct.unpack_from(">II", head)
        if version not in (4, 5) or kind != (1 if index.suffix[1].lower() == "p" else 0):
            return None
        at = 8
        if version == 5:
            at += 4                                      # volume number
        for _ in range(3 if version == 5 else 2):        # title, (v5: lookup file name), date
            length = struct.unpack_from(">I", head, at)[0]
            at += 4 + length
            if at > len(head) - 16:
                return None
        count = struct.unpack_from(">I", head, at)[0]
        at += 4 + 8 + 4                                  # count, total length (8 bytes), longest
    except struct.error:
        return None
    arrays = 2 if kind == 1 else 3                       # headers, sequences, (nucleotide: ambiguity)
    if count == 0 or not 0 <= size - (at + arrays * 4 * (count + 1)) <= 4:
        return None
    last = lambda n: struct.unpack(">I", _read(index, at + 4 * (count + 1) * n + 4 * count, 4))[0]
    return count, last(0), last(1)


def _blast_index_for(path: Path) -> tuple[int, int, int] | None:
    index = path.with_suffix(f".{path.suffix[1]}in")
    try:
        stat = index.stat()
        return _blast_index(index, stat.st_size, stat.st_mtime_ns)
    except OSError:
        return None


def _blastdb(path: Path, head: bytes, size: int) -> str | None:
    suffix = path.suffix.lower()
    if suffix == ".bti" and len(head) >= 24:
        magic, count = struct.unpack_from(">II", head)
        return f"BLAST taxonomy index, {count:,} entries" if magic == BLAST_TAXDB_MAGIC and size == 24 + count * 8 else None
    if len(suffix) != 4 or suffix[1] not in "np" or suffix[2:] not in BLAST_PARTS:
        return None
    part = suffix[2:]
    if part in {"in", "hr", "sq"}:
        found = _blast_index_for(path)
        if not found:
            return None
        count, headers, sequences = found
        if part == "in" or size == (headers if part == "hr" else sequences):
            return f"BLAST database volume, {count:,} sequences"
        return None
    if part in {"nd", "pd", "ni", "pi", "hd", "hi"}:                 # sorted lookup: the index records its data file's size
        index, data = path.with_suffix(suffix[:3] + "i"), path.with_suffix(suffix[:3] + "d")
        try:
            version, _kind, data_size = struct.unpack(">III", _read(index, 0, 12))
            return "BLAST lookup table" if version == 1 and data_size == _size(data) else None
        except (OSError, struct.error):
            return None
    if part == "xm" and size > 4:                        # last sequence number, then one bit per sequence
        count = struct.unpack_from(">I", head)[0] + 1
        found = _blast_index_for(path)
        return "BLAST sequence mask" if found and found[0] == count and size == 4 + (count + 7) // 8 else None
    if part == "og" and len(head) >= 32:
        version, _kind, width, count = struct.unpack_from(">IIII", head)
        return "BLAST lookup table" if version == 1 and width == 4 and size == 32 + count * 4 else None
    if part in {"os", "ot"} and size >= 16:              # count, then one running total per sequence, then data
        count = struct.unpack_from("<Q", head)[0]
        table = 8 + 8 * count
        if count and table <= size:
            total = struct.unpack("<Q", _read(path, 8 * count, 8))[0]
            if part == "ot":
                return "BLAST lookup table" if size == table + total * 4 else None
            if table + total == size:
                return "BLAST lookup table"
            # accession strings, each with a length byte; the ones after the last total must end the file
            at = table + total
            tail = _read(path, at, 64 * 1024) if size - at <= 64 * 1024 else b""
            at = 0
            while at < len(tail):
                at += 1 + tail[at]
            return "BLAST lookup table" if tail and at == len(tail) else None
        return None
    if part == "to" and size % 4 == 0:                   # for each sequence: how many tax ids, then the ids
        return "BLAST taxonomy lookup" if _walk_counted_lists(path, size) else None
    return None


def _walk_counted_lists(path: Path, size: int, limit: int = 200_000) -> bool:
    """Each record is a 32-bit count followed by that many 32-bit ids. Checks up to `limit` records."""
    at, words, records = 0, b"", 0
    with open(path, "rb") as handle:
        while at < size and records < limit:
            handle.seek(at)
            words = handle.read(4)
            count = struct.unpack("<I", words)[0]
            if count == 0 or at + 4 + count * 4 > size:
                return False
            at += 4 + count * 4
            records += 1
    return records > 0


def recognise(path: Path, head: bytes) -> tuple[str, str] | None:
    """(kind, detail) for a database file whose structure checks out, else None."""
    size = _size(path)
    try:
        for kind, detail in (("kraken2", _kraken2(path, head, size)), ("diamond", _diamond(head, size)),
                             ("lmdb", _lmdb(head, size)), ("blastdb", _blastdb(path, head, size))):
            if detail:
                return kind, detail
    except (OSError, struct.error):
        return None
    return None

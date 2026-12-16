"""Recognise the binary database formats that genomics sources ship, by structure.

Most of these formats have no signature that proves what they are, and a file name
proves nothing. So a file is only recognised when the sizes and offsets recorded
inside it agree with the file itself (or with its companion files). Anything that
does not add up stays "unknown", which needs a person to look.

  kraken2   hash.k2d, opts.k2d, taxo.k2d
  diamond   .dmnd
  blastdb   NCBI BLAST volumes (.nin/.nhr/.nsq, .pin/.phr/.psq) and their lookup files
  lmdb      key-value files, as used by BLAST v5 (.ndb, .pdb, .ntf, .ptf)
  bowtie2   sequence search index (.1 .2 .3 .4 .rev.1 .rev.2, ending .bt2 or .bt2l)
  hmmer     pressed protein-model libraries (.h3i .h3m .h3f .h3p)
  skani     genome sketches (index.db, sketches.db, markers.bin)
  ncbi-asn1 NCBI sequence records in binary ASN.1 (.bna)

These files hold data only: none of the formats has a place for code that the
tools reading them would run. They are still scanned for malware like every other file.
"""
from __future__ import annotations

import mmap
import re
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


BOWTIE2_NAME = re.compile(r"^(?P<base>.+?)(?P<part>\.rev\.[12]|\.[1-4])\.(?P<ext>bt2l?)$", re.I)


def _bowtie2(path: Path, size: int) -> str | None:
    """Every size in the index follows from the sequence length and settings in its own header or its companion's."""
    name = BOWTIE2_NAME.match(path.name)
    if not name:
        return None
    part, ext = name["part"].lower(), name["ext"]
    width, word = (8, "Q") if ext.lower() == "bt2l" else (4, "I")
    beside = lambda other: path.with_name(f"{name['base']}{other}.{ext}")
    if part != ".4" and _read(path, 0, 4) != b"\x01\0\0\0":
        return None
    label = "Bowtie 2 index"
    if part in (".1", ".rev.1"):
        fixed = struct.Struct(f"<i{word}5i{word}")
        _one, length, line_rate, _lines, _off_rate, ftab_chars, _flags, patterns = fixed.unpack(_read(path, 0, fixed.size))
        if not (3 <= line_rate <= 16 and 1 <= ftab_chars <= 16 and length and patterns):
            return None
        at = fixed.size + patterns * width
        fragments = struct.unpack(f"<{word}", _read(path, at, width))[0]
        at += width + fragments * 3 * width
        side = 1 << line_rate
        usable = side - 4 * width
        if usable <= 0:
            return None
        blocks = (length // 4 + 1 + usable - 1) // usable
        at += blocks * side + width + 5 * width + ((1 << (2 * ftab_chars)) + 1) * width + 2 * ftab_chars * width
        if at >= size or _read(path, size - 2, 2) != b"\n\0":
            return None
        names = 0                                        # the rest is one line per sequence name
        with open(path, "rb") as handle:
            handle.seek(at)
            while chunk := handle.read(1024 * 1024):
                names += chunk.count(b"\n")
                end = chunk.find(b"\0")
                if end != -1 and (end != len(chunk) - 1 or handle.read(1)):
                    return None
        return f"{label}, {patterns:,} sequences" if names == patterns else None
    if part in (".2", ".rev.2"):
        first = beside(part[:-1] + "1")
        head = struct.unpack(f"<i{word}3i", _read(first, 0, 16 + width))
        if head[0] != 1 or not 0 <= head[4] <= 31:
            return None
        samples = (head[1] + 1 + (1 << head[4]) - 1) >> head[4]
        return label if size == 4 + samples * width else None
    records = path if part == ".3" else beside(".3")
    count = struct.unpack(f"<i{word}", _read(records, 0, 4 + width))[1]
    record = struct.Struct(f"<{word}{word}B")
    if not count or _size(records) != 4 + width + count * record.size:
        return None
    if part == ".3":
        return label
    bases = 0                                            # .4 is the sequence itself, four bases to a byte
    with open(records, "rb") as handle:
        handle.seek(4 + width)
        while chunk := handle.read(record.size * 65536):
            bases += sum(length for _gap, length, _first in record.iter_unpack(chunk))
    return label if bases and size == (bases + 3) // 4 else None


HMMER_MAGIC = {".h3m": b"\xba\xed\xed\xe8", ".h3f": b"\xf3\xe6\xe6\xb3", ".h3p": b"\xf3\xf0\xe6\xb3"}
SSI_HEADER = struct.Struct(">IIIHQQ6I3Q")
SSI_MAGIC = 0xD3D3C9B3


def _ssi_offsets(index: Path) -> list[int] | None:
    """Where each model starts in the .h3m, from a pressed library's .h3i index. None unless the index adds up."""
    size = _size(index)
    if size < SSI_HEADER.size:
        return None
    (magic, _flags, width, files, models, aliases, file_len, key_len, _alias_len, file_rec, key_rec, alias_rec,
     files_at, keys_at, aliases_at) = SSI_HEADER.unpack(_read(index, 0, SSI_HEADER.size))
    if (magic, width, files) != (SSI_MAGIC, 8, 1) or not models or key_rec != key_len + 2 + 8 + 8 + 8 or file_rec != file_len + 16:
        return None
    if files_at != SSI_HEADER.size or keys_at != files_at + file_rec or aliases_at != keys_at + models * key_rec:
        return None
    if size != aliases_at + aliases * alias_rec:
        return None
    keys = _read(index, keys_at, models * key_rec)
    return sorted(struct.unpack_from(">Q", keys, i * key_rec + key_len + 2)[0] for i in range(models))


def _hmm_record_end(data, at: int) -> int:
    """Walk one binary HMMER3/f model and return the offset just past it."""
    _magic, flags, length, alphabet = struct.unpack_from("<4i", data, at)
    letters = {1: 4, 2: 4, 3: 20}[alphabet]              # RNA, DNA, amino
    at += 16 + (length * letters + (length + 1) * (letters + 7)) * 4     # match, insert and transition probabilities

    def text(at: int) -> int:
        return at + 4 + struct.unpack_from("<i", data, at)[0]

    at = text(at)                                        # name
    for flag in (1 << 9, 1 << 1):                        # accession, description
        if flags & flag:
            at = text(at)
    for flag in (1 << 2, 1 << 17, 1 << 16, 1 << 3, 1 << 4):   # reference, mask, consensus, structure, accessibility lines
        if flags & flag:
            at += length + 2
    at = text(at)                                        # command log
    at += 4 + 4 + 4                                      # sequences, effective sequences, longest
    at = text(at)                                        # date
    if flags & (1 << 8):                                 # alignment map
        at += (length + 1) * 4
    return at + 4 + 6 * 4 + 6 * 4 + (letters * 4 if flags & (1 << 14) else 0)   # checksum, statistics, cutoffs, composition


def _hmmer(path: Path, head: bytes, size: int) -> str | None:
    suffix = path.suffix.lower()
    if suffix != ".h3i" and not (suffix in HMMER_MAGIC and head.startswith(HMMER_MAGIC[suffix])):
        return None
    offsets = _ssi_offsets(path.with_suffix(path.suffix[:-1] + "i"))
    if not offsets:
        return None
    label = f"HMMER model library, {len(offsets):,} models"
    if suffix == ".h3i":
        return label
    magic = HMMER_MAGIC[suffix]
    with open(path, "rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
        if suffix == ".h3m":                             # models sit end to end, exactly where the index says
            try:
                for start, end in zip(offsets, offsets[1:] + [size]):
                    if data[start:start + 4] != magic or _hmm_record_end(data, start) != end:
                        return None
            except KeyError:
                return None
            return label if offsets[0] == 0 else None
        # .h3f and .h3p: each model opens and closes with the magic number, and the next follows at once
        if data[size - 4:size] != magic:
            return None
        joins, at = 0, data.find(magic * 2)
        while at != -1:
            joins += 1
            at = data.find(magic * 2, at + 8)
        return label if joins == len(offsets) - 1 else None


SKANI_PARAMETERS = 24           # every sketch file opens with the same three 64-bit settings


@lru_cache(maxsize=4)
def _skani_index(index: Path, size: int, mtime_ns: int) -> list[tuple[bytes, int, int]] | None:
    """index.db: a count, then for each genome its path and where its sketch is in sketches.db."""
    data = index.read_bytes()
    count = struct.unpack_from("<Q", data)[0]
    if not 0 < count <= size // 24:
        return None
    entries, at, expected = [], 8, 0
    for _ in range(count):
        length = struct.unpack_from("<Q", data, at)[0]
        if length > 4096 or at + 24 + length > size:
            return None
        name = data[at + 8:at + 8 + length]
        start, stored = struct.unpack_from("<QQ", data, at + 8 + length)
        if start != expected or not stored or not name.isascii():
            return None
        entries.append((name, start, stored))
        expected = start + stored
        at += 24 + length
    return entries if at == size else None


def _names_all_present(data, names: list[bytes]) -> bool:
    """Every name appears with its length in front, in index order."""
    at = 0
    for name in names:
        at = data.find(struct.pack("<Q", len(name)) + name, at)
        if at == -1:
            return False
        at += 8 + len(name)
    return True


def _skani(path: Path, size: int) -> str | None:
    if path.name not in {"index.db", "sketches.db", "markers.bin"}:
        return None
    index, sketches = path.with_name("index.db"), path.with_name("sketches.db")
    stat = index.stat()
    if stat.st_size > 4 * 1024 ** 3:
        return None
    entries = _skani_index(index, stat.st_size, stat.st_mtime_ns)
    if not entries or entries[-1][1] + entries[-1][2] != _size(sketches):
        return None
    label = f"skani genome sketches, {len(entries):,} genomes"
    if path.name == "index.db":
        return label
    settings = _read(sketches, 0, SKANI_PARAMETERS)
    with open(path, "rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
        if path.name == "sketches.db":                   # each sketch opens with the settings and names its genome
            for name, start, stored in entries:
                if data[start:start + SKANI_PARAMETERS] != settings or data.find(name, start, min(start + stored, start + 4096)) == -1:
                    return None
            return label
        # markers.bin: the settings, then every genome in the index, the last one closing with the same settings
        closing = settings[:8] * 2 + settings[8:16]
        if data[:SKANI_PARAMETERS] != settings or data[size - 34:size - 10] != closing:
            return None
        return label if _names_all_present(data, [name for name, _, _ in entries]) else None


ASN1_PRIMITIVE = {0x01, 0x02, 0x04, 0x05, 0x09, 0x0A, 0x0C, 0x16, 0x17, 0x18, 0x1A,
                  0x41}         # NCBI's own type for stored protein text


def _ncbi_asn1(path: Path, head: bytes, size: int, limit: int = 1_000_000) -> str | None:
    """NCBI's binary sequence records: nested ASN.1 values, every container left open-ended and closed by two zeros.

    Walks up to `limit` values from the start; a file with fewer is walked to its last byte."""
    if path.suffix.lower() not in {".bna", ".asn", ".asnb"} or not head.startswith(b"\x30\x80"):
        return None
    with open(path, "rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
        at = depth = values = 0
        while at < size and values < limit:
            if at + 2 > size:
                return None
            tag, length = data[at], data[at + 1]
            at += 2
            if tag == 0 and length == 0:
                depth -= 1
                if depth < 0:
                    return None
                if depth == 0 and at != size:
                    return None                          # something follows the end of the record set
                continue
            values += 1
            if length == 0x80:
                if tag not in (0x30, 0x31) and not 0xA0 <= tag <= 0xBF:
                    return None
                if tag == 0xBF:                          # a tag number over 30 would take further bytes
                    return None
                depth += 1
                continue
            if length > 0x80:
                extra = length & 0x7F
                if extra > 8:
                    return None
                length = int.from_bytes(data[at:at + extra], "big")
                at += extra
            if tag not in ASN1_PRIMITIVE and not 0x80 <= tag <= 0x9E:
                return None
            at += length
            if at > size:
                return None
        if at >= size and depth:
            return None
        return "NCBI sequence records (binary ASN.1)" if data[size - 4:size] == bytes(4) else None


def recognise(path: Path, head: bytes) -> tuple[str, str] | None:
    """(kind, detail) for a database file whose structure checks out, else None."""
    size = _size(path)
    try:
        for kind, detail in (("kraken2", _kraken2(path, head, size)), ("diamond", _diamond(head, size)),
                             ("lmdb", _lmdb(head, size)), ("blastdb", _blastdb(path, head, size)),
                             ("bowtie2", _bowtie2(path, size)), ("hmmer", _hmmer(path, head, size)),
                             ("skani", _skani(path, size)), ("ncbi-asn1", _ncbi_asn1(path, head, size))):
            if detail:
                return kind, detail
    except (OSError, struct.error, ValueError, IndexError):
        return None
    return None

"""Download reference files from an approved source list, fetching only what is new or changed.

Sources are declared as data (a JSON source list reviewed like code), never as
shell commands: the task only ever downloads from the URLs the list names.

    {"sources": [
      {"id": "ncbi-taxdump", "type": "listing", "url": "https://ftp.ncbi.nlm.nih.gov/pub/taxonomy/",
       "include": ["taxdump.tar.gz", "taxdump.tar.gz.md5"], "dest": "ncbi_taxonomy"},
      {"id": "vfdb-seta-nt", "type": "file", "url": "http://www.mgc.ac.cn/VFs/Down/VFDB_setA_nt.fas.gz",
       "dest": "virulence/vfdb"}
    ]}

Source types:
  file      one URL (or "urls": [...]); each is one file
  listing   an HTTP(S) directory index (Apache/nginx style). Entries are filtered
            by "include"/"exclude" globs on the file name; "recursive": true
            descends into sub-directories ("max_depth", default 10).

Change detection, per file, against the state saved by the last load:
  listing   the index's date and size column, when present, decide without
            downloading; otherwise the file is downloaded and its SHA-256 compared
  file      ETag / Last-Modified / Content-Length from a HEAD request; when the
            server gives none, the file is downloaded and its SHA-256 compared

Published checksum files (x.md5, md5checksums.txt, MD5SUMS ...) are always
re-downloaded: they are small, and the scanner needs them next to the data.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Iterator

from . import sources as checksum_sources

CHUNK = 8 * 1024 * 1024
USER_AGENT = "package-scanner-reference-fetch/1.0"
INDEX_MAX_BYTES = 64 * 1024 * 1024
ALLOWED_SCHEMES = {"https", "http"}


class FetchError(Exception):
    pass


@dataclass
class Source:
    id: str
    type: str
    urls: list[str]
    dest: str
    include: list[str] = field(default_factory=lambda: ["*"])
    exclude: list[str] = field(default_factory=list)
    recursive: bool = False
    max_depth: int = 10
    policy: dict = field(default_factory=dict)
    notes: str = ""

    @property
    def transport(self) -> str:
        schemes = sorted({urllib.parse.urlparse(u).scheme for u in self.urls})
        return "/".join(schemes)


@dataclass
class Remote:
    """One file a source offers."""
    source_id: str
    rel: str                    # path under the source's dest, posix
    url: str
    index_date: str = ""        # from a directory index, if shown
    index_size: str = ""


@dataclass
class Fetched:
    remote: Remote
    local: Path
    size: int
    sha256: str
    final_url: str
    status: str                 # new | changed
    fetched_at: str
    headers: dict


def _source_text(path_or_text: str | Path) -> str:
    """JSON text is used as is; anything else is read as a path.

    Checking a long JSON string with Path.exists() raises "File name too long"
    on Linux (over PATH_MAX), so text that looks like JSON is never treated as a path.
    """
    if isinstance(path_or_text, str) and path_or_text.lstrip().startswith("{"):
        return path_or_text
    return Path(path_or_text).read_text(encoding="utf-8")


def load_sources(path_or_text: str | Path) -> list[Source]:
    """Read and validate a source list. Raises ValueError with every problem found."""
    data = json.loads(_source_text(path_or_text))
    problems, out, seen = [], [], set()
    for i, raw in enumerate(data.get("sources") or []):
        sid = raw.get("id") or f"#{i}"
        urls = raw.get("urls") or ([raw["url"]] if raw.get("url") else [])
        kind = raw.get("type")
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,80}", sid):
            problems.append(f"{sid}: id must be lowercase letters, digits, '.', '_' or '-'")
        if sid in seen:
            problems.append(f"{sid}: duplicate id")
        seen.add(sid)
        if kind not in {"file", "listing"}:
            problems.append(f"{sid}: type must be 'file' or 'listing'")
        if not urls:
            problems.append(f"{sid}: no url")
        for url in urls:
            parsed = urllib.parse.urlparse(url)
            if parsed.scheme not in ALLOWED_SCHEMES or not parsed.netloc:
                problems.append(f"{sid}: {url!r} is not an http(s) URL")
        if kind == "listing" and len(urls) != 1:
            problems.append(f"{sid}: a listing source takes exactly one url")
        dest = raw.get("dest") or sid
        if safe_rel(dest) is None:
            problems.append(f"{sid}: dest {dest!r} must be a relative path without '..'")
        out.append(Source(id=sid, type=kind or "", urls=urls, dest=dest,
                          include=list(raw.get("include") or ["*"]), exclude=list(raw.get("exclude") or []),
                          recursive=bool(raw.get("recursive", False)), max_depth=int(raw.get("max_depth", 10)),
                          policy=dict(raw.get("policy") or {}), notes=str(raw.get("notes", ""))))
    if not out and not problems:
        problems.append("source list has no sources")
    if problems:
        raise ValueError("invalid source list:\n  " + "\n  ".join(problems))
    return out


def safe_rel(path: str) -> str | None:
    parts = [p for p in PurePosixPath(path.replace("\\", "/")).parts if p not in ("", ".")]
    if not parts or path.startswith("/") or any(p == ".." for p in parts):
        return None
    return "/".join(parts)


def wanted(name: str, source: Source) -> bool:
    return any(fnmatch.fnmatch(name, g) for g in source.include) and not any(fnmatch.fnmatch(name, g) for g in source.exclude)


def is_checksum_file(rel: str) -> bool:
    return checksum_sources.checksum_algorithm(PurePosixPath(rel)) is not None


# ------------------------------------------------------------------ HTTP

class _NoOffHostRedirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects only on the same host, so an approved source can't hand us someone else's file."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old, new = urllib.parse.urlparse(req.full_url), urllib.parse.urlparse(newurl)
        if new.hostname != old.hostname:
            raise FetchError(f"redirect to another host refused: {req.full_url} -> {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_NoOffHostRedirect())


def _request(url: str, method: str = "GET", timeout: int = 120):
    req = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT})
    return _OPENER.open(req, timeout=timeout)


def _retry(fn, attempts: int = 3, delay: float = 5.0):
    for attempt in range(1, attempts + 1):
        try:
            return fn()
        except FetchError:
            raise
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as error:
            if isinstance(error, urllib.error.HTTPError) and 400 <= error.code < 500 and error.code not in (408, 429):
                raise FetchError(f"HTTP {error.code} for {getattr(error, 'url', '')}") from error
            if attempt == attempts:
                raise FetchError(str(error)) from error
            time.sleep(delay * attempt)


def head(url: str) -> dict:
    def go():
        try:
            with _request(url, "HEAD") as resp:
                return {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as error:
            if error.code in (403, 405, 501):     # HEAD not supported; fall back to a full download
                return {}
            raise
    return _retry(go)


def download(url: str, dest: Path) -> tuple[int, str, str, dict]:
    """Stream to dest; return (size, sha256, final_url, headers)."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".part")

    def go():
        digest, size = hashlib.sha256(), 0
        with _request(url) as resp, open(tmp, "wb") as out:
            while True:
                chunk = resp.read(CHUNK)
                if not chunk:
                    break
                out.write(chunk)
                digest.update(chunk)
                size += len(chunk)
            length = resp.headers.get("Content-Length")
            if length and length.isdigit() and int(length) != size:
                raise ConnectionError(f"truncated download: {size} of {length} bytes")
            return size, digest.hexdigest(), resp.geturl(), {k.lower(): v for k, v in resp.headers.items()}
    try:
        result = _retry(go)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    tmp.replace(dest)
    return result


# ------------------------------------------------------------------ listings

_ANCHOR = re.compile(r'<a\s[^>]*href="([^"]+)"[^>]*>(.*?)</a>(.*)$', re.I)
_INDEX_META = re.compile(r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(?::\d{2})?|\d{2}-[A-Za-z]{3}-\d{4} \d{2}:\d{2})\s+(\S+)")


def parse_index(html: str, base_url: str) -> list[tuple[str, bool, str, str]]:
    """Directory index -> [(name, is_dir, date, size)] for entries directly under base_url."""
    base = urllib.parse.urlparse(base_url)
    out, seen = [], set()
    for line in html.splitlines():
        for match in re.finditer(r'<a\s[^>]*href="[^"]+"[^>]*>.*?</a>[^<]*', line, re.I):
            m = _ANCHOR.match(match.group(0))
            if not m:
                continue
            href = urllib.parse.unquote(m.group(1).split("#")[0].split("?")[0])
            if not href or href.startswith(("mailto:", "javascript:")):
                continue
            target = urllib.parse.urlparse(urllib.parse.urljoin(base_url, href))
            if target.netloc != base.netloc or not target.path.startswith(base.path) or target.path == base.path:
                continue
            rest = target.path[len(base.path):]
            is_dir = rest.endswith("/")
            name = rest.rstrip("/")
            if not name or "/" in name or name in seen:
                continue
            seen.add(name)
            meta = _INDEX_META.search(m.group(3) or "")
            date, size = (meta.group(1), meta.group(2)) if meta else ("", "")
            out.append((name, is_dir, date, "" if size == "-" else size))
    return out


def list_remote(source: Source) -> Iterator[Remote]:
    if source.type == "file":
        for url in source.urls:
            name = PurePosixPath(urllib.parse.unquote(urllib.parse.urlparse(url).path)).name or "index.html"
            yield Remote(source.id, name, url)
        return

    def walk(url: str, prefix: str, depth: int) -> Iterator[Remote]:
        def get_index():
            with _request(url) as resp:
                return resp.read(INDEX_MAX_BYTES).decode("utf-8", "replace")
        html = _retry(get_index)
        for name, is_dir, date, size in parse_index(html, url):
            rel = f"{prefix}{name}"
            if is_dir:
                if source.recursive and depth < source.max_depth:
                    yield from walk(urllib.parse.urljoin(url, urllib.parse.quote(name) + "/"), rel + "/", depth + 1)
            elif wanted(name, source):
                yield Remote(source.id, rel, urllib.parse.urljoin(url, urllib.parse.quote(name)), date, size)

    base = source.urls[0] if source.urls[0].endswith("/") else source.urls[0] + "/"
    yield from walk(base, "", 0)


# ------------------------------------------------------------------ change detection

def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def unchanged_by_metadata(remote: Remote, previous: dict | None, headers: dict | None) -> bool:
    if not previous:
        return False
    if remote.index_date and remote.index_size:
        return previous.get("index_date") == remote.index_date and previous.get("index_size") == remote.index_size
    if headers:
        keys = [k for k in ("etag", "last-modified", "content-length") if headers.get(k)]
        return bool(keys) and all(previous.get("headers", {}).get(k) == headers.get(k) for k in keys)
    return False


def fetch_changed(source: Source, state: dict, target: Path, errors: list[str]) -> Iterator[Fetched | Remote]:
    """Yield a Fetched for every new/changed file (written under target/<dest>/), and the
    Remote for every unchanged one. Errors are appended to `errors`, not raised."""
    try:
        remotes = list(list_remote(source))
    except FetchError as error:
        errors.append(f"{source.id}: could not list {source.urls[0]}: {error}")
        return
    if not remotes:
        errors.append(f"{source.id}: nothing matched at {source.urls[0]}")
    # Checksum files first, so every batch can be verified whatever its boundaries.
    remotes.sort(key=lambda r: not is_checksum_file(r.rel))
    for remote in remotes:
        rel = safe_rel(remote.rel)
        if rel is None:
            errors.append(f"{source.id}: unsafe path {remote.rel!r} skipped")
            continue
        previous = state.get(rel)
        checksum = is_checksum_file(rel)
        try:
            headers = None
            if not checksum and not (remote.index_date and remote.index_size):
                headers = head(remote.url)
            if not checksum and unchanged_by_metadata(remote, previous, headers):
                yield remote
                continue
            local = target / source.dest / rel
            size, sha, final_url, got_headers = download(remote.url, local)
        except FetchError as error:
            errors.append(f"{source.id}: {remote.url}: {error}")
            continue
        if previous and previous.get("sha256") == sha:
            if checksum:
                yield Fetched(remote, local, size, sha, final_url, "unchanged-checksum-file", now(), got_headers)
            else:
                local.unlink(missing_ok=True)
                yield remote
            continue
        yield Fetched(remote, local, size, sha, final_url, "changed" if previous else "new", now(), headers or got_headers)


def state_entry(f: Fetched) -> dict:
    return {"url": f.remote.url, "final_url": f.final_url, "size": f.size, "sha256": f.sha256,
            "index_date": f.remote.index_date, "index_size": f.remote.index_size,
            "headers": {k: f.headers.get(k, "") for k in ("etag", "last-modified", "content-length") if f.headers.get(k)},
            "fetched_at": f.fetched_at}


_UNITS = {"": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4}


def approx_bytes(size: str) -> int | None:
    """Directory-index size column ('77M', '1.2G', '12345') -> bytes, approximately."""
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([KMGT]?)i?B?", size.strip(), re.I)
    return int(float(m.group(1)) * _UNITS[m.group(2).upper()]) if m else None

"""Reference-file loads: approved source list, incremental fetch, batches, data vs held, state, evidence."""
import csv
import functools
import gzip
import hashlib
import http.server
import json
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from package_scanner.reference_files import checks, fetch, load  # noqa: E402

FAKE_CLAMSCAN = """#!/usr/bin/env python3
import os, sys
if "--version" in sys.argv:
    print("ClamAV test double"); sys.exit(0)
root = sys.argv[-1]
paths = [root] if os.path.isfile(root) else [os.path.join(d, f) for d, _, fs in os.walk(root) for f in fs]
hit = False
for p in paths:
    if b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in open(p, "rb").read():
        print(p + ": Eicar-Test-Signature FOUND"); hit = True
    else:
        print(p + ": OK")
sys.exit(1 if hit else 0)
"""

INDEX = """<html><head><title>Index of /pub/taxonomy</title></head><body><pre>
<a href="?C=N;O=D">Name</a> <a href="?C=M;O=A">Last modified</a>
<a href="/pub/">Parent Directory</a>
<a href="taxdump.tar.gz">taxdump.tar.gz</a>          {date}   {size}
<a href="taxdump.tar.gz.md5">taxdump.tar.gz.md5</a>      {date}   50
<a href="other.txt">other.txt</a>                    {date}   10
<a href="sub/">sub/</a>                              {date}   -
<a href="https://elsewhere.example/x.gz">x.gz</a>
</pre></body></html>
"""


class Server:
    def __init__(self, root: Path):
        handler = functools.partial(_Handler, directory=str(root))
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class _Handler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_head(self):
        # Serve index.html for directory URLs without the default directory listing.
        return super().send_head()


def tar_gz(members: dict) -> bytes:
    import io
    import tarfile
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class ResumeTest(unittest.TestCase):
    """A broken download continues where it stopped, unless the file has changed."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="refresume-"))
        self.versions = [bytes(range(256)) * 400]
        self.ranges, self.cut, self.accept_ranges = [], 30_000, True
        test = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                body = test.versions.pop(0) if len(test.versions) > 1 else test.versions[0]
                etag = '"' + hashlib.md5(body).hexdigest() + '"'
                wanted = self.headers.get("Range")
                test.ranges.append(wanted)
                start = 0
                if wanted and test.accept_ranges and self.headers.get("If-Range") == etag:
                    start = int(wanted[6:-1])
                    self.send_response(206)
                    self.send_header("Content-Range", f"bytes {start}-{len(body) - 1}/{len(body)}")
                else:
                    self.send_response(200)
                self.send_header("Content-Length", str(len(body) - start))
                self.send_header("ETag", etag)
                self.send_header("Accept-Ranges", "bytes")
                self.end_headers()
                self.wfile.write(body[start:start + test.cut])          # the connection drops after `cut` bytes
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        patcher = mock.patch.object(fetch.time, "sleep")
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def download(self):
        return fetch.download(f"http://127.0.0.1:{self.httpd.server_address[1]}/big", self.tmp / "big")

    def check(self, body, result):
        self.assertEqual((self.tmp / "big").read_bytes(), body)
        self.assertEqual(result[0], len(body))
        self.assertEqual(result[1], hashlib.sha256(body).hexdigest())
        self.assertEqual(result[4], hashlib.md5(body).hexdigest())

    def test_continues_and_does_not_give_up_while_it_gets_further(self):
        body = self.versions[0]
        self.check(body, self.download())
        self.assertEqual(self.ranges, [None, "bytes=30000-", "bytes=60000-", "bytes=90000-"])

    def test_crawling_connection_is_replaced_a_limited_number_of_times(self):
        self.cut = 10 ** 9
        with mock.patch.multiple(fetch, READ_SIZE=1000, SLOW_CHECK_SECONDS=0, SLOW_BYTES_PER_SECOND=10 ** 12, SLOW_RECONNECTS=3):
            self.check(self.versions[0], self.download())
        self.assertEqual(self.ranges, [None, "bytes=1000-", "bytes=2000-", "bytes=3000-"])

    def test_starts_over_when_the_file_changed(self):
        new = b"new version" * 2000
        self.versions.append(new)
        self.check(new, self.download())

    def test_starts_over_when_the_server_cannot_resume(self):
        self.accept_ranges = False
        with self.assertRaises(fetch.FetchError):
            self.download()
        self.assertFalse((self.tmp / "big.part").exists())
        self.cut = 10 ** 9
        self.check(self.versions[0], self.download())


class LoadTest(unittest.TestCase):
    JOBS = DOWNLOADS = 1

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="refload-"))
        self.site = self.tmp / "site"
        tax = self.site / "pub" / "taxonomy"
        tax.mkdir(parents=True)
        self.taxdump = tar_gz({"names.dmp": b"1\t|\troot\t|\n", "nodes.dmp": b"1\t|\t1\t|\n"})
        (tax / "taxdump.tar.gz").write_bytes(self.taxdump)
        (tax / "taxdump.tar.gz.md5").write_text(f"{hashlib.md5(self.taxdump).hexdigest()}  taxdump.tar.gz\n")
        (tax / "other.txt").write_text("not wanted\n")
        (tax / "index.html").write_text(INDEX.format(date="2026-12-08 13:31", size="1K"))
        files = self.site / "files"
        files.mkdir()
        (files / "AMR_CDS.fa").write_text(">gene1\nACGT\n")
        (files / "lineages.csv").write_text("<!doctype html>\n<html><body>Down for maintenance</body></html>\n")
        self.server = Server(self.site)
        fake = self.tmp / "clamscan"
        fake.write_text(FAKE_CLAMSCAN.replace("#!/usr/bin/env python3", f"#!{sys.executable}"))
        fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
        self.malware = checks.MalwareScanner(binary=str(fake), version="ClamAV test double")
        self.sources = fetch.load_sources(json.dumps({"sources": [
            {"id": "ncbi-taxdump", "type": "listing", "url": f"{self.server.url}/pub/taxonomy/",
             "include": ["taxdump.tar.gz*"], "dest": "ncbi_taxonomy"},
            {"id": "amr-cds", "type": "file", "url": f"{self.server.url}/files/AMR_CDS.fa", "dest": "amr"},
            {"id": "gtdb-lineages", "type": "file", "url": f"{self.server.url}/files/lineages.csv", "dest": "sourmash"},
        ]}))
        self.data = self.tmp / "data"
        self.evidence = self.tmp / "evidence"

    def tearDown(self):
        self.server.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_load(self, load_id, batch_bytes=200 * 1024 ** 3):
        runner = load.Load(load_id, self.sources, self.tmp / "work", load.Store(str(self.data)),
                           load.Store(str(self.evidence)), batch_bytes=batch_bytes, malware=self.malware,
                           jobs=self.JOBS, downloads=self.DOWNLOADS)
        return runner.run()

    def test_first_load_publishes_clean_files_and_holds_bad_downloads(self):
        summary = self.run_load("2026-12")
        loads = self.data / "loads" / "2026-12"
        self.assertTrue((loads / "data" / "ncbi_taxonomy" / "taxdump.tar.gz").exists())
        self.assertTrue((loads / "data" / "ncbi_taxonomy" / "taxdump.tar.gz.md5").exists())
        self.assertTrue((loads / "data" / "amr" / "AMR_CDS.fa").exists())
        self.assertTrue((loads / "held" / "sourmash" / "lineages.csv").exists())
        self.assertFalse((loads / "data" / "ncbi_taxonomy" / "other.txt").exists())
        self.assertEqual(summary["verdict"], "REVIEW")
        self.assertEqual(summary["totals"]["held"], 1)
        self.assertEqual(load.exit_code(summary), 3)

    def test_evidence_has_the_approved_files_plus_provenance(self):
        self.run_load("2026-12")
        batch = self.evidence / "2026-12" / "ncbi-taxdump" / "batch-0001"
        for name in ("manifest.csv", "findings.csv", "coverage.csv", "source-verification.csv", "summary.json", "provenance.csv"):
            self.assertTrue((batch / name).exists(), name)
        with open(batch / "source-verification.csv") as f:
            rows = {r["path"]: r["status"] for r in csv.DictReader(f)}
        self.assertEqual(rows["ncbi_taxonomy/taxdump.tar.gz"], "MATCH")
        with open(batch / "provenance.csv") as f:
            prov = {r["path"]: r for r in csv.DictReader(f)}
        self.assertEqual(prov["ncbi_taxonomy/taxdump.tar.gz"]["published_to"], "data")
        self.assertEqual(prov["ncbi_taxonomy/taxdump.tar.gz"]["remote_date"], "2026-12-08 13:31")
        summary = json.loads((batch / "summary.json").read_text())
        self.assertNotIn(str(self.tmp), summary["source"])          # no local paths in evidence
        self.assertTrue((self.evidence / "2026-12" / "load-summary.json").exists())

    def test_second_load_fetches_only_what_changed(self):
        self.run_load("2026-12")
        (self.site / "files" / "AMR_CDS.fa").write_text(">gene1\nACGTACGT\n")          # changed upstream
        second = self.run_load("2027-01")
        by_id = {s["source_id"]: s for s in second["sources"]}
        self.assertEqual(by_id["ncbi-taxdump"]["unchanged"], 1)       # data file skipped via index date/size
        self.assertEqual(by_id["ncbi-taxdump"]["new"] + by_id["ncbi-taxdump"]["changed"], 0)
        self.assertEqual(by_id["amr-cds"]["changed"], 1)
        self.assertEqual(by_id["gtdb-lineages"]["new"], 1)            # held last time, so tried again
        self.assertTrue((self.data / "loads" / "2027-01" / "data" / "amr" / "AMR_CDS.fa").exists())
        self.assertFalse((self.data / "loads" / "2027-01" / "data" / "ncbi_taxonomy" / "taxdump.tar.gz").exists())

    def test_tampered_download_fails_and_is_held(self):
        (self.site / "pub" / "taxonomy" / "taxdump.tar.gz.md5").write_text(f"{'0' * 32}  taxdump.tar.gz\n")
        summary = self.run_load("2026-12")
        self.assertEqual(summary["verdict"], "FAIL")
        self.assertTrue((self.data / "loads" / "2026-12" / "held" / "ncbi_taxonomy" / "taxdump.tar.gz").exists())
        state = json.loads((self.data / "state" / "ncbi-taxdump.json").read_text())
        self.assertNotIn("taxdump.tar.gz", state)

    def test_small_batches_still_verify_checksums(self):
        summary = self.run_load("2026-12", batch_bytes=1)     # every file is its own batch
        self.assertGreater(summary["totals"]["batches"], 3)
        verification = self.evidence / "2026-12" / "ncbi-taxdump"
        statuses = []
        for f in verification.rglob("source-verification.csv"):
            with open(f) as handle:
                statuses += [r["status"] for r in csv.DictReader(handle) if r["path"].endswith(".tar.gz")]
        self.assertEqual(statuses, ["MATCH"])

    def test_file_replaced_during_the_load_is_downloaded_again(self):
        real, calls = fetch.download, []

        def download(url, dest):
            result = real(url, dest)
            if url.endswith("taxdump.tar.gz") and not calls:       # the source swapped the file under us, once
                calls.append(url)
                dest.write_bytes(b"older version")
                return (13, hashlib.sha256(b"older version").hexdigest(), url, {}, hashlib.md5(b"older version").hexdigest())
            return result
        with mock.patch.object(fetch, "download", download):
            summary = self.run_load("2026-12")
        self.assertEqual(len(calls), 1)
        published = self.data / "loads" / "2026-12" / "data" / "ncbi_taxonomy" / "taxdump.tar.gz"
        self.assertEqual(published.read_bytes(), self.taxdump)
        self.assertEqual(summary["totals"]["held"], 1)            # only the web page

    def unpacking_source(self, **extra):
        return fetch.load_sources(json.dumps({"sources": [{"id": "db", "type": "listing", "url": f"{self.server.url}/pub/taxonomy/",
                                                           "include": ["taxdump.tar.gz*"], "dest": "db", "unpack": True, **extra}]}))

    def test_install_scripts_are_left_out_and_recorded(self):
        tax = self.site / "pub" / "taxonomy"
        data = tar_gz({"db/genes.fsa": b">g\nACGT\n", "db/INSTALL.py": b"#!/usr/bin/env python3\nprint()\n"})
        (tax / "taxdump.tar.gz").write_bytes(data)
        (tax / "taxdump.tar.gz.md5").write_text(f"{hashlib.md5(data).hexdigest()}  taxdump.tar.gz\n")
        self.sources = self.unpacking_source(leave_out=["*.py"])
        summary = self.run_load("2026-12")
        self.assertEqual(summary["verdict"], "PASS")
        out = self.data / "loads" / "2026-12" / "data" / "db" / "taxdump.tar.gz.unpacked" / "db"
        self.assertEqual([p.name for p in out.iterdir()], ["genes.fsa"])
        with open(self.evidence / "2026-12" / "db" / "batch-0001" / "left-out.csv") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual([(r["file"], r["rule"], r["archive_sha256"]) for r in rows],
                         [("db/INSTALL.py", "*.py", hashlib.sha256(data).hexdigest())])
        again = self.run_load("2027-01")
        self.assertEqual(again["totals"]["new"] + again["totals"]["changed"], 0)

    def test_without_a_rule_the_script_still_holds_the_archive(self):
        tax = self.site / "pub" / "taxonomy"
        data = tar_gz({"genes.fsa": b">g\nACGT\n", "INSTALL.py": b"#!/usr/bin/env python3\nprint()\n"})
        (tax / "taxdump.tar.gz").write_bytes(data)
        (tax / "taxdump.tar.gz.md5").write_text(f"{hashlib.md5(data).hexdigest()}  taxdump.tar.gz\n")
        self.sources = self.unpacking_source()
        self.assertEqual(self.run_load("2026-12")["totals"]["held"], 1)

    def test_empty_file_is_noted_inside_an_archive_but_held_as_a_download(self):
        (self.site / "files" / "set.tar.gz").write_bytes(tar_gz({"a.tsv": b"", "b.fa": b">g\nACGT\n"}))
        (self.site / "files" / "nothing.tsv").write_bytes(b"")
        self.sources = fetch.load_sources(json.dumps({"sources": [
            {"id": "x", "type": "file", "urls": [f"{self.server.url}/files/{n}" for n in ("set.tar.gz", "nothing.tsv")], "dest": "x"}]}))
        self.run_load("2026-12")
        loads = self.data / "loads" / "2026-12"
        self.assertTrue((loads / "data" / "x" / "set.tar.gz").exists())
        self.assertTrue((loads / "held" / "x" / "nothing.tsv").exists())

    def test_only_the_named_archives_are_unpacked(self):
        tax = self.site / "pub" / "taxonomy"
        data = tar_gz({"genes.fsa": b">g\nACGT\n", "INSTALL.py": b"#!/usr/bin/env python3\nprint()\n"})
        (tax / "toolkit.tar.gz").write_bytes(data)
        urls = [f"{self.server.url}/pub/taxonomy/{name}" for name in ("taxdump.tar.gz", "toolkit.tar.gz")]
        self.sources = fetch.load_sources(json.dumps({"sources": [
            {"id": "db", "type": "file", "urls": urls, "dest": "db", "unpack": ["toolkit*.tar.gz"], "leave_out": ["*.py"]}]}))
        self.assertEqual(self.run_load("2026-12")["verdict"], "PASS")
        out = self.data / "loads" / "2026-12" / "data" / "db"
        self.assertTrue((out / "taxdump.tar.gz").is_file())
        self.assertEqual([p.name for p in (out / "toolkit.tar.gz.unpacked").iterdir()], ["genes.fsa"])

    def test_checksums_kept_in_another_folder(self):
        data = (self.site / "files" / "AMR_CDS.fa").read_bytes()
        catalog = self.site / "pub" / "release-catalog"
        catalog.mkdir()
        listing = catalog / "release238.files.installed"
        def source(pattern):
            return fetch.load_sources(json.dumps({"sources": [{
                "id": "refseq", "type": "file", "url": f"{self.server.url}/files/AMR_CDS.fa", "dest": "refseq",
                "checksums": [f"{self.server.url}/pub/release-catalog/{pattern}"]}]}))
        listing.write_text(f"{hashlib.md5(data).hexdigest()}\tAMR_CDS.fa\n")
        self.sources = source("release*.files.installed")
        self.assertEqual(self.run_load("2026-12")["verdict"], "PASS")
        with open(next((self.evidence / "2026-12" / "refseq").rglob("source-verification.csv"))) as handle:
            statuses = {r["path"]: r["status"] for r in csv.DictReader(handle)}
        self.assertEqual(statuses["refseq/AMR_CDS.fa"], "MATCH")
        self.sources = source("nothing*.files.installed")
        self.assertEqual(self.run_load("2027-01")["fetch_errors"], 1)      # a missing catalog is never silent
        (self.data / "state" / "refseq.json").unlink()
        listing.write_text("0" * 32 + "\tAMR_CDS.fa\n")
        self.sources = source("release*.files.installed")
        self.assertEqual(self.run_load("2027-02")["verdict"], "FAIL")

    def test_archive_that_fails_its_checksum_is_never_unpacked(self):
        (self.site / "pub" / "taxonomy" / "taxdump.tar.gz.md5").write_text("0" * 32 + "  taxdump.tar.gz\n")
        self.sources = self.unpacking_source()
        summary = self.run_load("2026-12")
        self.assertEqual(summary["verdict"], "FAIL")
        self.assertTrue((self.data / "loads" / "2026-12" / "held" / "db" / "taxdump.tar.gz").exists())

    def test_unreachable_source_is_an_error_not_a_pass(self):
        self.sources.append(fetch.load_sources(json.dumps({"sources": [
            {"id": "gone", "type": "file", "url": f"{self.server.url}/files/missing.fa"}]}))[0])
        summary = self.run_load("2026-12")
        self.assertEqual(summary["fetch_errors"], 1)
        self.assertEqual(load.exit_code(summary), 5)

    def test_plan_lists_without_downloading(self):
        rows = {r["source_id"]: r for r in load.plan(self.sources, load.Store(str(self.data / "state")))}
        self.assertEqual(rows["ncbi-taxdump"]["to_fetch"], 2)
        self.assertGreater(rows["ncbi-taxdump"]["approx_bytes"], 1000)
        self.assertFalse((self.data / "loads").exists())


class ParallelLoadTest(LoadTest):
    """The same loads with files downloaded and scanned several at a time."""
    JOBS = 2
    DOWNLOADS = 3


class SourceList(unittest.TestCase):
    def test_invalid_entries_are_all_reported(self):
        bad = {"sources": [
            {"id": "Bad Id", "type": "file", "url": "ftp://x/y"},
            {"id": "ok", "type": "listing", "urls": ["https://a/", "https://b/"]},
            {"id": "ok", "type": "nope", "url": "https://a/x", "dest": "../escape"},
        ]}
        with self.assertRaises(ValueError) as ctx:
            fetch.load_sources(json.dumps(bad))
        message = str(ctx.exception)
        for fragment in ("lowercase", "not an http(s) URL", "exactly one url", "duplicate id", "type must be", "dest"):
            self.assertIn(fragment, message)

    def test_long_source_list_text_is_parsed_not_treated_as_a_path(self):
        # Over Linux PATH_MAX (4096): Path(text).exists() raised "File name too long" in the worker.
        many = {"sources": [{"id": f"src-{i:03d}", "type": "file", "url": f"https://example.org/data/{i}/file.fa.gz",
                             "dest": f"group/src_{i:03d}"} for i in range(120)]}
        text = json.dumps(many, indent=1)
        self.assertGreater(len(text), 4096)
        self.assertEqual(len(fetch.load_sources(text)), 120)

    def test_source_list_is_read_from_a_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sources.json"
            path.write_text(json.dumps({"sources": [{"id": "a", "type": "file", "url": "https://example.org/a.fa"}]}))
            self.assertEqual([s.id for s in fetch.load_sources(path)], ["a"])
            self.assertEqual([s.id for s in fetch.load_sources(str(path))], ["a"])

    def test_index_parsing_keeps_only_entries_under_the_listing(self):
        entries = fetch.parse_index(INDEX.format(date="2026-12-08 13:31", size="77M"), "https://ftp.example/pub/taxonomy/")
        names = {(n, d) for n, d, _, _ in entries}
        self.assertIn(("taxdump.tar.gz", False), names)
        self.assertIn(("sub", True), names)
        self.assertNotIn(("x.gz", False), names)                     # other host
        self.assertEqual([s for n, _, _, s in entries if n == "taxdump.tar.gz"], ["77M"])
        self.assertEqual(fetch.approx_bytes("77M"), 77 * 1024 ** 2)

    def test_redirect_to_another_host_is_refused(self):
        handler = fetch._NoOffHostRedirect()
        import urllib.request
        req = urllib.request.Request("https://ftp.ncbi.nlm.nih.gov/a")
        with self.assertRaises(fetch.FetchError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/a")


class CommandLine(unittest.TestCase):
    def test_usage_errors(self):
        tmp = Path(tempfile.mkdtemp(prefix="refloadcli-"))
        try:
            (tmp / "s.json").write_text(json.dumps({"sources": [{"id": "a", "type": "file", "url": "https://x/a"}]}))
            run = lambda *a: subprocess.run([sys.executable, str(ROOT / "scripts" / "run-reference-load.py"), *a],
                                            capture_output=True, text=True)
            self.assertEqual(run("--sources", str(tmp / "s.json"), "--data", str(tmp / "d")).returncode, 2)
            self.assertEqual(run("--sources", str(tmp / "s.json"), "--data", str(tmp / "d"), "--evidence", str(tmp / "e"),
                                 "--load-id", "x", "--only", "nope").returncode, 2)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()


class _FakeResponse:
    def __init__(self, body: str):
        self.body = body.encode()

    def read(self, limit=-1):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


S3_PAGE = """<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsTruncated>{truncated}</IsTruncated>{token}
{contents}</ListBucketResult>"""


def _s3_contents(*items):
    return "".join(f"<Contents><Key>{k}</Key><LastModified>2026-05-13T10:00:00.000Z</LastModified>"
                   f"<Size>{s}</Size></Contents>" for k, s in items)


class S3ListingTest(unittest.TestCase):
    """A public bucket folder is listed from S3's own paged listing."""

    def source(self, **extra):
        raw = {"id": "busco-lineages", "type": "s3-listing", "url": "https://busco-data.s3.amazonaws.com/lineages/",
               "dest": "busco/lineages", **extra}
        return fetch.load_sources(json.dumps({"sources": [raw]}))[0]

    def test_pages_are_followed_and_folders_skipped(self):
        pages = [S3_PAGE.format(truncated="true", token="<NextContinuationToken>t&amp;1</NextContinuationToken>",
                                contents=_s3_contents(("lineages/", 0), ("lineages/a_odb12.2026-05-13.tar.gz", 100))),
                 S3_PAGE.format(truncated="false", token="",
                                contents=_s3_contents(("lineages/b odb12.2026-05-13.tar.gz", 200),
                                                      ("lineages/notes.txt", 5)))]
        urls = []

        def fake(url, *args, **kwargs):
            urls.append(url)
            return _FakeResponse(pages.pop(0))
        with mock.patch.object(fetch, "_request", fake):
            remotes = list(fetch.list_remote(self.source(include=["*.tar.gz"])))
        self.assertEqual([r.rel for r in remotes], ["a_odb12.2026-05-13.tar.gz", "b odb12.2026-05-13.tar.gz"])
        self.assertEqual(remotes[1].url, "https://busco-data.s3.amazonaws.com/lineages/b%20odb12.2026-05-13.tar.gz")
        self.assertEqual((remotes[0].index_date, remotes[0].index_size), ("2026-05-13T10:00:00.000Z", "100"))
        self.assertIn("delimiter=%2F", urls[0])
        self.assertIn("continuation-token=t%261", urls[1])

    def test_only_s3_bucket_urls_are_accepted(self):
        for url in ("https://example.com/lineages/", "http://busco-data.s3.amazonaws.com/lineages/",
                    "https://busco-data.s3.amazonaws.com/?list-type=2"):
            with self.assertRaises(ValueError):
                fetch.load_sources(json.dumps({"sources": [{"id": "x", "type": "s3-listing", "url": url}]}))

    def test_a_page_that_is_not_a_listing_is_an_error(self):
        with mock.patch.object(fetch, "_request", lambda *a, **k: _FakeResponse("<html>maintenance</html>")):
            with self.assertRaises(fetch.FetchError):
                list(fetch.list_remote(self.source()))


ASSEMBLY_REPORT = """#   See ftp://ftp.ncbi.nlm.nih.gov/genomes/README_assembly_summary.txt for a description of the columns
#assembly_accession\tversion_status\tassembly_level\tseq_rel_date\tftp_path\tgbrs_paired_asm\tpaired_asm_comp\tgenome_size
GCA_000005845.2\tlatest\tComplete Genome\t2013/09/26\thttps://ftp.ncbi.nlm.nih.gov/genomes/all/GCA/000/005/845/GCA_000005845.2_ASM584v2\tGCF_000005845.2\tidentical\t4641652
GCA_000001111.1\tlatest\tComplete Genome\t2020/01/02\thttps://ftp.ncbi.nlm.nih.gov/genomes/all/GCA/000/001/111/GCA_000001111.1_X1\tna\tna\t1000
GCA_000002222.1\tlatest\tContig\t2020/01/02\thttps://ftp.ncbi.nlm.nih.gov/genomes/all/GCA/000/002/222/GCA_000002222.1_X2\tna\tna\t1000
GCA_000003333.1\treplaced\tComplete Genome\t2020/01/02\thttps://ftp.ncbi.nlm.nih.gov/genomes/all/GCA/000/003/333/GCA_000003333.1_X3\tna\tna\t1000
GCA_000004444.1\tlatest\tComplete Genome\t2020/01/02\tna\tna\tna\t1000
GCA_000006666.1\tlatest\tComplete Genome\t2020/01/02\thttps://elsewhere.example/genomes/all/GCA_000006666.1_X6\tna\tna\t1000
"""


class AssemblyReportTest(unittest.TestCase):
    """Genomes chosen from NCBI's assembly report, each with the checksum list NCBI publishes for its folder."""

    def remotes(self, **extra):
        raw = {"id": "genbank", "type": "ncbi-assemblies", "dest": "genbank",
               "url": "https://ftp.ncbi.nlm.nih.gov/genomes/ASSEMBLY_REPORTS/assembly_summary_genbank.txt",
               "assembly_level": ["Complete Genome"], "files": ["_genomic.fna.gz"], **extra}
        source = fetch.load_sources(json.dumps({"sources": [raw]}))[0]

        def fake_download(url, dest):
            Path(dest).write_text(ASSEMBLY_REPORT)
            return 0, "", url, {}, ""
        with mock.patch.object(fetch, "download", fake_download):
            return list(fetch.list_remote(source))

    def test_takes_latest_complete_genomes_on_ncbi_only(self):
        rels = [r.rel for r in self.remotes()]
        self.assertEqual(rels, ["GCA_000005845.2_ASM584v2/GCA_000005845.2_ASM584v2_genomic.fna.gz",
                                "GCA_000005845.2_ASM584v2/md5checksums.txt",
                                "GCA_000001111.1_X1/GCA_000001111.1_X1_genomic.fna.gz",
                                "GCA_000001111.1_X1/md5checksums.txt"])
        first = self.remotes()[0]
        self.assertEqual(first.url, "https://ftp.ncbi.nlm.nih.gov/genomes/all/GCA/000/005/845/"
                                    "GCA_000005845.2_ASM584v2/GCA_000005845.2_ASM584v2_genomic.fna.gz")
        self.assertEqual((first.index_date, first.index_size), ("2013/09/26", str(int(4641652 * 0.3))))

    def test_can_leave_out_assemblies_identical_to_refseq(self):
        rels = [r.rel for r in self.remotes(skip_identical_refseq=True)]
        self.assertEqual(rels, ["GCA_000001111.1_X1/GCA_000001111.1_X1_genomic.fna.gz", "GCA_000001111.1_X1/md5checksums.txt"])

    def test_limit_takes_the_first_assemblies_only(self):
        self.assertEqual(len(self.remotes(limit=1)), 2)

    def test_needs_levels_and_file_suffixes(self):
        for bad in ({"assembly_level": []}, {"files": []}, {"files": ["../x"]}):
            raw = {"id": "g", "type": "ncbi-assemblies", "url": "https://ftp.ncbi.nlm.nih.gov/x.txt",
                   "assembly_level": ["Complete Genome"], "files": ["_genomic.fna.gz"], **bad}
            with self.assertRaises(ValueError):
                fetch.load_sources(json.dumps({"sources": [raw]}))

    def test_ncbi_folder_checksums_verify_the_genome(self):
        from package_scanner.reference_files import sources
        tmp = Path(tempfile.mkdtemp(prefix="asm-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        folder = tmp / "genbank" / "GCA_1.1_X"
        folder.mkdir(parents=True)
        (folder / "md5checksums.txt").write_text("0123456789abcdef0123456789abcdef  ./GCA_1.1_X_genomic.fna.gz\n"
                                                 "fedcba9876543210fedcba9876543210  ./GCA_1.1_X_protein.faa.gz\n")
        expected = sources.collect_expected([(folder / "md5checksums.txt", "genbank/GCA_1.1_X/md5checksums.txt")])
        self.assertEqual(sources.lookup(expected, "genbank/GCA_1.1_X/GCA_1.1_X_genomic.fna.gz").digest,
                         "0123456789abcdef0123456789abcdef")


class BuscoVersionsTest(unittest.TestCase):
    """BUSCO's file_versions.tsv names each dated archive by dataset and date; entries match by file name."""

    def test_maps_datasets_to_archive_names(self):
        from package_scanner.reference_files import sources
        tmp = Path(tempfile.mkdtemp(prefix="busco-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        tsv = tmp / "file_versions.tsv"
        tsv.write_text("acari_odb12\t2026-06-12\t16e725be3df15753e6a4cf719df8899a\tEukaryota\tlineages\n"
                       "list_of_reference_markers.archaea_odb10.txt\t2019-12-16\t0143477e3666a5bcdec26a826eb01ab4\tProkaryota\tplacement_files\n"
                       "not a checksum row\n")
        self.assertEqual(sources.checksum_algorithm(PurePosixPath("busco/file_versions.tsv")), "md5")
        expected = sources.collect_expected([(tsv, "busco/file_versions.tsv")])
        self.assertEqual(sources.lookup(expected, "busco/lineages/acari_odb12.2026-06-12.tar.gz").digest,
                         "16e725be3df15753e6a4cf719df8899a")
        self.assertEqual(sources.lookup(expected, "busco_placement/list_of_reference_markers.archaea_odb10.2019-12-16.txt.tar.gz").digest,
                         "0143477e3666a5bcdec26a826eb01ab4")
        self.assertIsNone(sources.lookup(expected, "busco/lineages/acari_odb12.2026-01-01.tar.gz"))

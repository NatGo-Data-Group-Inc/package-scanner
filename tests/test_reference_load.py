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
from pathlib import Path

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


class LoadTest(unittest.TestCase):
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
                           load.Store(str(self.evidence)), batch_bytes=batch_bytes, malware=self.malware)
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

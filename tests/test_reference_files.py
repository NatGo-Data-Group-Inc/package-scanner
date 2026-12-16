"""Reference-file scanner: identification, safe unpacking, checks, policy, coverage and the CLI."""
import csv
import gzip
import io
import json
import os
import pickle
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from package_scanner.reference_files import checks, extract  # noqa: E402
from package_scanner.reference_files.identify import extension_mismatch, identify  # noqa: E402
from package_scanner.reference_files.policy import Policy  # noqa: E402
from package_scanner.reference_files.scan import scan_submission  # noqa: E402

ELF = b"\x7fELF\x02\x01\x01" + b"\x00" * 64
FAKE_CLAMSCAN = """#!/usr/bin/env python3
import os, sys
if "--version" in sys.argv:
    print("ClamAV 1.4.0 (test double)"); sys.exit(0)
root = sys.argv[-1]
paths = [root] if os.path.isfile(root) else [os.path.join(d, f) for d, _, fs in os.walk(root) for f in fs]
hit = False
for p in paths:
    data = open(p, "rb").read()
    if os.environ.get("FAKE_CLAM_LIMIT") and len(data) > int(os.environ["FAKE_CLAM_LIMIT"]):
        print(p + ": Heuristics.Limits.Exceeded.MaxFileSize FOUND"); hit = True; continue
    if b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in data:
        print(p + ": Eicar-Test-Signature FOUND"); hit = True
    elif b"PRETEND-TOO-BIG" in data:
        print(p + ": Heuristics.Limits.Exceeded.MaxFileSize FOUND"); hit = True
    elif b"PRETEND-SILENT" not in data:
        print(p + ": OK")
sys.exit(1 if hit else 0)
"""


def zip_bytes(members: dict, encrypted: bool = False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    data = bytearray(buf.getvalue())
    if encrypted:
        # zipfile clears flag bits on write, so set "encrypted" (bit 0) in every
        # local header (flags at +6) and central directory entry (flags at +8).
        for signature, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            start = 0
            while (pos := data.find(signature, start)) != -1:
                data[pos + offset] |= 0x01
                start = pos + 4
    return bytes(data)


def tar_gz_bytes(members: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def make_submission(root: Path) -> Path:
    sub = root / "submission"
    sub.mkdir()
    (sub / "clean.csv").write_text("sample,count\nA,1\nB,-3\n")
    (sub / "formula.csv").write_text('name,value\nx,"=HYPERLINK(""http://evil"",""click"")"\ny,2\n')
    (sub / "notes.txt").write_text("deploy key AKIAABCDEFGHIJKLMNOP for later\n")
    (sub / "seq.fa").write_text(">chr1\nACGTACGT\n")
    (sub / "variants.vcf.gz").write_bytes(gzip.compress(b"##fileformat=VCFv4.2\n#CHROM\tPOS\n1\t100\n"))
    (sub / "macro.xlsm").write_bytes(zip_bytes({"[Content_Types].xml": b"<Types/>", "xl/workbook.xml": b"<w/>", "xl/vbaProject.bin": b"VBA"}))
    (sub / "links.xlsx").write_bytes(zip_bytes({"[Content_Types].xml": b"<Types/>", "xl/workbook.xml": b"<w/>",
                                                "xl/externalLinks/externalLink1.xml": b"<x/>"}))
    (sub / "report.pdf").write_bytes(b"%PDF-1.4\n1 0 obj << /OpenAction 2 0 R /JS (app.alert(1)) >>\nendobj\n")
    (sub / "program.csv").write_bytes(ELF)
    (sub / "model.pkl").write_bytes(pickle.dumps({"a": 1}, protocol=4))
    (sub / "eicar.txt").write_text("X5O!P%@AP EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*\n")
    (sub / "empty.dat").write_bytes(b"")
    (sub / "blob.bin").write_bytes(bytes(range(256)) * 4)
    (sub / "nested.zip").write_bytes(zip_bytes({"inner.tar.gz": tar_gz_bytes({"deep/deep.csv": b"a,b\n1,2\n", "deep/payload": ELF})}))
    evil = io.BytesIO()
    with tarfile.open(fileobj=evil, mode="w") as tar:
        info = tarfile.TarInfo("../escape.txt"); info.size = 2; tar.addfile(info, io.BytesIO(b"hi"))
        link = tarfile.TarInfo("etc-passwd"); link.type = tarfile.SYMTYPE; link.linkname = "/etc/passwd"; tar.addfile(link)
        ok = tarfile.TarInfo("fine.txt"); ok.size = 3; tar.addfile(ok, io.BytesIO(b"ok\n"))
    (sub / "evil.tar").write_bytes(evil.getvalue())
    (sub / "locked.zip").write_bytes(zip_bytes({"secret.csv": b"a,b\n"}, encrypted=True))
    return sub


class Identify(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="refid-"))
        self.sub = make_submission(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_content_decides_the_type(self):
        expected = {
            "clean.csv": "csv", "seq.fa": "fasta", "variants.vcf.gz": "vcf", "macro.xlsm": "xlsx", "links.xlsx": "xlsx",
            "report.pdf": "pdf", "program.csv": "executable", "model.pkl": "pickle", "empty.dat": "empty",
            "blob.bin": "unknown", "nested.zip": "zip", "evil.tar": "tar", "notes.txt": "text",
        }
        for name, kind in expected.items():
            with self.subTest(name=name):
                self.assertEqual(identify(self.sub / name).kind, kind)

    def test_genomic_and_bam_inside_gzip(self):
        bam = self.tmp / "reads.bam"
        bam.write_bytes(gzip.compress(b"BAM\x01" + b"\x00" * 100))
        self.assertEqual(identify(bam).kind, "bam")
        self.assertEqual(identify(self.sub / "variants.vcf.gz").family, "genomic")

    def test_extension_mismatch(self):
        self.assertIn("suggests csv", extension_mismatch(self.sub / "program.csv", identify(self.sub / "program.csv")))
        self.assertIsNone(extension_mismatch(self.sub / "clean.csv", identify(self.sub / "clean.csv")))
        self.assertIsNone(extension_mismatch(self.sub / "variants.vcf.gz", identify(self.sub / "variants.vcf.gz")))


class SafeUnpacking(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="refx-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_member_paths_that_escape_are_refused(self):
        for bad in ("../x", "/etc/passwd", "a/../../x", "C:/Windows/x", "..\\x"):
            with self.subTest(bad=bad):
                self.assertIsNone(extract.safe_member_path(bad))
        self.assertEqual(str(extract.safe_member_path("./a/b.csv")), "a/b.csv")

    def test_root_directory_entry_is_not_traversal(self):
        # CARD's latest/data tarball starts with a "." directory entry; it was flagged ARCHIVE_TRAVERSAL.
        src = self.tmp / "src"
        src.mkdir()
        (src / "aro_categories.tsv").write_text("a\tb\n")
        archive = self.tmp / "card.tar.bz2"
        with tarfile.open(archive, "w:bz2") as tar:
            tar.add(src, arcname=".")
        result = extract.extract_tar(archive, self.tmp / "out", extract.Budget(extract.Limits()), extract.Limits())
        self.assertEqual([i.code for i in result.issues], [])
        self.assertTrue((self.tmp / "out" / "aro_categories.tsv").exists())
        for name in (".", "./", ".\\"):
            self.assertTrue(extract.is_archive_root(name), name)
        for name in ("/", "../", "a/"):
            self.assertFalse(extract.is_archive_root(name), name)

    def test_zip_bomb_stops_at_the_ratio_limit(self):
        bomb = self.tmp / "bomb.zip"
        bomb.write_bytes(zip_bytes({"zeros.bin": b"\x00" * (8 * 1024 * 1024)}))
        limits = extract.Limits(max_ratio=50)
        result = extract.extract_zip(bomb, self.tmp / "out", extract.Budget(limits), limits)
        self.assertEqual([i.code for i in result.issues], ["ARCHIVE_LIMIT"])
        self.assertEqual(result.extracted, [])

    def test_total_budget_is_enforced(self):
        archive = self.tmp / "big.zip"
        archive.write_bytes(zip_bytes({"a.bin": os.urandom(2 * 1024 * 1024)}))
        limits = extract.Limits(max_total_bytes=1024 * 1024)
        result = extract.extract_zip(archive, self.tmp / "out", extract.Budget(limits), limits)
        self.assertEqual([i.code for i in result.issues], ["ARCHIVE_LIMIT"])


class FullScan(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="refscan-"))
        self.sub = make_submission(self.tmp)
        fake = self.tmp / "clamscan"
        fake.write_text(FAKE_CLAMSCAN.replace("#!/usr/bin/env python3", f"#!{sys.executable}"))
        fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
        self.malware = checks.MalwareScanner(binary=str(fake), version="ClamAV test double")
        self.out = self.tmp / "out"
        self.summary = scan_submission(self.sub, self.out, malware=self.malware)
        self.findings = list(csv.DictReader(open(self.out / "findings.csv")))
        self.coverage = {r["path"]: r for r in csv.DictReader(open(self.out / "coverage.csv"))}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def codes(self, path):
        return {f["code"] for f in self.findings if f["path"] == path}

    def test_overall_verdict_fails(self):
        self.assertEqual(self.summary["verdict"], "FAIL")

    def test_each_hazard_is_caught(self):
        expectations = {
            "formula.csv": {"CSV_FORMULA"},
            "notes.txt": {"SECRET"},
            "macro.xlsm": {"OFFICE_MACROS"},
            "links.xlsx": {"OFFICE_EXTERNAL_LINK"},
            "report.pdf": {"PDF_ACTIVE_CONTENT"},
            "program.csv": {"EXECUTABLE", "TYPE_MISMATCH"},
            "model.pkl": {"PICKLE_NO_REFERENCES"},
            "eicar.txt": {"MALWARE_DETECTED"},
            "blob.bin": {"TYPE_NOT_ALLOWED"},
            "evil.tar": {"ARCHIVE_TRAVERSAL", "ARCHIVE_LINK"},
            "locked.zip": {"ARCHIVE_ENCRYPTED"},
            "nested.zip!/inner.tar.gz!/deep/payload": {"EXECUTABLE"},
        }
        for path, codes in expectations.items():
            with self.subTest(path=path):
                self.assertTrue(codes <= self.codes(path), f"{path}: {self.codes(path)}")

    def test_clean_files_pass(self):
        for path in ("clean.csv", "seq.fa", "variants.vcf.gz", "empty.dat", "evil.tar!/fine.txt", "nested.zip!/inner.tar.gz!/deep/deep.csv"):
            with self.subTest(path=path):
                self.assertEqual(self.coverage[path]["verdict"], "PASS", self.codes(path))

    def test_negative_numbers_are_not_formulas(self):
        self.assertNotIn("CSV_FORMULA", self.codes("clean.csv"))

    def test_nested_archives_are_inventoried_with_hashes(self):
        manifest = {r["path"]: r for r in csv.DictReader(open(self.out / "manifest.csv"))}
        member = manifest["nested.zip!/inner.tar.gz!/deep/deep.csv"]
        self.assertEqual(member["parent"], "nested.zip!/inner.tar.gz")
        self.assertRegex(member["sha256"], r"^[0-9a-f]{64}$")

    def test_coverage_records_what_ran(self):
        self.assertIn("malware", self.coverage["clean.csv"]["checks_run"])
        self.assertIn("formula-injection", self.coverage["clean.csv"]["checks_run"])
        self.assertIn("secrets: not applied to genomic", self.coverage["seq.fa"]["checks_not_run"])
        self.assertEqual(self.summary["malware_scanner"], "ClamAV test double")

    def test_policy_is_recorded_in_the_summary(self):
        self.assertEqual(self.summary["policy"]["actions"]["OFFICE_MACROS"], "block")


class PolicyAndCoverage(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="refpol-"))
        self.sub = self.tmp / "sub"
        self.sub.mkdir()
        (self.sub / "formula.csv").write_text("a\n=1+1\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_without_clamav_nothing_passes_silently(self):
        summary = scan_submission(self.sub, self.tmp / "out", malware=checks.MalwareScanner(binary=None))
        self.assertEqual(summary["verdict"], "REVIEW")
        self.assertIn("MALWARE_NOT_SCANNED", summary["findings_by_code"])
        self.assertEqual(summary["coverage"]["files_not_fully_checked"], 1)

    def test_policy_file_overrides_actions(self):
        policy_file = self.tmp / "policy.json"
        policy_file.write_text(json.dumps({"name": "test", "actions": {"CSV_FORMULA": "info", "MALWARE_NOT_SCANNED": "info"}}))
        summary = scan_submission(self.sub, self.tmp / "out", policy=Policy.load(policy_file),
                                  malware=checks.MalwareScanner(binary=None))
        self.assertEqual(summary["verdict"], "PASS")

    def test_invalid_policy_action_is_rejected(self):
        bad = self.tmp / "bad.json"
        bad.write_text(json.dumps({"actions": {"CSV_FORMULA": "ignore"}}))
        with self.assertRaises(ValueError):
            Policy.load(bad)

    def test_unknown_finding_code_defaults_to_review(self):
        self.assertEqual(Policy().action("SOMETHING_NEW"), "review")


class SampleRunFixes(unittest.TestCase):
    """Problems found scanning real biobank sources on 8 Dec 2026."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="refsample-"))
        self.sub = self.tmp / "sub"
        self.sub.mkdir()
        self.malware = checks.MalwareScanner(binary=None)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def scan(self):
        out = self.tmp / "out"
        summary = scan_submission(self.sub, out, malware=self.malware)
        with open(out / "findings.csv") as f:
            findings = list(csv.DictReader(f))
        with open(out / "source-verification.csv") as f:
            verification = {r["path"]: r for r in csv.DictReader(f)}
        return summary, findings, verification

    def test_web_page_saved_under_a_data_name_is_a_mismatch(self):
        page = "<!doctype html>\n<html><head><title>Down for maintenance</title></head></html>\n"
        (self.sub / "lineages.csv").write_text(page)
        (self.sub / "VFDB_setA_nt.fas.gz").write_text(page)
        (self.sub / "download.htm").write_text(page)
        self.assertEqual(identify(self.sub / "lineages.csv").kind, "html")
        _, findings, _ = self.scan()
        codes = {(f["path"], f["code"]) for f in findings}
        self.assertIn(("lineages.csv", "TYPE_MISMATCH"), codes)
        self.assertIn(("VFDB_setA_nt.fas.gz", "TYPE_MISMATCH"), codes)
        self.assertNotIn(("download.htm", "TYPE_MISMATCH"), codes)
        self.assertIn(("download.htm", "TYPE_NOT_ALLOWED"), codes)   # web pages need a person to look

    def test_strand_columns_are_not_formulas(self):
        (self.sub / "catalog.tsv").write_text("gene\tstrand\tnote\nblaTEM\t+\t-\nmecA\t-\t--\n")
        (self.sub / "real.tsv").write_text("gene\tvalue\nx\t-cmd|calc\n")
        _, findings, _ = self.scan()
        flagged = {f["path"] for f in findings if f["code"] == "CSV_FORMULA"}
        self.assertEqual(flagged, {"real.tsv"})

    def test_text_that_cannot_run_is_noted_not_held(self):
        (self.sub / "contacts.tsv").write_text("name\tphone\tnote\nA\t+33 1 53 70 20 00\t= standard inoculum\nB\t+61 (0)8 8313\tx\n")
        for number, cell in enumerate(["=HYPERLINK(1)", "=cmd|' /C calc'!A0", "+SUM (A1)", "@Sheet2!A1", "=1+WEBSERVICE(A1)"]):
            (self.sub / f"bad{number}.tsv").write_text(f"a\tb\nx\t{cell}\n")
        _, findings, _ = self.scan()
        by_path = {f["path"]: (f["code"], f["action"]) for f in findings if "FORMULA" in f["code"]}
        self.assertEqual(by_path.pop("contacts.tsv"), ("FORMULA_LIKE_TEXT", "info"))
        self.assertEqual(by_path, {f"bad{n}.tsv": ("CSV_FORMULA", "review") for n in range(5)})

    def test_fsa_and_fas_are_fasta(self):
        (self.sub / "plasmids.fsa").write_text(">p1\nACGT\n")
        self.assertIsNone(extension_mismatch(self.sub / "plasmids.fsa", identify(self.sub / "plasmids.fsa")))

    @unittest.skipUnless(shutil.which("compress") and shutil.which("gzip"), "needs compress and gzip")
    def test_unix_compress_tar_is_unpacked_and_scanned(self):
        tar_path = self.tmp / "taxdump.tar"
        with tarfile.open(tar_path, "w") as tar:
            for name, data in {"names.dmp": b"1\t|\troot\n", "payload": ELF}.items():
                info = tarfile.TarInfo(name); info.size = len(data); tar.addfile(info, io.BytesIO(data))
        subprocess.run(["compress", "-f", str(tar_path)], check=True)
        shutil.move(str(tar_path) + ".Z", self.sub / "taxdump.tar.Z")
        self.assertEqual(identify(self.sub / "taxdump.tar.Z").detail, "compress -> tar")
        summary, findings, _ = self.scan()
        codes = {(f["path"], f["code"]) for f in findings}
        self.assertIn(("taxdump.tar.Z!/payload", "EXECUTABLE"), codes)
        self.assertNotIn(("taxdump.tar.Z", "TYPE_NOT_ALLOWED"), codes)
        self.assertNotIn("ARCHIVE_CORRUPT", summary["findings_by_code"])

    @unittest.skipUnless(shutil.which("gzip"), "needs gzip")
    def test_corrupt_unix_compress_is_reported(self):
        (self.sub / "broken.tar.Z").write_bytes(b"\x1f\x9d\x90" + os.urandom(64))
        summary, _, _ = self.scan()
        self.assertTrue({"ARCHIVE_CORRUPT", "TYPE_NOT_ALLOWED"} & set(summary["findings_by_code"]), summary["findings_by_code"])

    def test_published_checksums_are_verified(self):
        import hashlib
        good, bad = b"taxonomy data\n", b"tampered\n"
        (self.sub / "taxdump.tar.gz").write_bytes(good)
        (self.sub / "taxdump.tar.gz.md5").write_text(f"{hashlib.md5(good).hexdigest()}  taxdump.tar.gz\n")
        genomes = self.sub / "GCA_000001"
        genomes.mkdir()
        (genomes / "GCA_000001_genomic.fna.gz").write_bytes(gzip.compress(b">c1\nACGT\n"))
        (genomes / "GCA_000001_protein.faa.gz").write_bytes(bad)
        (genomes / "md5checksums.txt").write_text(
            f"{hashlib.md5((genomes / 'GCA_000001_genomic.fna.gz').read_bytes()).hexdigest()}  ./GCA_000001_genomic.fna.gz\n"
            f"{hashlib.md5(good).hexdigest()}  ./GCA_000001_protein.faa.gz\n"
            f"{'0' * 32}  ./GCA_000001_rna.fna.gz\n")
        (self.sub / "AMR_CDS.fa").write_text(">a\nACGT\n")
        (self.sub / "SHA256SUMS").write_text(f"MD5 (nothing.txt) = {'1' * 32}\n")
        summary, findings, verification = self.scan()
        self.assertEqual(verification["taxdump.tar.gz"]["status"], "MATCH")
        self.assertEqual(verification["GCA_000001/GCA_000001_genomic.fna.gz"]["status"], "MATCH")
        self.assertEqual(verification["GCA_000001/GCA_000001_protein.faa.gz"]["status"], "MISMATCH")
        self.assertEqual(verification["AMR_CDS.fa"]["status"], "NO_PUBLISHED_CHECKSUM")
        self.assertEqual(verification["taxdump.tar.gz.md5"]["status"], "CHECKSUM_FILE")
        self.assertIn(("GCA_000001/GCA_000001_protein.faa.gz", "SOURCE_CHECKSUM_MISMATCH"),
                      {(f["path"], f["code"]) for f in findings})
        self.assertEqual(summary["verdict"], "FAIL")
        self.assertEqual(summary["source_verification"]["listed_but_not_submitted"], 2)
        self.assertEqual(summary["source_verification"]["by_status"]["MATCH"], 2)


class RefSeqCatalog(unittest.TestCase):
    def test_catalog_entries_match_files_in_another_folder(self):
        import hashlib
        tmp = Path(tempfile.mkdtemp(prefix="refseq-"))
        try:
            sub = tmp / "sub"
            (sub / "release-catalog").mkdir(parents=True)
            (sub / "complete").mkdir()
            good = gzip.compress(b">NC_1\nACGT\n")
            (sub / "complete" / "complete.1.1.genomic.fna.gz").write_bytes(good)
            (sub / "complete" / "complete.2.1.genomic.fna.gz").write_bytes(gzip.compress(b">NC_2\nTTTT\n"))
            (sub / "release-catalog" / "release238.files.installed").write_text(
                f"{hashlib.md5(good).hexdigest()}\tcomplete.1.1.genomic.fna.gz\n"
                f"{'0' * 32}\tcomplete.2.1.genomic.fna.gz\n"
                f"{'1' * 32}\tvertebrate_other.1.1.genomic.fna.gz\n")
            scan_submission(sub, tmp / "out", malware=checks.MalwareScanner(binary=None))
            with open(tmp / "out" / "source-verification.csv") as f:
                rows = {r["path"]: r["status"] for r in csv.DictReader(f)}
            self.assertEqual(rows["complete/complete.1.1.genomic.fna.gz"], "MATCH")
            self.assertEqual(rows["complete/complete.2.1.genomic.fna.gz"], "MISMATCH")
            self.assertEqual(rows["release-catalog/release238.files.installed"], "CHECKSUM_FILE")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class CommandLine(unittest.TestCase):
    def test_exit_codes_and_output(self):
        tmp = Path(tempfile.mkdtemp(prefix="refcli-"))
        try:
            (tmp / "in").mkdir()
            (tmp / "in" / "a.csv").write_text("x,y\n1,2\n")
            result = subprocess.run([sys.executable, str(ROOT / "scripts" / "scan-reference-files.py"), str(tmp / "in"),
                                     "--out", str(tmp / "out")], capture_output=True, text=True, env={**os.environ, "PATH": "/usr/bin:/bin"})
            self.assertEqual(result.returncode, 3, result.stderr)   # REVIEW: no ClamAV on this PATH
            self.assertIn("verdict: REVIEW", result.stdout)
            self.assertIn("not installed", result.stdout)
            for name in ("manifest.csv", "findings.csv", "coverage.csv", "source-verification.csv", "summary.json"):
                self.assertTrue((tmp / "out" / name).exists())
            missing = subprocess.run([sys.executable, str(ROOT / "scripts" / "scan-reference-files.py"), str(tmp / "nope"),
                                      "--out", str(tmp / "o")], capture_output=True, text=True)
            self.assertEqual(missing.returncode, 2)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class EveryByteIsScanned(unittest.TestCase):
    """Files over ClamAV's size limit are scanned in pieces or by their contents, never waved through."""

    EICAR = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    LIMIT = 2000

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="refbig-"))
        self.sub = self.tmp / "sub"
        self.sub.mkdir()
        fake = self.tmp / "clamscan"
        fake.write_text(FAKE_CLAMSCAN)
        fake.chmod(0o755)
        self.malware = checks.MalwareScanner(binary=str(fake), version="test", piece_bytes=1500, piece_overlap=100)
        os.environ["FAKE_CLAM_LIMIT"] = str(self.LIMIT)

    def tearDown(self):
        os.environ.pop("FAKE_CLAM_LIMIT", None)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def scan(self):
        out = self.tmp / "out"
        summary = scan_submission(self.sub, out, malware=self.malware)
        with open(out / "coverage.csv") as f:
            coverage = {r["path"]: r for r in csv.DictReader(f)}
        with open(out / "findings.csv") as f:
            codes = {}
            for row in csv.DictReader(f):
                codes.setdefault(row["path"], set()).add(row["code"])
        return summary, coverage, codes

    @staticmethod
    def noise(size: int) -> bytes:
        """DNA that does not compress below the limit."""
        import random
        rng = random.Random(1)
        return b">s\n" + bytes(rng.choice(b"ACGT") for _ in range(size))

    def test_big_data_file_passes_in_pieces(self):
        (self.sub / "big.fa").write_bytes(self.noise(5000))
        summary, coverage, _ = self.scan()
        self.assertEqual(coverage["big.fa"]["verdict"], "PASS")
        self.assertIn("malware-pieces(4)", coverage["big.fa"]["checks_run"])
        self.assertEqual(summary["malware_scan"], {"scanned_whole": 0, "scanned_in_pieces": 1,
                                                   "scanned_by_contents_and_pieces": 0, "not_scanned": 0})

    def test_pieces_cover_every_byte_once_plus_overlap(self):
        for size in (1499, 1500, 1501, 2900, 2901, 4300):
            with self.subTest(size=size):
                pieces, signature, problem = self.malware.scan_in_pieces(io.BytesIO(b"x" * size), self.tmp)
                self.assertEqual((signature, problem), (None, None))
                self.assertEqual(pieces, 1 if size <= 1500 else 1 + -(-(size - 1500) // 1400))

    def test_marker_across_a_cut_or_at_the_end_is_found(self):
        for at in (1500 - 10, 2900 - 5, 5000 - len(self.EICAR)):
            with self.subTest(at=at):
                data = bytearray(b"x" * 5000)
                data[at:at + len(self.EICAR)] = self.EICAR
                (self.sub / "big.txt").write_bytes(bytes(data))
                _, coverage, codes = self.scan()
                self.assertIn("MALWARE_DETECTED", codes["big.txt"])
                self.assertEqual(coverage["big.txt"]["verdict"], "FAIL")

    def test_gzipped_sequence_is_scanned_unpacked_too(self):
        data = self.noise(12000)
        (self.sub / "ok.fa.gz").write_bytes(gzip.compress(data))
        (self.sub / "bad.fa.gz").write_bytes(gzip.compress(data + self.EICAR))
        _, coverage, codes = self.scan()
        self.assertEqual(coverage["ok.fa.gz"]["verdict"], "PASS")
        self.assertIn("malware-unpacked-pieces", coverage["ok.fa.gz"]["checks_run"])
        self.assertIn("MALWARE_DETECTED", codes["bad.fa.gz"])

    def test_archive_is_judged_by_its_contents(self):
        (self.sub / "ok.tar.gz").write_bytes(tar_gz_bytes({"a.fa": self.noise(12000), "b.fa": self.noise(1000)}))
        summary, coverage, _ = self.scan()
        self.assertEqual(coverage["ok.tar.gz"]["verdict"], "PASS")
        self.assertIn("malware-contents+pieces", coverage["ok.tar.gz"]["checks_run"])
        self.assertEqual(summary["malware_scan"]["not_scanned"], 0)

    def test_archive_with_infected_unscanned_or_refused_contents_is_held(self):
        filler = self.noise(9000)
        pdf = b"%PDF-1.4\n" + filler
        (self.sub / "infected.tar.gz").write_bytes(tar_gz_bytes({"a.fa": filler, "b.txt": self.EICAR}))
        (self.sub / "unscanned.tar.gz").write_bytes(tar_gz_bytes({"a.pdf": pdf}))
        (self.sub / "refused.tar.gz").write_bytes(tar_gz_bytes({"a.fa": filler, "../up.txt": b"x"}))
        _, coverage, codes = self.scan()
        self.assertIn("MALWARE_DETECTED", codes["infected.tar.gz"])
        self.assertEqual(coverage["infected.tar.gz"]["verdict"], "FAIL")
        for name in ("unscanned.tar.gz", "refused.tar.gz"):
            self.assertIn("MALWARE_NOT_SCANNED", codes[name])
            self.assertNotEqual(coverage[name]["verdict"], "PASS")

    def test_types_that_need_whole_file_parsing_are_not_pieced(self):
        (self.sub / "big.pdf").write_bytes(b"%PDF-1.4\n" + self.noise(5000))
        (self.sub / "big.zst").write_bytes(b"(\xb5/\xfd" + self.noise(5000))
        summary, _, codes = self.scan()
        self.assertIn("MALWARE_NOT_SCANNED", codes["big.pdf"])
        self.assertIn("MALWARE_NOT_SCANNED", codes["big.zst"])
        self.assertEqual(summary["malware_scan"]["not_scanned"], 2)

    def test_encrypted_is_still_not_scanned(self):
        script = Path(self.malware.binary)
        script.write_text(FAKE_CLAMSCAN.replace("Heuristics.Limits.Exceeded.MaxFileSize", "Heuristics.Encrypted.Zip"))
        (self.sub / "big.fa").write_bytes(self.noise(5000))
        _, _, codes = self.scan()
        self.assertIn("MALWARE_NOT_SCANNED", codes["big.fa"])

    def test_piece_over_the_total_limit_is_cut_smaller(self):
        # ClamAV stand-in: a 1500-byte piece is over the total limit, its 375-byte parts are not.
        script = FAKE_CLAMSCAN.replace('    if os.environ.get("FAKE_CLAM_LIMIT")', """    if 400 < len(data) <= 1500 and "piece" in p:
        print(p + ": Heuristics.Limits.Exceeded.MaxScanSize FOUND"); hit = True; continue
    if os.environ.get("FAKE_CLAM_LIMIT")""")
        Path(self.malware.binary).write_text(script)
        (self.sub / "ok.fa").write_bytes(self.noise(5000))
        for at in (350, 1300, 4000, 5000 - len(self.EICAR)):
            data = bytearray(b"x" * 5000)
            data[at:at + len(self.EICAR)] = self.EICAR
            (self.sub / f"bad{at}.txt").write_bytes(bytes(data))
        _, coverage, codes = self.scan()
        self.assertEqual(coverage["ok.fa"]["verdict"], "PASS")
        self.assertEqual(sum("MALWARE_DETECTED" in c for c in codes.values()), 4)

    def test_a_file_clamav_says_nothing_about_is_held(self):
        (self.sub / "ok.txt").write_text("fine\n")
        (self.sub / "silent.txt").write_text("PRETEND-SILENT\n")
        (self.sub / "big.fa").write_bytes(self.noise(5000) + b"PRETEND-SILENT")
        summary, coverage, codes = self.scan()
        self.assertEqual(coverage["ok.txt"]["verdict"], "PASS")
        self.assertIn("MALWARE_NOT_SCANNED", codes["silent.txt"])
        self.assertIn("MALWARE_NOT_SCANNED", codes["big.fa"])
        self.assertEqual(summary["malware_scan"]["not_scanned"], 2)

    def test_exit_2_for_one_file_does_not_fail_the_others(self):
        script = Path(self.malware.binary)
        script.write_text(FAKE_CLAMSCAN.replace("sys.exit(1 if hit else 0)", "sys.exit(2 if hit else 0)"))
        (self.sub / "big.fa").write_bytes(self.noise(5000))       # real ClamAV exits 2 for files over 2 GiB
        (self.sub / "ok.txt").write_text("fine\n")
        _, coverage, _ = self.scan()
        self.assertEqual({c["verdict"] for c in coverage.values()}, {"PASS"})

    def test_clamav_failing_to_start_holds_everything(self):
        Path(self.malware.binary).write_text("#!/bin/sh\necho 'LibClamAV Warning: old' >&2\necho 'no database' >&2\nexit 2\n")
        (self.sub / "ok.txt").write_text("fine\n")
        _, coverage, codes = self.scan()
        self.assertIn("MALWARE_NOT_SCANNED", codes["ok.txt"])
        self.assertIn("ClamAV error (exit 2): no database", coverage["ok.txt"]["checks_not_run"])

    def test_known_big_files_and_archives_skip_the_whole_file_pass(self):
        os.environ.pop("FAKE_CLAM_LIMIT")
        (self.sub / "big.fa").write_bytes(self.noise(5000))
        (self.sub / "big.tar.gz").write_bytes(tar_gz_bytes({"a.fa": self.noise(3000)}))
        with mock.patch.object(checks, "WHOLE_FILE_MAX_BYTES", 4000), mock.patch.object(checks, "ARCHIVE_WHOLE_MAX_BYTES", 2000):
            summary, coverage, _ = self.scan()
        self.assertEqual({c["verdict"] for c in coverage.values()}, {"PASS"})
        self.assertEqual(summary["malware_scan"], {"scanned_whole": 1, "scanned_in_pieces": 1,
                                                   "scanned_by_contents_and_pieces": 1, "not_scanned": 0})

    def test_awkward_file_names_are_scanned(self):
        for name in ("new\nline.txt", "colon: OK", "x: Fake FOUND", "-dash.txt"):
            (self.sub / name).write_bytes(self.EICAR)
        _, _, codes = self.scan()
        self.assertEqual(sum("MALWARE_DETECTED" in c for c in codes.values()), 4)


class ParallelScan(unittest.TestCase):
    """Any number of jobs gives the same evidence."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="refpar-"))
        self.sub = make_submission(self.tmp)
        for number in range(12):
            (self.sub / f"part{number}.fa").write_bytes(EveryByteIsScanned.noise(3000 + number * 700))
        (self.sub / "big.tar.gz").write_bytes(tar_gz_bytes({"a.fa": EveryByteIsScanned.noise(12000), "b/c.csv": b"a,b\n1,2\n"}))
        self.fake = self.tmp / "clamscan"
        self.fake.write_text(FAKE_CLAMSCAN)
        self.fake.chmod(0o755)
        os.environ["FAKE_CLAM_LIMIT"] = "2000"

    def tearDown(self):
        os.environ.pop("FAKE_CLAM_LIMIT", None)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def evidence(self, jobs: int) -> dict:
        out = self.tmp / f"out{jobs}"
        malware = checks.MalwareScanner(binary=str(self.fake), version="test", piece_bytes=1500, piece_overlap=100, jobs=jobs)
        with mock.patch.object(checks, "MIN_BYTES_PER_PROCESS", 1000):
            summary = scan_submission(self.sub, out, malware=malware, jobs=jobs)
        self.assertEqual(summary["timings"]["jobs"], jobs)
        return {name: (out / name).read_text() for name in ("manifest.csv", "findings.csv", "coverage.csv", "source-verification.csv")}

    def test_same_evidence_whatever_the_number_of_jobs(self):
        self.assertEqual(self.evidence(1), self.evidence(4))

    def test_unpack_limit_is_shared_between_workers(self):
        sub = self.tmp / "many"
        sub.mkdir()
        for number in range(4):
            (sub / f"{number}.tar.gz").write_bytes(tar_gz_bytes({"a.fa": EveryByteIsScanned.noise(4000)}))
        summary = scan_submission(sub, self.tmp / "out", limits=extract.Limits(max_total_bytes=10_000),
                                  malware=checks.MalwareScanner(binary=str(self.fake), jobs=3), jobs=3)
        self.assertIn("ARCHIVE_LIMIT", summary["findings_by_code"])


class DatabaseFormats(unittest.TestCase):
    """Database files pass only when their internal numbers agree with the file."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="reffmt-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def check(self, name: str, data: bytes, kind: str):
        path = self.tmp / name
        path.write_bytes(data)
        self.assertEqual(identify(path).kind, kind)
        self.assertIsNone(extension_mismatch(path, identify(path)))
        padded = self.tmp / f"padded-{name}"
        padded.write_bytes(data + ELF)                     # anything appended must break the match
        self.assertEqual(identify(padded).kind, "unknown")

    def test_kraken2(self):
        self.check("taxo.k2d", b"K2TAXDAT" + struct.pack("<3Q", 2, 10, 6) + bytes(2 * 56 + 16), "kraken2")
        self.check("hash.k2d", struct.pack("<4Q", 100, 40, 15, 17) + bytes(400), "kraken2")

    def test_blast_volume_mask_and_hash_lookup(self):
        count, text = 10, b"\x00\x00\x00\x01x"
        index = (struct.pack(">III", 5, 0, 0) + text * 3 + struct.pack(">IQI", count, 100, 10)
                 + struct.pack(">11I", *range(0, 110, 10)) + struct.pack(">11I", *range(0, 55, 5)) + bytes(44))
        (self.tmp / "v.nin").write_bytes(index)
        self.check("v.nxm", struct.pack(">I", count - 1) + b"\xff\x03", "blastdb")
        (self.tmp / "v.nhd").write_bytes(b"1\x0222\n")
        path = self.tmp / "v.nhi"
        path.write_bytes(struct.pack(">III", 1, 2, 5) + bytes(40))
        self.assertEqual(identify(path).kind, "blastdb")
        (self.tmp / "v.nhd").write_bytes(b"1\x0222\nmore\n")
        self.assertEqual(identify(path).kind, "unknown")

    def test_blast_lookup_strings(self):
        strings = b"\x03abc\x02de\x04fghi"
        self.check("db.nos", struct.pack("<3Q", 2, 4, len(strings)) + strings, "blastdb")
        self.check("db.pos", struct.pack("<3Q", 2, 4, 7) + strings, "blastdb")

    def family(self, files: dict[str, bytes], kind: str):
        """Files that vouch for each other: all recognised together, none once any one of them has bytes added."""
        for name, data in files.items():
            (self.tmp / name).write_bytes(data)
        for name in files:
            found = identify(self.tmp / name)
            self.assertEqual((name, found.kind), (name, kind))
            self.assertIsNone(extension_mismatch(self.tmp / name, found))
        for name, data in files.items():
            (self.tmp / name).write_bytes(data + ELF)
            self.assertEqual((name, identify(self.tmp / name).kind), (name, "unknown"))
            (self.tmp / name).write_bytes(data)

    def test_bowtie2_index(self):
        for ext, word, width in (("bt2", "I", 4), ("bt2l", "Q", 8)):
            with self.subTest(ext=ext):
                length, line_rate, off_rate, ftab = 1000, 6, 4, 2
                side = 1 << line_rate
                usable = side - 4 * width
                first = (struct.pack(f"<i{word}5i{word}", 1, length, line_rate, 1, off_rate, ftab, 0, 2)
                         + struct.pack(f"<2{word}", 600, 400) + struct.pack(f"<{word}", 2) + bytes(6 * width)
                         + b"\xe4" * (-(-(length // 4 + 1) // usable) * side)
                         + bytes(width * (1 + 5 + (1 << (2 * ftab)) + 1 + 2 * ftab)) + b"gene1\ngene2\n\0")
                second = struct.pack("<i", 1) + bytes(((length + 1 + 15) >> off_rate) * width)
                third = struct.pack(f"<i{word}", 1, 2) + struct.pack(f"<{word}{word}B", 0, 600, 1) + struct.pack(f"<{word}{word}B", 0, 400, 1)
                self.family({f"db.1.{ext}": first, f"db.2.{ext}": second, f"db.3.{ext}": third, f"db.4.{ext}": b"\xe4\x00\x1b\x93\x07" * 50,
                             f"db.rev.1.{ext}": first, f"db.rev.2.{ext}": second}, "bowtie2")

    def test_hmmer_pressed_library(self):
        def model(name: bytes, length: int) -> bytes:
            text = lambda s: struct.pack("<i", len(s) + 1) + s + b"\0"
            return (b"\xba\xed\xed\xe8" + struct.pack("<3i", (1 << 9) | (1 << 16) | (1 << 8) | (1 << 14), length, 3)
                    + bytes((length * 20 + (length + 1) * 27) * 4) + text(name) + text(b"PF1") + bytes(length + 2)
                    + text(b"[HMM]") + bytes(12) + text(b"today") + bytes((length + 1) * 4 + 4 + 48 + 80))
        models = [model(b"one", 5), model(b"two", 9)]
        keys = b"".join(struct.pack(">4sHQQQ", name, 0, at, 0, 0) for name, at in ((b"one", 0), (b"two", len(models[0]))))
        index = struct.pack(">IIIHQQ6I3Q", 0xD3D3C9B3, 0, 8, 1, 2, 0, 8, 4, 0, 24, 30, 4, 78, 102, 162) + bytes(24) + keys
        f, p = b"\xf3\xe6\xe6\xb3", b"\xf3\xf0\xe6\xb3"
        self.family({"a.hmm.h3i": index, "a.hmm.h3m": b"".join(models), "a.hmm.h3f": f + b"\1" * 40 + f + f + b"\2" * 30 + f,
                     "a.hmm.h3p": p + b"\1" * 40 + p + p + b"\2" * 30 + p}, "hmmer")

    def test_protein_that_reads_like_a_key_id(self):
        path = self.tmp / "complete.1.genomic.gbff"
        record = b"LOCUS       NZ_1  100 bp DNA\n     /translation=\"MK\n                     %s\"\n//\n"
        for text, expected in ((b"ASIADRARQRLDVLKSASEV", 0), (b"AKIAIOSFODNN7EXAMPLE", 1)):
            path.write_bytes(record % text)
            found = identify(path)
            self.assertEqual(found.kind, "genbank")
            result = checks.CheckResult()
            checks.check_secrets(path, found, result, path.stat().st_size)
            self.assertEqual(len(result.findings), expected)

    def test_skani_sketches(self):
        settings = struct.pack("<3Q", 125, 15, 1000)
        named = lambda name: struct.pack("<Q", len(name)) + name
        names = [b"/db/g1.fna.gz", b"/db/g2.fna.gz"]
        sketches = [settings + named(n) + b"\x99" * 50 for n in names]
        index, at = struct.pack("<Q", 2), 0
        for name, sketch in zip(names, sketches):
            index += named(name) + struct.pack("<QQ", at, len(sketch))
            at += len(sketch)
        markers = settings + b"".join(named(n) + b"\x98" * 20 for n in names) + struct.pack("<3Q", 125, 125, 15) + bytes(10)
        self.family({"index.db": index, "sketches.db": b"".join(sketches), "markers.bin": markers}, "skani")

    def test_ncbi_binary_records(self):
        data = b"\x30\x80\xa0\x80\x0a\x01\x05\x00\x00\xa7\x80\x41\x04MPKP\x00\x00\xa1\x80\x1a\x82\x00\x03abc\x09\x02\x000\x00\x00\x00\x00"
        self.check("complete.1.bna", data, "ncbi-asn1")
        for name, broken in {"cut short": data[:-2], "runs past the end": data.replace(b"\x82\x00\x03", b"\x82\x09\x03"),
                             "unknown tag": data.replace(b"\x0a\x01", b"\x0e\x01")}.items():
            with self.subTest(name=name):
                path = self.tmp / "bad.bna"
                path.write_bytes(broken)
                self.assertEqual(identify(path).kind, "unknown")


class PickleInspection(unittest.TestCase):
    """A pickle's references are read from its instructions, never by loading it."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="refpkl-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def finding(self, data: bytes):
        path = self.tmp / "x.pkl"
        path.write_bytes(data)
        result = checks.CheckResult()
        checks.check_code(identify(path), result, path)
        self.assertEqual(len(result.findings), 1)
        return result.findings[0]

    def test_plain_data(self):
        from collections import OrderedDict
        for protocol in (2, 3, 4, 5):
            with self.subTest(protocol=protocol):
                found = self.finding(pickle.dumps([OrderedDict(a=1), OrderedDict(b="x")], protocol=protocol))
                self.assertEqual(found.code, "PICKLE_DATA_ONLY")

    def test_no_references_at_all(self):
        data = {"taxonomy": {"k__A|p__B": ("1|2", 3.5, None, True)}, "markers": ["x", {"len": 10}]}
        for protocol in (2, 4):
            found = self.finding(pickle.dumps(data, protocol=protocol))
            self.assertEqual(found.code, "PICKLE_NO_REFERENCES")
            self.assertEqual(Policy().action(found.code), "info")

    def test_a_command_is_named_and_blocked(self):
        class Evil:
            def __reduce__(self):
                return os.system, ("echo never run",)
        for protocol in (2, 4):
            found = self.finding(pickle.dumps(Evil(), protocol=protocol))
            self.assertEqual(found.code, "PICKLE")
            self.assertIn("system", found.detail)

    def test_tricks_are_blocked(self):
        def text(s):
            return b"\x8c" + bytes([len(s)]) + s
        evil = b"\x80\x04" + text(b"os") + text(b"system") + b"\x93."
        decoy = text(b"numpy") + text(b"dtype")
        tricks = {
            "decoy names pushed then removed": b"\x80\x04" + text(b"os") + text(b"system") + decoy + b"00\x93.",
            "second pickle after the first": pickle.dumps({"a": 1}, protocol=4) + evil,
            "extension registry": b"\x80\x02\x82\x01.",
            "outside object": b"\x80\x02K\x01Q.",
            "broken off": pickle.dumps(list(range(50)), protocol=4)[:-10],
        }
        for name, data in tricks.items():
            with self.subTest(name=name):
                self.assertEqual(self.finding(data).code, "PICKLE")


if __name__ == "__main__":
    unittest.main()

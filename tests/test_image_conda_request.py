"""scan-image-conda-request.py: prebuilt images checked against shipped pins.

The scanner itself (scan-conda-grype.py) is covered in test_conda_grype.py.
Here a stand-in scanner replays canned results, so these tests pin what the
request step adds: safe unpacking, manifest validation, coverage checks that
catch a wrong path prefix, the governance outputs, and the exit codes.
"""
import csv
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "scan-image-conda-request.py"
DIGEST = "@sha256:" + "a" * 64

FAKE_SCANNER = textwrap.dedent('''
    import json, os, re, sys
    from pathlib import Path
    a = sys.argv[1:]
    opt = lambda k: a[a.index(k) + 1]
    out = Path(opt("--out")); env = out.name[: -len(".grype.json")]
    plan = json.loads(os.environ.get("FAKE_PLAN", "{}")).get(env, {})
    if plan.get("fail"):
        sys.exit(1)
    pins = {}
    for line in Path(opt("--only-pins")).read_text().splitlines():
        m = re.match(r"\\s*-\\s*([A-Za-z0-9_.\\-]+)\\s*==\\s*(\\S+)", line)
        if m: pins[m.group(1)] = m.group(2)
    if opt("--path-prefix") != plan.get("real_prefix", "/usr/local"):
        found = {}
    else:
        found = {k: v for k, v in pins.items() if k not in plan.get("missing", [])}
    matches = [{"artifact": {"name": n, "version": pins.get(n, "1")},
                "vulnerability": {"id": vid, "severity": sev, "description": "d",
                                  "fix": {"state": "not-fixed", "versions": []}}}
               for n, vid, sev in plan.get("findings", [])]
    ignored = [{"artifact": {"name": "libgcc", "version": "1"},
                "vulnerability": {"id": "CVE-2023-4039", "severity": "Medium"},
                "appliedIgnoreRules": [{"reason": "noise"}]}]
    out.write_text(json.dumps({"matches": matches, "ignoredMatches": ignored,
                               "descriptor": {"version": "0.122.1"}}))
    Path(opt("--sbom-out")).write_text(json.dumps({"artifacts": [], "descriptor": {"version": "1.57.2"}}))
    Path(opt("--coverage-out")).write_text(json.dumps({
        "conda_packages": len(found),
        "pins_not_found_in_target": sorted(set(pins) - set(found)),
        "grype_db": {"status": {"built": "2026-12-10T00:00:00Z"}}}))
''')


def environment(name, image=None, yml=None, source=None, **extra):
    return {"image": image or name.split(".")[0], "environment": name,
            "source_image": source or f"quay.io/biocontainers/{name}:1{DIGEST}",
            "yml": yml or f"{name}.yml", **extra}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.scanner = self.tmp / "fake-scanner.py"
        self.scanner.write_text(FAKE_SCANNER)

    def package(self, envs, pins=None, windows_paths=False, extra_members=None):
        """A request zip laid out like a developer's (one top-level folder)."""
        pins = pins or {"zlib": "1.0", "spades": "4.3.0"}
        top = "req_20261209"
        sep = "\\" if windows_paths else "/"
        archive = self.tmp / "request.zip"
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr(f"{top}{sep}manifest.json",
                        json.dumps({"package": top, "source": {"commit": "abc1234"}, "environments": envs}))
            for e in {e["yml"]: e for e in envs}.values():
                body = "dependencies:\n" + "".join(f"  - {k}=={v}\n" for k, v in pins.items())
                zf.writestr(f"{top}{sep}{e['yml']}", body)
            for name, data in (extra_members or {}).items():
                zf.writestr(name, data)
        return archive

    def run_scan(self, request, plan=None, out=None):
        out = out or self.tmp / "out"
        env = {**os.environ, "FAKE_PLAN": json.dumps(plan or {})}
        proc = subprocess.run([sys.executable, str(SCRIPT), "--request", str(request), "--out", str(out),
                               "--scanner", str(self.scanner)], env=env, capture_output=True, text=True)
        return proc, out

    def rows(self, out, name):
        with (out / "governance" / name).open() as fh:
            return list(csv.DictReader(fh))


class RequestScan(Base):

    def test_clean_request_with_windows_paths_passes_and_writes_evidence(self):
        req = self.package([environment("spades"), environment("bwa.opt-samtools", image="bwa",
                                                               prefix="/opt/samtools")], windows_paths=True)
        proc, out = self.run_scan(req)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        summary = json.loads((out / "governance-summary.json").read_text())
        self.assertEqual(summary["request"]["images"], 2)
        self.assertEqual(len(summary["request"]["archive_sha256"]), 64)
        self.assertEqual(summary["tools"]["syft"], "1.57.2")
        self.assertTrue((out / "sbom" / "spades.syft.json").is_file())
        self.assertTrue((out / "request" / "req_20261209" / "manifest.json").is_file())
        self.assertFalse(any("\\" in p.name for p in out.rglob("*")))
        self.assertEqual({r["status"] for r in self.rows(out, "summary-by-image.csv")}, {"PASS"})
        self.assertEqual(len(self.rows(out, "approval-candidate-packages.csv")), 4)
        self.assertEqual(len(self.rows(out, "not-applicable-findings.csv")), 2)

    def test_install_prefix_is_not_used_as_the_source_path(self):
        # The samtools env ships under /opt/samtools but lives under /usr/local
        # in its biocontainer; scanning /opt/samtools would find nothing.
        req = self.package([environment("bwa.opt-samtools", image="bwa", prefix="/opt/samtools")])
        proc, _ = self.run_scan(req)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_wrong_source_prefix_is_incomplete_not_clean(self):
        req = self.package([environment("bwa.opt-samtools", image="bwa", source_prefix="/opt/samtools")])
        proc, out = self.run_scan(req)
        self.assertEqual(proc.returncode, 5)
        row = self.rows(out, "summary-by-environment.csv")[0]
        self.assertEqual(row["status"], "INCOMPLETE")
        self.assertIn("pinned but not found", row["problems"])

    def test_missing_pin_is_incomplete(self):
        req = self.package([environment("spades")])
        proc, out = self.run_scan(req, {"spades": {"missing": ["zlib"]}})
        self.assertEqual(proc.returncode, 5)
        self.assertIn("zlib", self.rows(out, "summary-by-environment.csv")[0]["problems"])

    def test_high_without_fix_hits_the_gate_and_lists_an_exception(self):
        req = self.package([environment("irma"), environment("spades")])
        proc, out = self.run_scan(req, {"irma": {"findings": [["zlib", "CVE-2026-1", "High"],
                                                              ["zlib", "CVE-2026-2", "Medium"]]}})
        self.assertEqual(proc.returncode, 3)
        status = {r["image"]: r["status"] for r in self.rows(out, "summary-by-image.csv")}
        self.assertEqual(status, {"irma": "GATE", "spades": "PASS"})
        exc = self.rows(out, "remediation-exceptions.csv")
        self.assertEqual([(e["vulnerability_id"], e["action_type"]) for e in exc],
                         [("CVE-2026-1", "exception"), ("CVE-2026-2", "exception")])
        self.assertEqual(json.loads((out / "governance-summary.json").read_text())["counts"]["gate_hits"], 1)

    def test_tool_failure_outranks_the_gate(self):
        req = self.package([environment("irma"), environment("spades")])
        proc, out = self.run_scan(req, {"irma": {"findings": [["zlib", "CVE-2026-1", "Critical"]]},
                                        "spades": {"fail": True}})
        self.assertEqual(proc.returncode, 6)
        self.assertEqual(json.loads((out / "governance-summary.json").read_text())["tool_failures"], ["spades"])

    def test_invalid_requests_are_refused(self):
        cases = {
            "undigested image": [environment("spades", source="quay.io/biocontainers/spades:4.3.0")],
            "yml outside package": [environment("spades", yml="../../etc/passwd")],
            "bad name": [environment("../spades")],
            "duplicate": [environment("spades"), environment("spades")],
        }
        for label, envs in cases.items():
            with self.subTest(label):
                out = self.tmp / f"out-{label.replace(' ', '-')}"
                proc, _ = self.run_scan(self.package(envs), out=out)
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertTrue((out / "request-error.txt").is_file())

    def test_archive_path_traversal_is_refused(self):
        req = self.package([environment("spades")], extra_members={"../evil.txt": "x"})
        proc, out = self.run_scan(req)
        self.assertEqual(proc.returncode, 2)
        self.assertFalse((self.tmp / "evil.txt").exists())

    def test_refuses_a_non_empty_output_directory(self):
        out = self.tmp / "out"
        out.mkdir()
        (out / "old.txt").write_text("x")
        proc, _ = self.run_scan(self.package([environment("spades")]), out=out)
        self.assertEqual(proc.returncode, 2)


FAKE_AWS = textwrap.dedent('''\
    #!/usr/bin/env bash
    # Stand-in for `aws s3 cp [--recursive]`: s3://bucket/key maps to $FAKE_S3/bucket/key.
    set -e
    [[ "$1" == "s3" && "$2" == "cp" ]] || exit 0
    src="$3"; dst="$4"; rec=false
    [[ " $* " == *" --recursive "* ]] && rec=true
    map() { [[ "$1" == s3://* ]] && echo "$FAKE_S3/${1#s3://}" || echo "$1"; }
    s="$(map "$src")"; d="$(map "$dst")"
    if $rec; then mkdir -p "$d"; cp -R "$s"/. "$d"/; else mkdir -p "$(dirname "$d")"; cp "$s" "$d"; fi
''')


class EntryScript(Base):
    """run-python-ecs-task.sh with INPUT_TYPE=image-conda-pins, end to end."""

    def run_task(self, plan):
        scripts = self.tmp / "scripts"
        scripts.mkdir()
        shutil.copy(SCRIPT, scripts / SCRIPT.name)
        shutil.copy(self.scanner, scripts / "scan-conda-grype.py")
        bindir = self.tmp / "bin"
        bindir.mkdir()
        (bindir / "aws").write_text(FAKE_AWS)
        (bindir / "aws").chmod(0o755)
        s3 = self.tmp / "s3"
        req = self.package([environment("irma"), environment("bwa.opt-samtools", image="bwa", prefix="/opt/samtools")])
        (s3 / "in" / "inputs" / "images" / "req").mkdir(parents=True)
        shutil.copy(req, s3 / "in" / "inputs" / "images" / "req" / "request.zip")
        env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "FAKE_S3": str(s3),
               "FAKE_PLAN": json.dumps(plan), "SCRIPT_ROOT": str(scripts), "PYTHON_BIN": sys.executable,
               "SCAN_WORK_DIR": str(self.tmp / "work"), "SCAN_TIMESTAMP": "20261210T120000Z",
               "SCAN_EXECUTION_ID": "run1", "INPUT_TYPE": "image-conda-pins", "INPUT_BUCKET": "in",
               "INPUT_OBJECT_KEY": "inputs/images/req/request.zip", "EVIDENCE_BUCKET": "ev",
               "EVIDENCE_PREFIX": "evidence", "EPHEMERAL_BUCKET": "eph", "EPHEMERAL_PREFIX": "e",
               # macOS getconf has no glibc version; the container's does.
               "CONDA_OVERRIDE_GLIBC": "2.28"}
        proc = subprocess.run(["bash", str(ROOT / "scripts" / "run-python-ecs-task.sh"), "linux-amd64"],
                              env=env, capture_output=True, text=True)
        return proc, s3 / "ev" / "evidence"

    def test_publishes_evidence_under_images_and_returns_the_gate_exit(self):
        proc, ev = self.run_task({"irma": {"findings": [["icu", "CVE-2026-1", "High"]]}})
        self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
        seg = "linux-amd64/20261210T120000Z/run1"
        for key in (f"requirements/images/{seg}/request.zip",
                    f"requirements/images/{seg}/request/req_20261209/manifest.json",
                    f"env-artifacts/images/{seg}/sbom/irma.syft.json",
                    f"model-results/images/{seg}/grype/irma.grype.json",
                    f"model-results/images/{seg}/logs/irma.log",
                    f"governance/images/{seg}/vulnerability-findings.csv",
                    f"governance/images/{seg}/summary-by-image.csv",
                    f"traceability/images/{seg}/governance-summary.json",
                    f"traceability/images/{seg}/run-metadata.json"):
            self.assertTrue((ev / key).is_file(), key)
        meta = json.loads((ev / f"traceability/images/{seg}/run-metadata.json").read_text())
        self.assertEqual((meta["input_type"], meta["exit_code"]), ("image-conda-pins", 3))
        self.assertFalse((ev / "requirements" / "python").exists())

    def test_clean_run_exits_zero(self):
        proc, _ = self.run_task({})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()

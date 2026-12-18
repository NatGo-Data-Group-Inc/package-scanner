"""Grype coverage of native conda packages.

Plain Grype silently missed expat, glib, pcre2 and sqlite on real images
because it guessed the wrong NVD identifiers. These tests pin the remapping,
the shipped-package filter, the noise rule, and that Grype findings reach the
governance gate (where Critical and High block approval).
"""
import importlib.util
import json
import re
import shutil
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def conda(name, version, path="/usr/local/conda-meta/x.json"):
    return {"id": f"{name}-{version}", "name": name, "version": version, "type": "conda",
            "cpes": [{"cpe": f"cpe:2.3:a:{name}:{name}:{version}:*:*:*:*:*:*:*", "source": "syft-generated"}],
            "locations": [{"path": path}]}


def match(name, version, vid, severity, fixed=None):
    return {"artifact": {"name": name, "version": version, "type": "conda"},
            "vulnerability": {"id": vid, "severity": severity, "dataSource": f"https://nvd.nist.gov/vuln/detail/{vid}",
                              "description": "test", "fix": {"state": "fixed" if fixed else "not-fixed", "versions": [fixed] if fixed else []}}}


class CpeMap(unittest.TestCase):
    def test_map_entries_are_vendor_product_and_cover_the_known_misses(self):
        data = json.loads((ROOT / "scripts" / "conda-cpe-map.json").read_text())
        for name, value in data["cpes"].items():
            self.assertRegex(value, r"^[a-z0-9_.\-]+:[a-z0-9_.\-]+$", name)
        for name, expected in {"libexpat": "libexpat_project:libexpat", "libsqlite": "sqlite:sqlite",
                               "libcurl": "haxx:libcurl", "libglib": "gnome:glib", "pcre2": "pcre:pcre2",
                               "krb5": "mit:kerberos_5"}.items():
            self.assertEqual(data["cpes"][name], expected)


class RewriteSbom(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load("scan_conda_grype", "scan-conda-grype.py")
        cls.cpes, cls.rules = cls.mod.load_map(ROOT / "scripts" / "conda-cpe-map.json")

    def test_remaps_known_packages_and_reports_the_rest(self):
        sbom = {"artifacts": [conda("libexpat", "2.5.0"), conda("spades", "4.3.0")]}
        cov = self.mod.rewrite_sbom(sbom, self.cpes)
        cpe = sbom["artifacts"][0]["cpes"]
        self.assertEqual(cpe, [{"cpe": "cpe:2.3:a:libexpat_project:libexpat:2.5.0:*:*:*:*:*:*:*", "source": "conda-cpe-map"}])
        self.assertEqual(cov["conda_packages"], 2)
        self.assertEqual(cov["conda_packages_remapped"], 1)
        self.assertEqual(cov["conda_packages_using_default_cpe"], ["spades==4.3.0"])

    def test_only_pins_keeps_exactly_the_shipped_conda_packages(self):
        sbom = {"artifacts": [conda("zlib", "1.3.2"), conda("pip", "24.0"), conda("openssl", "3.3.0"),
                              {"id": "b", "name": "python", "version": "3.12.3", "type": "binary", "locations": [{"path": "/usr/local/bin/python"}]}],
                "artifactRelationships": [{"parent": "zlib-1.3.2", "child": "pip-24.0"}]}
        cov = self.mod.rewrite_sbom(sbom, self.cpes, pins={"zlib": "1.3.2", "openssl": "3.4.0", "tk": "8.6"})
        self.assertEqual([a["name"] for a in sbom["artifacts"]], ["zlib"])
        self.assertEqual(sbom["artifactRelationships"], [])
        self.assertEqual(cov["pins_not_found_in_target"], ["openssl", "tk"])

    def test_path_prefix_drops_packages_outside_the_payload(self):
        sbom = {"artifacts": [conda("zlib", "1.3.2"), conda("busybox", "1.36", path="/bin/busybox")]}
        self.mod.rewrite_sbom(sbom, self.cpes, path_prefix="/usr/local")
        self.assertEqual([a["name"] for a in sbom["artifacts"]], ["zlib"])

    def test_read_pins_reads_double_equals_only(self):
        tmp = ROOT / ".tmp-tests"
        tmp.mkdir(exist_ok=True)
        path = tmp / f"env-{uuid.uuid4().hex}.yml"
        try:
            path.write_text("name: x\ndependencies:\n  - zlib==1.3.2\n  - python=3.12\n  - spades==4.3.0  # tool\n")
            self.assertEqual(self.mod.read_pins(path), {"zlib": "1.3.2", "spades": "4.3.0"})
        finally:
            path.unlink()

    def test_noise_rule_moves_gcc_runtime_match_to_ignored(self):
        report = {"matches": [match("libgcc", "16.2.0", "CVE-2023-4039", "Medium"),
                              match("zlib", "1.3.2", "CVE-2023-4039", "Medium"),
                              match("icu", "75.1", "CVE-2026-137326", "High")]}
        self.assertEqual(self.mod.apply_noise_rules(report, self.rules, "linux-64"), 1)
        self.assertEqual([m["artifact"]["name"] for m in report["matches"]], ["zlib", "icu"])
        self.assertTrue(report["ignoredMatches"][0]["appliedIgnoreRules"][0]["reason"])

    def test_gcc_rule_is_x86_64_only(self):
        for subdir in ("linux-aarch64", None):
            report = {"matches": [match("libgcc", "16.2.0", "CVE-2023-4039", "Medium")]}
            self.assertEqual(self.mod.apply_noise_rules(report, self.rules, subdir), 0,
                             f"the ARM64 gcc CVE stays a finding when the platform is {subdir}")

    def test_rule_with_empty_subdirs_is_refused(self):
        tmp = ROOT / ".tmp-tests"
        tmp.mkdir(exist_ok=True)
        path = tmp / f"map-{uuid.uuid4().hex}.json"
        try:
            path.write_text(json.dumps({"cpes": {}, "noise_rules": [
                {"vulnerability": "CVE-1", "packages": ["x"], "reason": "x", "subdirs": []}]}))
            with self.assertRaises(ValueError):
                self.mod.load_map(path)
        finally:
            path.unlink()

    def test_exact_build_rule_covers_only_that_build(self):
        def at(m, record):
            m["artifact"]["locations"] = [{"path": f"/opt/env/conda-meta/{record}.json"}]
            return m
        report = {"matches": [at(match("libssh2", "1.11.1", "CVE-2026-7598", "Critical"), "libssh2-1.11.1-h1814cea_3"),
                              at(match("libssh2", "1.11.1", "CVE-2026-7598", "Critical"), "libssh2-1.11.1-hcf80075_0"),
                              match("libssh2", "1.11.1", "CVE-2026-7598", "Critical")]}
        self.assertEqual(self.mod.apply_noise_rules(report, self.rules), 1)
        self.assertEqual(len(report["matches"]), 2, "an older build or one with no conda record stays a finding")
        self.assertIn("patch", report["ignoredMatches"][0]["appliedIgnoreRules"][0]["reason"])

    def test_bundled_component_rule_covers_only_that_version_at_that_path(self):
        def at(m, path):
            m["artifact"]["locations"] = [{"path": path}]
            return m
        lock = "/lib/python3.14/site-packages/panel/package-lock.json"
        other = "/share/jupyter/lab/staging/yarn.lock"
        report = {"matches": [at(match("dompurify", "3.4.17", "GHSA-hrxw-jjj6-2g2j", "High"), lock),
                              at(match("dompurify", "3.4.16", "GHSA-hrxw-jjj6-2g2j", "High"), lock),
                              at(match("dompurify", "3.4.17", "GHSA-hrxw-jjj6-2g2j", "High"), other),
                              match("dompurify", "3.4.17", "GHSA-hrxw-jjj6-2g2j", "High")]}
        self.assertEqual(self.mod.apply_noise_rules(report, self.rules), 1)
        self.assertEqual(len(report["matches"]), 3, "another version or another location stays a finding")
        self.assertIn("SAFE_FOR_TEMPLATES", report["ignoredMatches"][0]["appliedIgnoreRules"][0]["reason"])

    def test_paths_without_versions_are_refused(self):
        tmp = ROOT / ".tmp-tests"
        tmp.mkdir(exist_ok=True)
        for extra in ({"paths": ["/x"]}, {"versions": ["1"]}, {"paths": [], "versions": ["1"]},
                      {"paths": ["/x"], "versions": []}):
            path = tmp / f"map-{uuid.uuid4().hex}.json"
            try:
                path.write_text(json.dumps({"cpes": {}, "noise_rules": [
                    {"vulnerability": "CVE-1", "packages": ["x"], "reason": "x", **extra}]}))
                with self.assertRaises(ValueError, msg=extra):
                    self.mod.load_map(path)
            finally:
                path.unlink()

    def test_every_rule_is_complete_and_exact_build_rules_name_records(self):
        for rule in self.rules:
            self.assertTrue(rule["vulnerability"] and rule["packages"] and rule["reason"], rule)
            for record in rule.get("records", []):
                self.assertTrue(any(record.startswith(name + "-") for name in rule["packages"]), record)

    def test_rule_without_packages_is_refused(self):
        tmp = ROOT / ".tmp-tests"
        tmp.mkdir(exist_ok=True)
        path = tmp / f"map-{uuid.uuid4().hex}.json"
        try:
            path.write_text(json.dumps({"cpes": {}, "noise_rules": [{"vulnerability": "CVE-1", "reason": "x"}]}))
            with self.assertRaises(ValueError):
                self.mod.load_map(path)
        finally:
            path.unlink()

    def test_severity_counts_are_unique_per_package_and_cve(self):
        report = {"matches": [match("icu", "75.1", "CVE-1", "High"), match("icu", "75.1", "CVE-1", "High"),
                              match("xz", "5.2.6", "CVE-2", "Medium")]}
        self.assertEqual(self.mod.severity_counts(report), {"High": 1, "Medium": 1})


class GovernanceReadsGrype(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gov = load("governance", "generate-governance-artifacts.py")
        cls.tmp_root = ROOT / ".tmp-tests"
        cls.tmp_root.mkdir(exist_ok=True)

    def test_grype_high_without_fix_is_required_remediation(self):
        run_dir = self.tmp_root / f"run-{uuid.uuid4().hex}"
        run_dir.mkdir()
        try:
            (run_dir / "requirements.lock.txt").write_text("requests==2.31.0\n")
            (run_dir / "grype-report.json").write_text(json.dumps({
                "matches": [match("icu", "75.1", "CVE-2026-137326", "High"),
                            match("xz", "5.2.6", "CVE-2026-34743", "Medium", fixed="5.8.3")],
                "ignoredMatches": [match("libgcc", "16.2.0", "CVE-2023-4039", "Medium")]}))
            result = self.gov.generate_governance_artifacts(run_dir, "linux-amd64", remediate_medium=False)
            self.assertEqual(result["summary"]["counts"]["findings_by_scanner"]["grype"], 2)
            required = result["remediation_required"]
            self.assertEqual([(r["package_name"], r["severity"], r["fixed_available"]) for r in required],
                             [("icu", "HIGH", "no")])
            self.assertEqual(result["gate_hits"], 1)
            self.assertNotEqual(result["summary"]["artifacts"]["grype_report"]["sha256"], "N/A")
            self.assertEqual(result["summary"]["counts"]["not_applicable_total"], 1)
            rows = (run_dir / "not-applicable-findings.csv").read_text().splitlines()
            self.assertEqual(len(rows), 2)
            self.assertIn("CVE-2023-4039", rows[1])
        finally:
            shutil.rmtree(run_dir)

    def test_malformed_grype_report_is_an_error_not_a_clean_result(self):
        run_dir = self.tmp_root / f"run-{uuid.uuid4().hex}"
        run_dir.mkdir()
        try:
            (run_dir / "grype-report.json").write_text(json.dumps({"results": []}))
            with self.assertRaises(self.gov.GovernanceError):
                self.gov.parse_grype(run_dir / "grype-report.json")
        finally:
            shutil.rmtree(run_dir)


class ImagePins(unittest.TestCase):
    def test_grype_and_syft_are_versioned_and_checksummed(self):
        dockerfile = (ROOT / "docker" / "python-linux.Dockerfile").read_text()
        self.assertRegex(dockerfile, r"ARG GRYPE_VERSION=\d+\.\d+\.\d+")
        self.assertRegex(dockerfile, r"ARG SYFT_VERSION=\d+\.\d+\.\d+")
        self.assertEqual(len(re.findall(r'(GRYPE|SYFT)_SHA256="[0-9a-f]{64}"', dockerfile)), 4)
        for script in ("scan-conda-grype.py", "conda-cpe-map.json"):
            self.assertIn(f"COPY scripts/{script}", dockerfile)


if __name__ == "__main__":
    unittest.main()

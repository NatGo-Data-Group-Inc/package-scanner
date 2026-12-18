#!/usr/bin/env python3
"""Grype scan that actually covers conda packages.

Plain Grype misses most native conda packages in two ways:

1. On a container image, Syft's conda-meta cataloger is off by default, so
   conda packages are not inventoried at all.
2. Grype guesses each conda package's NVD identifier as ``name:name``. NVD
   files many of them under a different vendor/product (``libexpat`` is
   ``libexpat_project:libexpat``, ``libsqlite`` is ``sqlite:sqlite``), and an
   unmatched package is silently reported clean.

This script builds the inventory with Syft (conda cataloger on), rewrites
conda packages' CPEs from ``conda-cpe-map.json``, scans the result with
Grype, and moves known not-applicable matches to ``ignoredMatches`` with the
reason. The report is ordinary Grype JSON, so anything that reads Grype
output reads it.

Examples:
  # a built environment (what the pipeline does)
  scan-conda-grype.py --env-prefix /opt/envs/target --out grype-report.json

  # a container image, only the conda payload under /usr/local that ships
  scan-conda-grype.py --image quay.io/biocontainers/spades@sha256:... \\
      --path-prefix /usr/local --only-pins spades.yml --out spades-grype.json

Exit status: 0 scan completed (findings or not), 1 a tool failed, 2 usage.
Requires syft and grype on PATH (or --syft-bin / --grype-bin) and network
access for Grype's vulnerability database.
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

DEFAULT_MAP = Path(__file__).resolve().with_name("conda-cpe-map.json")
PLATFORM_SUBDIRS = {"linux/amd64": "linux-64", "linux/arm64": "linux-aarch64"}
SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"]


def load_map(path: Path) -> tuple[dict, list]:
    data = json.loads(path.read_text(encoding="utf-8"))
    cpes = data.get("cpes") or {}
    rules = data.get("noise_rules") or []
    for name, value in cpes.items():
        if value.count(":") != 1:
            raise ValueError(f"{path}: cpes[{name!r}] must be 'vendor:product', got {value!r}")
    for rule in rules:
        if not rule.get("vulnerability") or not rule.get("packages") or not rule.get("reason"):
            raise ValueError(f"{path}: every noise rule needs vulnerability, packages and reason: {rule!r}")
        if "records" in rule and not rule["records"]:
            raise ValueError(f"{path}: noise rule for {rule['vulnerability']} has an empty records list")
        if "subdirs" in rule and not rule["subdirs"]:
            raise ValueError(f"{path}: noise rule for {rule['vulnerability']} has an empty subdirs list")
        for key in ("paths", "versions"):
            if key in rule and not rule[key]:
                raise ValueError(f"{path}: noise rule for {rule['vulnerability']} has an empty {key} list")
        if ("paths" in rule) != ("versions" in rule):
            raise ValueError(f"{path}: noise rule for {rule['vulnerability']} must give paths and versions together")
    return cpes, rules


def read_pins(path: Path) -> dict:
    """name -> version from a conda environment.yml with name==version pins."""
    pins = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"\s*-\s*([A-Za-z0-9_.\-]+)\s*==\s*([^\s#]+)", line)
        if m:
            pins[m.group(1)] = m.group(2)
    return pins


def artifact_paths(artifact: dict) -> list:
    return [loc.get("path", "") for loc in artifact.get("locations") or []]


def rewrite_sbom(sbom: dict, cpe_map: dict, *, pins: dict | None = None,
                 path_prefix: str | None = None) -> dict:
    """Filter and remap a Syft JSON SBOM in place. Returns coverage details."""
    kept = []
    conda_total = mapped = 0
    unmapped = []
    missing_pins = set(pins) if pins else set()
    for artifact in sbom.get("artifacts") or []:
        if path_prefix and not any(p.startswith(path_prefix) for p in artifact_paths(artifact)):
            continue
        if artifact.get("type") == "conda":
            name, version = artifact.get("name", ""), artifact.get("version", "")
            if pins is not None:
                if pins.get(name) != version:
                    continue
                missing_pins.discard(name)
            conda_total += 1
            if name in cpe_map:
                vendor_product = cpe_map[name]
                artifact["cpes"] = [{
                    "cpe": f"cpe:2.3:a:{vendor_product}:{version}:*:*:*:*:*:*:*",
                    "source": "conda-cpe-map",
                }]
                mapped += 1
            else:
                unmapped.append(f"{name}=={version}")
        elif pins is not None:
            # With an explicit shipped-package list, only conda records count.
            continue
        kept.append(artifact)
    sbom["artifacts"] = kept
    if pins is not None or path_prefix:
        kept_ids = {a.get("id") for a in kept}
        sbom["artifactRelationships"] = [
            r for r in sbom.get("artifactRelationships") or []
            if r.get("parent") in kept_ids and r.get("child") in kept_ids
        ]
    return {
        "conda_packages": conda_total,
        "conda_packages_remapped": mapped,
        "conda_packages_using_default_cpe": sorted(unmapped),
        "pins_not_found_in_target": sorted(missing_pins),
        "artifacts_scanned": len(kept),
    }


def conda_records(artifact: dict) -> set:
    """conda-meta record names (name-version-build) an artifact was read from."""
    records = set()
    for path in artifact_paths(artifact):
        parts = path.replace("\\", "/").split("/")
        if len(parts) >= 2 and parts[-2] == "conda-meta" and parts[-1].endswith(".json"):
            records.add(parts[-1][: -len(".json")])
    return records


def rule_applies(rule: dict, vid: str, artifact: dict, subdir: str | None = None) -> bool:
    """A rule names a vulnerability and package names. With ``records`` it is
    limited to those exact conda builds (name-version-build), so another build
    of the same version, which may lack the fix, is still reported. With
    ``subdirs`` it is limited to scans of those conda platforms (linux-64 ...);
    when the scan's platform is unknown such a rule does not apply. With
    ``paths`` and ``versions`` (for a component bundled inside another package,
    which has no conda record) it is limited to those exact versions found at a
    location ending in one of those paths."""
    if rule.get("vulnerability") != vid or artifact.get("name") not in (rule.get("packages") or []):
        return False
    if "subdirs" in rule and subdir not in rule["subdirs"]:
        return False
    if "paths" in rule:
        if artifact.get("version") not in rule["versions"]:
            return False
        if not any(p.endswith(tuple(rule["paths"])) for p in artifact_paths(artifact)):
            return False
    records = rule.get("records")
    return records is None or bool(conda_records(artifact) & set(records))


def apply_noise_rules(report: dict, rules: list, subdir: str | None = None) -> int:
    matches = report.get("matches") or []
    kept, ignored = [], list(report.get("ignoredMatches") or [])
    for match in matches:
        vid = (match.get("vulnerability") or {}).get("id")
        pkg = (match.get("artifact") or {}).get("name")
        rule = next((r for r in rules if rule_applies(r, vid, match.get("artifact") or {}, subdir)), None)
        if rule:
            match["appliedIgnoreRules"] = [{"vulnerability": vid, "package": {"name": pkg}, "reason": rule.get("reason", "")}]
            ignored.append(match)
        else:
            kept.append(match)
    report["matches"] = kept
    report["ignoredMatches"] = ignored
    return len(matches) - len(kept)


def severity_counts(report: dict) -> dict:
    seen = {}
    for match in report.get("matches") or []:
        key = ((match.get("artifact") or {}).get("name"), (match.get("vulnerability") or {}).get("id"))
        seen.setdefault(key, (match.get("vulnerability") or {}).get("severity", "Unknown"))
    counts = collections.Counter(seen.values())
    return {s: counts[s] for s in SEVERITY_ORDER if counts.get(s)}


def run(cmd: list) -> None:
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if result.returncode != 0:
        sys.stderr.write(result.stderr[-4000:])
        raise RuntimeError(f"{cmd[0]} exited {result.returncode}: {' '.join(cmd)}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--env-prefix", help="a conda environment directory")
    target.add_argument("--image", help="a container image reference (pin by @sha256:)")
    target.add_argument("--sbom", help="an existing Syft JSON SBOM")
    parser.add_argument("--out", required=True, help="Grype JSON report to write")
    parser.add_argument("--sbom-out", help="also write the remapped SBOM that was scanned")
    parser.add_argument("--coverage-out", help="write coverage details (JSON); default <out>.coverage.json")
    parser.add_argument("--only-pins", help="environment.yml listing the conda packages that ship (name==version); others are dropped")
    parser.add_argument("--path-prefix", help="keep only packages with a file under this path (e.g. /usr/local)")
    parser.add_argument("--platform", default="linux/amd64", help="image platform (default linux/amd64)")
    parser.add_argument("--conda-subdir", help="conda platform of the scanned packages (linux-64, linux-aarch64 ...); "
                        "default: derived from --platform for --image and --sbom, unknown for --env-prefix")
    parser.add_argument("--cpe-map", default=str(DEFAULT_MAP))
    parser.add_argument("--syft-bin", default=os.environ.get("SYFT_BIN", "syft"))
    parser.add_argument("--grype-bin", default=os.environ.get("GRYPE_BIN", "grype"))
    args = parser.parse_args(argv)

    try:
        cpe_map, rules = load_map(Path(args.cpe_map))
        pins = read_pins(Path(args.only_pins)) if args.only_pins else None
        if pins is not None and not pins:
            parser.error(f"no name==version pins found in {args.only_pins}")
    except (OSError, ValueError) as error:
        print(f"scan-conda-grype: {error}", file=sys.stderr)
        return 2

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="conda-grype-") as tmp:
        raw = Path(tmp) / "syft.json"
        try:
            if args.sbom:
                raw.write_text(Path(args.sbom).read_text(encoding="utf-8"), encoding="utf-8")
            else:
                source = f"dir:{args.env_prefix}" if args.env_prefix else args.image
                cmd = [args.syft_bin, source, "--select-catalogers", "+conda-meta-cataloger", "-o", f"syft-json={raw}", "-q"]
                if args.image:
                    cmd[2:2] = ["--platform", args.platform]
                run(cmd)
            sbom = json.loads(raw.read_text(encoding="utf-8"))
            coverage = rewrite_sbom(sbom, cpe_map, pins=pins, path_prefix=args.path_prefix)
            mapped_path = Path(args.sbom_out) if args.sbom_out else Path(tmp) / "mapped.json"
            mapped_path.parent.mkdir(parents=True, exist_ok=True)
            mapped_path.write_text(json.dumps(sbom), encoding="utf-8")
            grype_raw = Path(tmp) / "grype.json"
            run([args.grype_bin, f"sbom:{mapped_path}", "-o", "json", "--file", str(grype_raw), "-q"])
            report = json.loads(grype_raw.read_text(encoding="utf-8"))
        except (OSError, RuntimeError, json.JSONDecodeError) as error:
            print(f"scan-conda-grype: {error}", file=sys.stderr)
            return 1

    subdir = args.conda_subdir or (None if args.env_prefix else PLATFORM_SUBDIRS.get(args.platform))
    ignored = apply_noise_rules(report, rules, subdir)
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    counts = severity_counts(report)
    coverage.update({
        "target": args.env_prefix or args.image or args.sbom,
        "cpe_map": str(args.cpe_map),
        "findings_by_severity": counts,
        "matches_ignored_as_noise": ignored,
        "conda_subdir": subdir,
        "grype_db": (report.get("descriptor") or {}).get("db"),
    })
    Path(args.coverage_out or f"{out}.coverage.json").write_text(json.dumps(coverage, indent=1), encoding="utf-8")

    print(f"grype: {coverage['conda_packages']} conda packages ({coverage['conda_packages_remapped']} remapped), "
          f"{coverage['artifacts_scanned']} packages scanned; findings {counts or 'none'}; "
          f"{ignored} noise matches ignored")
    if coverage["pins_not_found_in_target"]:
        print(f"warning: pinned but not found in target: {', '.join(coverage['pins_not_found_in_target'])}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

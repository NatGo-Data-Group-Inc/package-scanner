#!/usr/bin/env python3
"""Scan the conda payload of prebuilt container images against a shipped-package list.

Some teams build their own images and only need the pipeline to check what
ships in them. They send a request package (a zip or a directory) holding a
``manifest.json`` and, per conda environment, a pinned ``environment.yml``
(``name==version``) listing exactly the conda packages that ship.

``manifest.json``::

    {
      "package": "conda-scan-request_20261209",
      "source": {"repo": "...", "branch": "...", "commit": "..."},
      "environments": [
        {
          "image": "stage-dbb-edge-irma",
          "environment": "stage-dbb-edge-irma",
          "source_image": "quay.io/biocontainers/irma:1.2.0--...@sha256:<64 hex>",
          "source_prefix": "/usr/local",
          "prefix": "/usr/local",
          "yml": "stage-dbb-edge-irma.yml"
        }
      ]
    }

``source_image`` must be pinned by digest. ``source_prefix`` is where the conda
environment lives in the source image (default ``/usr/local``, the
biocontainers layout); ``prefix`` is where the developer installs it in the
final image and is recorded only. Every other field is kept as supplied.

For each environment this runs ``scan-conda-grype.py`` on the source image
(Syft with the conda cataloger, CPE remap, Grype, noise rules), keeps only the
pinned packages under ``source_prefix``, then writes governance outputs for
the whole request.

Output layout under ``--out``::

    request/                 the request package as received (safely extracted)
    sbom/<env>.syft.json     the SBOM that was scanned (shipped packages only)
    grype/<env>.grype.json   Grype report; ignoredMatches carry the reason
    grype/<env>.coverage.json
    logs/<env>.log
    governance/              vulnerability-findings.csv, not-applicable-findings.csv,
                             remediation-required.csv, remediation-exceptions.csv,
                             approval-candidate-packages.csv,
                             summary-by-image.csv, summary-by-environment.csv
    governance-summary.json  counts, gate, coverage problems, tool and DB versions

Exit status:
  0  scanned, no gate findings
  2  the request is invalid (nothing scanned)
  3  governance gate: Critical or High findings (Medium too with --fail-on-medium)
  5  coverage incomplete: a pinned package was not found, or nothing was scanned
  6  a scan tool failed for at least one environment
When several apply, the highest-priority one wins: 2, 6, 5, then 3. Evidence
is written in every case except 2.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
DEFAULT_SCANNER = HERE / "scan-conda-grype.py"
SEVERITIES = ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"]
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
PIN_RE = re.compile(r"\s*-\s*([A-Za-z0-9_.\-]+)\s*==\s*([^\s#]+)")
MAX_MEMBERS = 2000
MAX_UNPACKED = 200 * 1024 * 1024


class RequestError(ValueError):
    """The request package cannot be scanned as supplied."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_member_path(name: str) -> PurePosixPath:
    """A zip member name as a safe relative path. Windows separators are accepted."""
    rel = PurePosixPath(name.replace("\\", "/"))
    if rel.is_absolute() or not rel.parts or any(p in ("..", "") for p in rel.parts) or ":" in rel.parts[0]:
        raise RequestError(f"unsafe path in request archive: {name!r}")
    return rel


def extract_request(archive: Path, dest: Path) -> None:
    with zipfile.ZipFile(archive) as zf:
        members = zf.infolist()
        if len(members) > MAX_MEMBERS:
            raise RequestError(f"request archive has {len(members)} entries (limit {MAX_MEMBERS})")
        if sum(m.file_size for m in members) > MAX_UNPACKED:
            raise RequestError("request archive unpacks to more than 200 MiB")
        for m in members:
            rel = safe_member_path(m.filename)
            if m.is_dir() or m.filename.endswith(("/", "\\")):
                continue
            if (m.external_attr >> 16) & 0o170000 == 0o120000:
                raise RequestError(f"symlink in request archive: {m.filename!r}")
            target = dest.joinpath(*rel.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(m) as src, target.open("wb") as out:
                shutil.copyfileobj(src, out)


def find_root(base: Path) -> Path:
    """The directory holding manifest.json: the base, or its single top-level folder."""
    if (base / "manifest.json").is_file():
        return base
    entries = [p for p in base.iterdir() if not p.name.startswith((".", "__MACOSX"))]
    if len(entries) == 1 and entries[0].is_dir() and (entries[0] / "manifest.json").is_file():
        return entries[0]
    raise RequestError("manifest.json not found at the top of the request package")


def inside(root: Path, rel: str) -> Path:
    path = (root / rel).resolve()
    if root.resolve() not in path.parents:
        raise RequestError(f"path escapes the request package: {rel!r}")
    return path


def read_pins(path: Path) -> dict:
    pins = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        m = PIN_RE.match(line)
        if m:
            pins[m.group(1)] = m.group(2)
    return pins


def load_manifest(root: Path) -> tuple[dict, list]:
    try:
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RequestError(f"manifest.json unreadable: {exc}") from exc
    envs = manifest.get("environments") if isinstance(manifest, dict) else None
    if not isinstance(envs, list) or not envs:
        raise RequestError("manifest.json has no environments")
    seen, out = set(), []
    for i, e in enumerate(envs):
        if not isinstance(e, dict):
            raise RequestError(f"environments[{i}] is not an object")
        name = str(e.get("environment") or "")
        if not NAME_RE.match(name):
            raise RequestError(f"environments[{i}].environment is missing or not a plain name: {name!r}")
        if name in seen:
            raise RequestError(f"environment listed twice: {name}")
        seen.add(name)
        image = str(e.get("image") or name)
        if not NAME_RE.match(image):
            raise RequestError(f"{name}: image is not a plain name: {image!r}")
        source = str(e.get("source_image") or "")
        if not DIGEST_RE.search(source):
            raise RequestError(f"{name}: source_image must be pinned by @sha256 digest: {source!r}")
        source_prefix = str(e.get("source_prefix") or "/usr/local")
        if not source_prefix.startswith("/") or ".." in source_prefix.split("/"):
            raise RequestError(f"{name}: source_prefix must be an absolute path: {source_prefix!r}")
        yml_rel = str(e.get("yml") or "")
        if not yml_rel:
            raise RequestError(f"{name}: no yml given")
        yml = inside(root, yml_rel)
        if not yml.is_file():
            raise RequestError(f"{name}: yml not found in the package: {yml_rel}")
        pins = read_pins(yml)
        if not pins:
            raise RequestError(f"{name}: no name==version pins in {yml_rel}")
        out.append({"environment": name, "image": image, "source_image": source,
                    "source_prefix": source_prefix, "install_prefix": str(e.get("prefix") or ""),
                    "yml": yml, "yml_rel": yml_rel, "pins": pins})
    return manifest, out


def write_csv(path: Path, fields: list, rows: list) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def nvd_url(vid: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{vid}" if vid.startswith("CVE-") else ""


def scan_environment(env: dict, out: Path, args) -> dict:
    name = env["environment"]
    report = out / "grype" / f"{name}.grype.json"
    coverage = out / "grype" / f"{name}.coverage.json"
    cmd = [sys.executable, str(args.scanner)]
    if args.sbom_dir:
        cmd += ["--sbom", str(Path(args.sbom_dir) / f"{name}.syft.json")]
    else:
        cmd += ["--image", env["source_image"]]
    cmd += ["--only-pins", str(env["yml"]), "--path-prefix", env["source_prefix"],
            "--out", str(report), "--sbom-out", str(out / "sbom" / f"{name}.syft.json"),
            "--coverage-out", str(coverage)]
    log = out / "logs" / f"{name}.log"
    with log.open("w", encoding="utf-8") as fh:
        rc = subprocess.run(cmd, stdout=fh, stderr=subprocess.STDOUT).returncode
    result = {"env": env, "exit": rc, "report": None, "coverage": None}
    if rc == 0:
        try:
            result["report"] = json.loads(report.read_text(encoding="utf-8"))
            result["coverage"] = json.loads(coverage.read_text(encoding="utf-8"))
            if not isinstance(result["report"].get("matches"), list):
                raise ValueError("no matches list")
        except (OSError, ValueError) as exc:
            result["exit"] = 1
            with log.open("a", encoding="utf-8") as fh:
                fh.write(f"\nscan-image-conda-request: unreadable scanner output: {exc}\n")
    return result


def coverage_problems(result: dict) -> list:
    env, cov = result["env"], result["coverage"] or {}
    problems = []
    missing = cov.get("pins_not_found_in_target") or []
    if missing:
        problems.append(f"pinned but not found under {env['source_prefix']}: {', '.join(missing)}")
    scanned = cov.get("conda_packages", 0)
    if scanned == 0:
        problems.append(f"no conda packages found under {env['source_prefix']}")
    elif scanned != len(env["pins"]):
        problems.append(f"{scanned} packages scanned but {len(env['pins'])} pinned")
    return problems


def build_governance(results: list, out: Path, *, remediate_medium: bool, fail_on_medium: bool) -> dict:
    findings, not_applicable, required, exceptions, approval, by_env = [], [], [], [], [], []
    required_levels = {"Critical", "High"} | ({"Medium"} if remediate_medium else set())
    gate_levels = {"Critical", "High"} | ({"Medium"} if fail_on_medium else set())
    gate_hits = 0
    for r in results:
        env = r["env"]
        base = {"image": env["image"], "environment": env["environment"]}
        for pkg, ver in sorted(env["pins"].items()):
            approval.append({**base, "package_name": pkg, "package_version": ver,
                             "source_image": env["source_image"], "approval_status": "pending"})
        counts = {s: 0 for s in SEVERITIES}
        report = r["report"] or {}
        for m in report.get("matches") or []:
            a, v = m.get("artifact") or {}, m.get("vulnerability") or {}
            fix = v.get("fix") or {}
            fixed = ", ".join(fix.get("versions") or [])
            sev = v.get("severity") or "Unknown"
            counts[sev] = counts.get(sev, 0) + 1
            row = {**base, "package_name": a.get("name", ""), "package_version": a.get("version", ""),
                   "vulnerability_id": v.get("id", ""), "severity": sev, "scanner": "grype",
                   "fix_state": fix.get("state", ""), "fixed_versions": fixed,
                   "fixed_available": "yes" if fix.get("state") == "fixed" and fixed else "no",
                   "nvd_url": nvd_url(v.get("id", "")), "reference_url": v.get("dataSource", ""),
                   "title": (v.get("description") or "")[:300]}
            findings.append(row)
            if sev in required_levels:
                req = {**row, "action_type": "upgrade" if row["fixed_available"] == "yes" else "exception"}
                required.append(req)
                if row["fixed_available"] == "no":
                    exceptions.append({**req, "exception_reason": "No fixed version available",
                                       "compensating_controls": "", "exception_expiration": "", "approval_id": ""})
            if sev in gate_levels:
                gate_hits += 1
        for m in report.get("ignoredMatches") or []:
            a, v = m.get("artifact") or {}, m.get("vulnerability") or {}
            reasons = "; ".join(x.get("reason", "") for x in m.get("appliedIgnoreRules") or [])
            not_applicable.append({**base, "package_name": a.get("name", ""), "package_version": a.get("version", ""),
                                   "vulnerability_id": v.get("id", ""), "severity": v.get("severity", ""),
                                   "reason": reasons})
        cov = r["coverage"] or {}
        problems = coverage_problems(r) if r["exit"] == 0 else []
        status = ("TOOL_FAILED" if r["exit"] != 0 else "INCOMPLETE" if problems
                  else "GATE" if any(counts[s] for s in gate_levels if s in counts) else "PASS")
        by_env.append({**base, "source_image": env["source_image"], "source_prefix": env["source_prefix"],
                       "install_prefix": env["install_prefix"], "pinned": len(env["pins"]),
                       "scanned": cov.get("conda_packages", ""),
                       "critical": counts["Critical"], "high": counts["High"], "medium": counts["Medium"],
                       "low": counts["Low"], "not_applicable": len(report.get("ignoredMatches") or []),
                       "status": status, "problems": "; ".join(problems) or ("scanner exit %d" % r["exit"] if r["exit"] else "")})

    by_image = {}
    order = {"TOOL_FAILED": 3, "INCOMPLETE": 2, "GATE": 1, "PASS": 0}
    for row in by_env:
        img = by_image.setdefault(row["image"], {"image": row["image"], "environments": 0, "critical": 0,
                                                 "high": 0, "medium": 0, "status": "PASS"})
        img["environments"] += 1
        for k in ("critical", "high", "medium"):
            img[k] += row[k]
        if order[row["status"]] > order[img["status"]]:
            img["status"] = row["status"]

    g = out / "governance"
    common = ["image", "environment", "package_name", "package_version"]
    write_csv(g / "vulnerability-findings.csv", common + ["vulnerability_id", "severity", "scanner", "fix_state",
              "fixed_versions", "fixed_available", "nvd_url", "reference_url", "title"], findings)
    write_csv(g / "not-applicable-findings.csv", common + ["vulnerability_id", "severity", "reason"], not_applicable)
    write_csv(g / "remediation-required.csv", common + ["vulnerability_id", "severity", "nvd_url", "fixed_versions",
              "fixed_available", "action_type"], required)
    write_csv(g / "remediation-exceptions.csv", common + ["vulnerability_id", "severity", "nvd_url", "fixed_versions",
              "action_type", "exception_reason", "compensating_controls", "exception_expiration", "approval_id"], exceptions)
    write_csv(g / "approval-candidate-packages.csv", common + ["source_image", "approval_status"], approval)
    write_csv(g / "summary-by-environment.csv", list(by_env[0]), by_env)
    write_csv(g / "summary-by-image.csv", ["image", "environments", "critical", "high", "medium", "status"],
              list(by_image.values()))
    return {"findings": len(findings), "not_applicable": len(not_applicable), "required": len(required),
            "exceptions": len(exceptions), "gate_hits": gate_hits, "by_environment": by_env,
            "by_image": list(by_image.values())}


def tool_versions(results: list) -> dict:
    for r in results:
        rep = r["report"] or {}
        desc = rep.get("descriptor") or {}
        db = ((r["coverage"] or {}).get("grype_db") or {}).get("status") or {}
        if desc:
            return {"grype": desc.get("version"), "grype_db_built": db.get("built"),
                    "grype_db_schema": db.get("schemaVersion")}
    return {}


def syft_version(out: Path) -> str | None:
    for p in sorted((out / "sbom").glob("*.syft.json")):
        try:
            return (json.loads(p.read_text(encoding="utf-8")).get("descriptor") or {}).get("version")
        except (OSError, ValueError):
            continue
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--request", required=True, help="request package: a .zip or a directory")
    ap.add_argument("--out", required=True, help="output directory (created; must be empty if it exists)")
    ap.add_argument("--scanner", default=str(DEFAULT_SCANNER), help="scan-conda-grype.py to run")
    ap.add_argument("--sbom-dir", help="reuse <env>.syft.json SBOMs from here instead of pulling the images")
    ap.add_argument("--remediate-medium", default="true")
    ap.add_argument("--fail-on-medium", default="false")
    args = ap.parse_args(argv)

    out = Path(args.out)
    if out.exists() and any(out.iterdir()):
        print(f"scan-image-conda-request: output directory not empty: {out}", file=sys.stderr)
        return 2
    for d in ("request", "sbom", "grype", "logs", "governance"):
        (out / d).mkdir(parents=True, exist_ok=True)

    request = Path(args.request)
    try:
        if request.is_file():
            request_sha = sha256_file(request)
            extract_request(request, out / "request")
        elif request.is_dir():
            request_sha = None
            shutil.copytree(request, out / "request", dirs_exist_ok=True, symlinks=False)
        else:
            raise RequestError(f"request not found: {request}")
        root = find_root(out / "request")
        manifest, envs = load_manifest(root)
    except (RequestError, zipfile.BadZipFile, OSError) as exc:
        print(f"scan-image-conda-request: invalid request: {exc}", file=sys.stderr)
        (out / "request-error.txt").write_text(f"{exc}\n", encoding="utf-8")
        return 2

    results = []
    for env in envs:
        print(f"scanning {env['environment']} ({env['source_image']}, {len(env['pins'])} pins)", flush=True)
        r = scan_environment(env, out, args)
        results.append(r)
        print(f"  exit {r['exit']}; {(r['coverage'] or {}).get('findings_by_severity') or 'no findings'}", flush=True)

    true = lambda v: str(v).strip().lower() in ("1", "true", "yes")
    gov = build_governance(results, out, remediate_medium=true(args.remediate_medium),
                           fail_on_medium=true(args.fail_on_medium))
    failed = [r["env"]["environment"] for r in results if r["exit"] != 0]
    incomplete = [row["environment"] for row in gov["by_environment"] if row["status"] == "INCOMPLETE"]
    exit_code = 6 if failed else 5 if incomplete else 3 if gov["gate_hits"] else 0

    summary = {
        "schema_version": 1,
        "input_type": "image-conda-pins",
        "request": {"package": manifest.get("package"), "source": manifest.get("source"),
                    "archive_sha256": request_sha, "environments": len(envs),
                    "images": len({e["image"] for e in envs})},
        "mode": "sbom-reuse" if args.sbom_dir else "image-pull",
        "tools": {**tool_versions(results), "syft": syft_version(out)},
        "policy": {"gate": ["Critical", "High"] + (["Medium"] if true(args.fail_on_medium) else []),
                   "remediate_medium": true(args.remediate_medium)},
        "counts": {k: gov[k] for k in ("findings", "not_applicable", "required", "exceptions", "gate_hits")},
        "tool_failures": failed,
        "incomplete_coverage": incomplete,
        "by_image": gov["by_image"],
        "by_environment": gov["by_environment"],
        "exit_code": exit_code,
    }
    (out / "governance-summary.json").write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8")
    for row in gov["by_image"]:
        print(f"{row['image']:<40} C={row['critical']} H={row['high']} M={row['medium']} {row['status']}")
    print(f"exit {exit_code}")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Run one reference-file load from an approved source list.

    python3 scripts/run-reference-load.py --sources sources.json --load-id 2026-12 \
        --data s3://<reference-data-bucket> --evidence s3://<evidence-bucket>/evidence/reference \
        --work /data/work [--only ncbi-taxdump,vfdb-seta-nt] [--batch-gib 200]

    python3 scripts/run-reference-load.py --sources sources.json --plan --data <same>
        lists what a load would fetch and roughly how big it is, without downloading

--sources, --data and --evidence take local paths or s3:// URIs.

Exit status: 0 PASS, 3 REVIEW (files held for review), 4 FAIL, 5 some downloads
failed (the rest of the load still ran), 2 usage error.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from package_scanner.reference_files import fetch, load, policy as policy_mod  # noqa: E402


def read_text(uri: str) -> str:
    if uri.startswith("s3://"):
        proc = subprocess.run(["aws", "s3", "cp", uri, "-", "--only-show-errors"], capture_output=True, text=True)
        if proc.returncode != 0:
            raise OSError(f"could not read {uri}: {proc.stderr.strip()}")
        return proc.stdout
    return Path(uri).read_text(encoding="utf-8")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Fetch, scan and publish reference files from an approved source list.")
    parser.add_argument("--sources", required=True, help="Source list JSON (path or s3://)")
    parser.add_argument("--data", required=True, help="Where loaded data and per-source state live (path or s3://)")
    parser.add_argument("--evidence", help="Where evidence goes (path or s3://); required unless --plan")
    parser.add_argument("--load-id", help="Name for this load, e.g. 2026-12 (letters, digits, '-', '_', '.')")
    parser.add_argument("--work", type=Path, default=Path(tempfile.gettempdir()) / "reference-load",
                        help="Scratch space; needs room for one batch plus its unpacked contents")
    parser.add_argument("--only", help="Comma-separated source ids to run (default: all)")
    parser.add_argument("--batch-gib", type=float, default=200.0, help="Scan and publish after this much is fetched")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1,
                        help="Files checked, and ClamAV processes run, at once (default: processors; allow 1.5 GB of memory each)")
    parser.add_argument("--downloads", type=int, default=4, help="Files downloaded at once from one source")
    parser.add_argument("--policy", type=Path, help="Policy JSON overriding the default actions and allowed kinds")
    parser.add_argument("--plan", action="store_true", help="List what would be fetched; download nothing")
    args = parser.parse_args(argv)

    try:
        sources = fetch.load_sources(read_text(args.sources))
        policy = policy_mod.Policy.load(args.policy)
    except (OSError, ValueError) as error:
        print(f"reference-load-error: {error}", file=sys.stderr)
        return 2
    if args.only:
        wanted = {s.strip() for s in args.only.split(",") if s.strip()}
        missing = wanted - {s.id for s in sources}
        if missing:
            print(f"reference-load-error: not in the source list: {', '.join(sorted(missing))}", file=sys.stderr)
            return 2
        sources = [s for s in sources if s.id in wanted]

    data = load.Store(args.data)
    if args.plan:
        rows = load.plan(sources, data.child("state"))
        for r in rows:
            size = f"~{r['approx_bytes'] / 1024 ** 3:,.1f} GiB" if r["approx_bytes"] else "size not shown"
            extra = f", {r['files_size_unknown']} without a size" if r["files_size_unknown"] and r["approx_bytes"] else ""
            error = f"  ERROR: {r['error']}" if r["error"] else ""
            print(f"{r['source_id']:<44} {r['transport']:<6} {r['to_fetch']:>8} to fetch  {r['unchanged']:>8} unchanged  {size}{extra}{error}")
        total = sum(r["approx_bytes"] for r in rows)
        print(f"total shown: ~{total / 1024 ** 4:,.2f} TiB across {sum(r['to_fetch'] for r in rows):,} files")
        return 0

    if not args.evidence or not args.load_id or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", args.load_id):
        print("reference-load-error: --evidence and a valid --load-id are required for a load", file=sys.stderr)
        return 2
    runner = load.Load(args.load_id, sources, args.work, data, load.Store(args.evidence), policy=policy,
                       batch_bytes=int(args.batch_gib * 1024 ** 3), jobs=args.jobs, downloads=args.downloads)
    summary = runner.run()
    t = summary["totals"]
    print(f"load {summary['load_id']}: {summary['verdict']}  new {t['new']}, changed {t['changed']}, unchanged {t['unchanged']}, "
          f"{t['bytes_fetched'] / 1024 ** 3:,.2f} GiB fetched, {t['published']} published, {t['held']} held")
    for s in summary["sources"]:
        line = f"  {s['source_id']:<44} {s['verdict']:<6} new {s['new']}, changed {s['changed']}, unchanged {s['unchanged']}, held {len(s['held'])}"
        print(line)
        for e in s["errors"]:
            print(f"      error: {e}")
    print(f"malware scanner: {summary['malware_scanner']}")
    print(json.dumps({"load_summary": f"{args.data.rstrip('/')}/loads/{args.load_id}/load-summary.json"}))
    return load.exit_code(summary)


if __name__ == "__main__":
    sys.exit(main())

"""One reference-file load: fetch what changed, scan it in batches, publish, record.

For each source in the approved list:
  1. fetch new or changed files (fetch.py) into a batch directory
  2. when the batch reaches --batch-gib (or the source is done), scan it
     (scan.py) with the source's policy and write the evidence
  3. publish: files whose verdict is PASS go to <data>/loads/<load>/data/,
     anything REVIEW or FAIL to <data>/loads/<load>/held/; held files are not
     recorded as loaded, so they are fetched and scanned again next time
  4. upload the batch's evidence, record the published files in the source's
     state, delete the batch locally, carry on

Storage locations are local directories or s3:// URIs (S3 goes through the
AWS CLI, which the scan image carries).
"""
from __future__ import annotations

import csv
import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from . import checks, extract, fetch, sources as checksum_sources
from .policy import Policy, RANK, VERDICT
from .scan import scan_submission

EXIT = {"PASS": 0, "REVIEW": 3, "FAIL": 4}
FETCH_ERRORS_EXIT = 5


# ------------------------------------------------------------------ storage

class Store:
    """A local directory or an s3:// prefix."""

    def __init__(self, uri: str):
        self.uri = uri.rstrip("/")
        self.s3 = self.uri.startswith("s3://")

    def child(self, *parts: str) -> "Store":
        return Store("/".join([self.uri, *[p.strip("/") for p in parts]]))

    def read_json(self, default):
        if self.s3:
            proc = subprocess.run(["aws", "s3", "cp", self.uri, "-", "--only-show-errors"], capture_output=True, text=True)
            if proc.returncode != 0:
                if "Not Found" in proc.stderr or "NoSuchKey" in proc.stderr or "does not exist" in proc.stderr:
                    return default
                raise RuntimeError(f"could not read {self.uri}: {proc.stderr.strip()}")
            return json.loads(proc.stdout or "null") if proc.stdout.strip() else default
        path = Path(self.uri)
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default

    def write_json(self, obj) -> None:
        text = json.dumps(obj, indent=2, sort_keys=True) + "\n"
        if self.s3:
            subprocess.run(["aws", "s3", "cp", "-", self.uri, "--only-show-errors"], input=text, text=True, check=True)
        else:
            Path(self.uri).parent.mkdir(parents=True, exist_ok=True)
            Path(self.uri).write_text(text, encoding="utf-8")

    def put_dir(self, local: Path) -> None:
        if not local.exists() or not any(local.rglob("*")):
            return
        if self.s3:
            subprocess.run(["aws", "s3", "cp", str(local), self.uri, "--recursive", "--only-show-errors"], check=True)
        else:
            shutil.copytree(local, self.uri, dirs_exist_ok=True)


# ------------------------------------------------------------------ verdict roll-up

def top_level_verdicts(coverage_csv: Path) -> dict[str, str]:
    """Worst verdict of each submitted file and everything unpacked from it."""
    worst: dict[str, int] = {}
    rank = {"PASS": 0, "REVIEW": 1, "FAIL": 2}
    with open(coverage_csv, newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            top = row["path"].split("!/", 1)[0]
            worst[top] = max(worst.get(top, 0), rank[row["verdict"]])
    return {path: VERDICT[r] for path, r in worst.items()}


def source_policy(base: Policy, overrides: dict) -> Policy:
    policy = Policy(name=base.name, actions=dict(base.actions), allowed_kinds=list(base.allowed_kinds))
    if overrides:
        policy.name = f"{base.name} + source overrides"
        for code, action in (overrides.get("actions") or {}).items():
            if action not in RANK:
                raise ValueError(f"source policy: action for {code} must be block, review or info")
            policy.actions[code] = action
        if overrides.get("allowed_kinds_add"):
            policy.allowed_kinds = sorted(set(policy.allowed_kinds) | set(overrides["allowed_kinds_add"]))
    return policy


# ------------------------------------------------------------------ the load

@dataclass
class SourceResult:
    source_id: str
    transport: str
    new: int = 0
    changed: int = 0
    unchanged: int = 0
    bytes_fetched: int = 0
    published: int = 0
    held: list[str] = field(default_factory=list)
    batches: int = 0
    verdict: str = "PASS"
    errors: list[str] = field(default_factory=list)


class Load:
    def __init__(self, load_id: str, sources: list[fetch.Source], work: Path, data: Store, evidence: Store,
                 policy: Policy | None = None, batch_bytes: int = 200 * 1024 ** 3,
                 malware: checks.MalwareScanner | None = None, limits: extract.Limits | None = None):
        self.load_id = load_id
        self.sources = sources
        self.work = work
        self.data = data
        self.evidence = evidence
        self.policy = policy or Policy()
        self.batch_bytes = batch_bytes
        self.malware = malware or checks.MalwareScanner.detect()
        self.limits = limits or extract.Limits()
        self.results: list[SourceResult] = []

    def run(self) -> dict:
        self.work.mkdir(parents=True, exist_ok=True)
        for source in self.sources:
            self.results.append(self.run_source(source))
        summary = self.summary()
        self.data.child("loads", self.load_id, "load-summary.json").write_json(summary)
        self.evidence.child(self.load_id, "load-summary.json").write_json(summary)
        return summary

    def run_source(self, source: fetch.Source) -> SourceResult:
        result = SourceResult(source.id, source.transport)
        state_store = self.data.child("state", f"{source.id}.json")
        state = state_store.read_json({})
        policy = source_policy(self.policy, source.policy)
        checksum_cache = Path(tempfile.mkdtemp(prefix=f"checksums-{source.id}-", dir=self.work))
        batch: list[fetch.Fetched] = []
        batch_dir = self._new_batch_dir(source)
        try:
            for item in fetch.fetch_changed(source, state, batch_dir, result.errors):
                if isinstance(item, fetch.Remote):
                    result.unchanged += 1
                    continue
                if item.status == "unchanged-checksum-file":
                    self._cache_checksum(item, batch_dir, checksum_cache, source)
                    continue
                if fetch.is_checksum_file(item.remote.rel):
                    self._cache_checksum(item, batch_dir, checksum_cache, source, keep=True)
                result.new += item.status == "new"
                result.changed += item.status == "changed"
                result.bytes_fetched += item.size
                batch.append(item)
                if sum(f.size for f in batch) >= self.batch_bytes:
                    self._finish_batch(source, policy, batch, batch_dir, checksum_cache, state, result)
                    state_store.write_json(state)
                    batch = []          # _finish_batch emptied batch_dir; the fetcher keeps writing there
            if batch:
                self._finish_batch(source, policy, batch, batch_dir, checksum_cache, state, result)
            state_store.write_json(state)
        finally:
            shutil.rmtree(batch_dir, ignore_errors=True)
            shutil.rmtree(checksum_cache, ignore_errors=True)
        if result.errors and result.verdict == "PASS":
            result.verdict = "REVIEW"
        return result

    def _new_batch_dir(self, source: fetch.Source) -> Path:
        return Path(tempfile.mkdtemp(prefix=f"batch-{source.id}-", dir=self.work))

    @staticmethod
    def _cache_checksum(item: fetch.Fetched, batch_dir: Path, cache: Path, source: fetch.Source, keep: bool = False) -> None:
        """Keep a copy of every checksum file so later batches can be verified against it.
        Unchanged checksum files are moved out of the batch so they are not re-published."""
        rel = Path(source.dest) / item.remote.rel
        dest = cache / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        if keep:
            shutil.copy2(item.local, dest)
        else:
            shutil.move(str(item.local), dest)

    def _finish_batch(self, source, policy, batch, batch_dir, checksum_cache, state, result: SourceResult) -> None:
        result.batches += 1
        number = f"batch-{result.batches:04d}"
        # Context: checksum files for directories in this batch that the batch itself doesn't carry.
        context = []
        batch_dirs = {(Path(source.dest) / f.remote.rel).parent for f in batch}
        for cached in checksum_cache.rglob("*"):
            rel = cached.relative_to(checksum_cache)
            relevant = rel.parent in batch_dirs or checksum_sources.is_catalog(PurePosixPath(rel.name))
            if cached.is_file() and relevant and not (batch_dir / rel).exists():
                (batch_dir / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(cached, batch_dir / rel)
                context.append(rel.as_posix())
        evidence_dir = Path(tempfile.mkdtemp(prefix=f"evidence-{source.id}-", dir=self.work))
        scan_work = Path(tempfile.mkdtemp(prefix=f"scan-{source.id}-", dir=self.work))
        publish = Path(tempfile.mkdtemp(prefix=f"publish-{source.id}-", dir=self.work))
        try:
            summary = scan_submission(batch_dir, evidence_dir, policy=policy, limits=self.limits,
                                      malware=self.malware, workdir=scan_work)
            summary["source"] = f"{source.id} ({self.load_id}/{number})"   # not a local path
            (evidence_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
            verdicts = top_level_verdicts(evidence_dir / "coverage.csv")
            rows = []
            for f in batch:
                rel = (Path(source.dest) / f.remote.rel).as_posix()
                verdict = verdicts.get(rel, "REVIEW")
                area = "data" if verdict == "PASS" else "held"
                target = publish / area / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(batch_dir / rel), target)
                rows.append({"path": rel, "verdict": verdict, "published_to": area, "status": f.status,
                             "source_id": source.id, "url": f.remote.url, "final_url": f.final_url,
                             "transport": f.remote.url.split(":", 1)[0], "size_bytes": f.size, "sha256": f.sha256,
                             "remote_date": f.remote.index_date or f.headers.get("last-modified", ""),
                             "fetched_at": f.fetched_at})
                if area == "data":
                    result.published += 1
                else:
                    result.held.append(rel)
            with open(evidence_dir / "provenance.csv", "w", newline="", encoding="utf-8") as handle:
                w = csv.DictWriter(handle, fieldnames=list(rows[0]))
                w.writeheader()
                w.writerows(rows)
            if context:
                (evidence_dir / "checksum-context.txt").write_text(
                    "Checksum files copied in from earlier batches to verify this one (not re-published):\n"
                    + "\n".join(context) + "\n", encoding="utf-8")
            loads = self.data.child("loads", self.load_id)
            loads.child("data").put_dir(publish / "data")
            loads.child("held").put_dir(publish / "held")
            self.evidence.child(self.load_id, source.id, number).put_dir(evidence_dir)
            for f in batch:
                rel = (Path(source.dest) / f.remote.rel).as_posix()
                if verdicts.get(rel) == "PASS":
                    state[PurePosixPath(rel).relative_to(source.dest).as_posix()] = fetch.state_entry(f)
            worst = max(RANK[{"PASS": "info", "REVIEW": "review", "FAIL": "block"}[v]] for v in [result.verdict, summary["verdict"]])
            result.verdict = VERDICT[worst]
        finally:
            for path in (evidence_dir, scan_work, publish):
                shutil.rmtree(path, ignore_errors=True)
            for item in batch_dir.iterdir():
                shutil.rmtree(item, ignore_errors=True) if item.is_dir() else item.unlink(missing_ok=True)

    def summary(self) -> dict:
        worst = max((RANK[{"PASS": "info", "REVIEW": "review", "FAIL": "block"}[r.verdict]] for r in self.results), default=0)
        return {
            "load_id": self.load_id,
            "verdict": VERDICT[worst],
            "fetch_errors": sum(len(r.errors) for r in self.results),
            "malware_scanner": self.malware.version or ("not installed" if not self.malware.binary else "clamscan"),
            "policy": self.policy.name,
            "sources": [r.__dict__ for r in self.results],
            "totals": {k: sum(getattr(r, k) for r in self.results)
                       for k in ("new", "changed", "unchanged", "bytes_fetched", "published", "batches")}
                      | {"held": sum(len(r.held) for r in self.results)},
        }


def exit_code(summary: dict) -> int:
    if summary["fetch_errors"]:
        return FETCH_ERRORS_EXIT
    return EXIT[summary["verdict"]]


def plan(sources: list[fetch.Source], state_root: Store) -> list[dict]:
    """What a load would fetch, without downloading (sizes from directory indexes where shown)."""
    rows = []
    for source in sources:
        state = state_root.child(f"{source.id}.json").read_json({})
        count = unchanged = 0
        approx = 0
        unknown = 0
        error = ""
        try:
            for remote in fetch.list_remote(source):
                rel = fetch.safe_rel(remote.rel) or remote.rel
                if fetch.unchanged_by_metadata(remote, state.get(rel), None):
                    unchanged += 1
                    continue
                count += 1
                size = fetch.approx_bytes(remote.index_size) if remote.index_size else None
                if size is None:
                    unknown += 1
                else:
                    approx += size
        except fetch.FetchError as e:
            error = str(e)
        rows.append({"source_id": source.id, "transport": source.transport, "to_fetch": count, "unchanged": unchanged,
                     "approx_bytes": approx, "files_size_unknown": unknown, "error": error})
    return rows

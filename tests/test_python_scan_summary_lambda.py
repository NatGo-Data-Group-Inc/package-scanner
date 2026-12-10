"""The Python ECS summary Lambda, run from the template's inline code.

It validates each run's required evidence and writes the catalog records the
webapp reads. Image scans (input type image-conda-pins) must be validated
against their own evidence and recorded under the "images" ecosystem, never
replacing the Python catalog pointers.
"""
import re
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "deployment" / "cfn" / "python-ecs-scan-stack.yaml"


def lambda_source() -> str:
    text = TEMPLATE.read_text()
    block = text.split("  PythonScanSummaryFunction:", 1)[1].split("ZipFile: |\n", 1)[1]
    lines = []
    for line in block.splitlines():
        if line.strip() and not line.startswith(" " * 10):
            break
        lines.append(line[10:])
    return "\n".join(lines)


class FakeS3:
    def __init__(self, keys):
        self.keys = set(keys)
        self.put = {}

    def head_object(self, Bucket, Key):
        if Key not in self.keys:
            raise ClientError({"Error": {"Code": "404"}}, "HeadObject")

    def put_object(self, Bucket, Key, Body, ContentType):
        self.put[Key] = Body

    def get_paginator(self, _name):
        keys = self.keys

        class P:
            def paginate(self, Bucket, Prefix):
                yield {"Contents": [{"Key": k} for k in sorted(keys) if k.startswith(Prefix)]}
        return P()


class ClientError(Exception):
    def __init__(self, response, op):
        super().__init__(op)
        self.response = response


def load_handler(fake):
    boto3 = types.ModuleType("boto3")
    boto3.client = lambda _name: fake
    exceptions = types.ModuleType("botocore.exceptions")
    exceptions.ClientError = ClientError
    botocore = types.ModuleType("botocore")
    saved = {k: sys.modules.get(k) for k in ("boto3", "botocore", "botocore.exceptions")}
    sys.modules.update({"boto3": boto3, "botocore": botocore, "botocore.exceptions": exceptions})
    try:
        ns = {}
        exec(compile(lambda_source(), "summary-lambda", "exec"), ns)
        return ns["handler"]
    finally:
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v


SEG = "linux-amd64/20261210T120000Z/run1"


def event(input_type, key, status="SUCCEEDED"):
    return {"evidence_bucket": "ev", "evidence_prefix": "evidence", "scan_timestamp": "20261210T120000Z",
            "scan_execution_id": "run1", "input_bucket": "in", "input_object_key": key,
            "input_type": input_type, "materialize_after_scan": "false",
            "results": [{"platform": "linux-amd64", "status": status, "taskArn": "t", "clusterArn": "c"}]}


IMAGE_KEYS = [f"evidence/requirements/images/{SEG}/req.zip",
              f"evidence/governance/images/{SEG}/vulnerability-findings.csv",
              f"evidence/governance/images/{SEG}/summary-by-image.csv",
              f"evidence/traceability/images/{SEG}/governance-summary.json",
              f"evidence/traceability/images/{SEG}/run-metadata.json"]


class SummaryLambda(unittest.TestCase):
    def test_image_run_validates_its_own_evidence_and_catalog(self):
        fake = FakeS3(IMAGE_KEYS)
        out = load_handler(fake)(event("image-conda-pins", "inputs/images/req/req.zip"), None)
        self.assertEqual(out["overall_status"], "SUCCEEDED", out)
        self.assertIn("evidence/catalog/images/pointers/latest-successful.json", fake.put)
        self.assertIn("evidence/orchestration/images/run1/orchestration-summary.json", fake.put)
        self.assertFalse([k for k in fake.put if "/python/" in k], "image run touched Python records")

    def test_image_run_missing_evidence_fails(self):
        fake = FakeS3(IMAGE_KEYS[:-1])
        out = load_handler(fake)(event("image-conda-pins", "inputs/images/req/req.zip"), None)
        self.assertEqual(out["overall_status"], "FAILED")
        self.assertEqual(out["platforms"][0]["missing"], [IMAGE_KEYS[-1]])

    def test_python_run_unchanged(self):
        keys = [f"evidence/requirements/python/{SEG}/requirements.lock.txt",
                f"evidence/traceability/python/{SEG}/materialization-summary.json",
                f"evidence/traceability/python/{SEG}/run-metadata.json"]
        fake = FakeS3(keys)
        out = load_handler(fake)(event("requirements-lock", "inputs/python/r.txt"), None)
        self.assertEqual(out["overall_status"], "SUCCEEDED", out)
        self.assertIn("evidence/catalog/python/pointers/latest-run.json", fake.put)
        self.assertFalse([k for k in fake.put if "/images/" in k])


if __name__ == "__main__":
    unittest.main()

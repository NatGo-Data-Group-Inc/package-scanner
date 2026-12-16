"""Guards on the reference-file image and stack: pinned inputs, least privilege, scale-to-zero."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = (ROOT / "docker" / "reference-linux.Dockerfile").read_text()
TEMPLATE = (ROOT / "deployment" / "cfn" / "reference-ecs-stack.yaml").read_text()


class Image(unittest.TestCase):
    def test_base_image_is_pinned_by_digest_from_ecr_public(self):
        self.assertRegex(DOCKERFILE, r"(?m)^FROM public\.ecr\.aws/amazonlinux/amazonlinux:2023@sha256:[0-9a-f]{64}$")

    def test_python_tools_are_pinned(self):
        self.assertRegex(DOCKERFILE, r"ARG AWSCLI_VERSION=\d+\.\d+\.\d+")
        self.assertRegex(DOCKERFILE, r"ARG OLETOOLS_VERSION=\d+\.\d+\.\d+")
        self.assertIn('"awscli==${AWSCLI_VERSION}"', DOCKERFILE)
        self.assertIn('"oletools==${OLETOOLS_VERSION}"', DOCKERFILE)

    def test_image_has_clamav_and_refreshes_signatures(self):
        self.assertIn("clamav1.4 clamav1.4-freshclam", DOCKERFILE)
        task = (ROOT / "scripts" / "run-reference-ecs-task.sh").read_text()
        self.assertIn("freshclam", task)
        self.assertIn("exit 6", task)

    def test_every_copied_file_exists(self):
        for src in re.findall(r"(?m)^COPY (\S+) ", DOCKERFILE):
            self.assertTrue((ROOT / src).exists(), src)


class Stack(unittest.TestCase):
    def test_worker_scales_to_zero_when_idle(self):
        self.assertIn("MinSize: '0'", TEMPLATE)
        self.assertNotRegex(TEMPLATE, r"(?m)^\s+DesiredCapacity:")      # an update would shut off running loads
        self.assertIn("MaxSize: !Ref MaxWorkers", TEMPLATE)

    def test_idle_worker_removes_itself_and_only_from_its_own_group(self):
        role = TEMPLATE.split("  InstanceRole:")[1].split("\n  InstanceProfile:")[0]
        self.assertIn("autoscaling:TerminateInstanceInAutoScalingGroup", role)
        self.assertIn("autoScalingGroupName/${EnvironmentName}-reference-linux-amd64", role)
        self.assertNotRegex(role, r"Resource: '\*'")
        self.assertIn("--should-decrement-desired-capacity", TEMPLATE)      # otherwise the group starts a replacement
        self.assertNotIn("shutdown", TEMPLATE)

    def test_data_volume_is_encrypted_and_deleted_with_the_instance(self):
        volume = re.search(r"DeviceName: /dev/xvdb\s+Ebs: \{(.*?)\}", TEMPLATE, re.S).group(1)
        self.assertIn("DeleteOnTermination: true", volume)
        self.assertIn("Encrypted: true", volume)

    def test_task_role_is_scoped(self):
        task_role = TEMPLATE.split("  TaskRole:")[1].split("\n  Cluster:")[0]
        self.assertNotIn("s3:DeleteObject", task_role)
        self.assertIn("${EvidenceBucketName}/evidence/reference/*", task_role)
        self.assertNotRegex(task_role, r"Resource: '\*'")

    def test_images_are_immutable_and_the_task_runs_a_fixed_tag(self):
        self.assertIn("ImageTagMutability: IMMUTABLE", TEMPLATE)
        self.assertIn("${Repository.RepositoryUri}:${ImageTag}", TEMPLATE)
        self.assertNotIn(":latest", TEMPLATE)

    def test_data_bucket_is_private_retained_and_tls_only(self):
        bucket = TEMPLATE.split("  DataBucket:")[1].split("\n  DataBucketTlsOnly:")[0]
        for setting in ("DeletionPolicy: Retain", "BlockPublicAcls: true", "RestrictPublicBuckets: true", "SSEAlgorithm: AES256"):
            self.assertIn(setting, bucket)
        self.assertIn("aws:SecureTransport: 'false'", TEMPLATE)

    def test_instance_metadata_requires_tokens(self):
        self.assertIn("HttpTokens: required", TEMPLATE)


class ExampleSources(unittest.TestCase):
    def test_example_source_list_is_valid(self):
        import sys
        sys.path.insert(0, str(ROOT))
        from package_scanner.reference_files import fetch
        sources = fetch.load_sources((ROOT / "config" / "reference-sources.example.json").read_text())
        self.assertGreaterEqual(len(sources), 3)


if __name__ == "__main__":
    unittest.main()

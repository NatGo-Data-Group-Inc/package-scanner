#!/usr/bin/env bash
# Create or update the reference-file scanning stack (deployment/cfn/reference-ecs-stack.yaml).
#
#   scripts/deploy-reference-ecs-cfn.sh --profile <profile> --expected-account-id <id> \
#       --image-tag <git-sha> [--stack-name cyber-scanner-dev-reference-ecs] [--region us-east-1]
#
# The VPC, subnets and evidence bucket default to the ones the Python worker
# stack (cyber-scanner-dev-python-ecs) uses, read from that stack and its ASG.
set -euo pipefail

REGION="us-east-1"
PROFILE=""
EXPECTED_ACCOUNT_ID=""
STACK_NAME="cyber-scanner-dev-reference-ecs"
ENVIRONMENT_NAME="package-scanner-dev"
PYTHON_STACK="cyber-scanner-dev-python-ecs"
PYTHON_ASG="package-scanner-dev-python-linux-amd64"
IMAGE_TAG=""
INSTANCE_TYPE="m7i.4xlarge"
TASK_CPU="15360"
TASK_MEMORY_MIB="57344"
DATA_VOLUME_GIB="2000"
MAX_WORKERS="3"
LOCK_TOKEN="dev-lock-20260306"

usage() {
  sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'
  echo "Options: --region --profile --expected-account-id --stack-name --environment-name --image-tag"
  echo "         --instance-type --task-cpu --task-memory-mib --data-volume-gib --max-workers --deployment-lock-token"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --region) REGION="$2"; shift 2 ;;
    --profile) PROFILE="$2"; shift 2 ;;
    --expected-account-id) EXPECTED_ACCOUNT_ID="$2"; shift 2 ;;
    --stack-name) STACK_NAME="$2"; shift 2 ;;
    --environment-name) ENVIRONMENT_NAME="$2"; shift 2 ;;
    --image-tag) IMAGE_TAG="$2"; shift 2 ;;
    --instance-type) INSTANCE_TYPE="$2"; shift 2 ;;
    --task-cpu) TASK_CPU="$2"; shift 2 ;;
    --task-memory-mib) TASK_MEMORY_MIB="$2"; shift 2 ;;
    --data-volume-gib) DATA_VOLUME_GIB="$2"; shift 2 ;;
    --max-workers) MAX_WORKERS="$2"; shift 2 ;;
    --deployment-lock-token) LOCK_TOKEN="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -n "${PROFILE}" ]] || { echo "--profile is required" >&2; exit 2; }
[[ -n "${EXPECTED_ACCOUNT_ID}" ]] || { echo "--expected-account-id is required" >&2; exit 2; }
[[ -n "${IMAGE_TAG}" ]] || { echo "--image-tag is required (the git commit the image is built from)" >&2; exit 2; }
AWS=(aws --region "${REGION}" --profile "${PROFILE}")

ACCOUNT=$("${AWS[@]}" sts get-caller-identity --query Account --output text)
if [[ "${ACCOUNT}" != "${EXPECTED_ACCOUNT_ID}" ]]; then
  echo "Refusing to deploy: profile is account ${ACCOUNT}, expected ${EXPECTED_ACCOUNT_ID}" >&2
  exit 1
fi

VPC_ID=$("${AWS[@]}" cloudformation describe-stacks --stack-name "${PYTHON_STACK}" \
  --query "Stacks[0].Parameters[?ParameterKey=='VpcId'].ParameterValue" --output text)
EVIDENCE_BUCKET=$("${AWS[@]}" cloudformation describe-stacks --stack-name "${PYTHON_STACK}" \
  --query "Stacks[0].Parameters[?ParameterKey=='ExistingEvidenceBucketName'].ParameterValue" --output text)
SUBNETS=$("${AWS[@]}" autoscaling describe-auto-scaling-groups --auto-scaling-group-names "${PYTHON_ASG}" \
  --query "AutoScalingGroups[0].VPCZoneIdentifier" --output text)
for value in "${VPC_ID}" "${EVIDENCE_BUCKET}" "${SUBNETS}"; do
  if [[ -z "${value}" || "${value}" == "None" ]]; then
    echo "Could not read the VPC, subnets or evidence bucket from ${PYTHON_STACK}" >&2
    exit 1
  fi
done

TEMPLATE="$(cd "$(dirname "$0")/.." && pwd)/deployment/cfn/reference-ecs-stack.yaml"
echo "Deploying ${STACK_NAME} (account ${ACCOUNT}, ${REGION}), image tag ${IMAGE_TAG}"
"${AWS[@]}" cloudformation deploy \
  --stack-name "${STACK_NAME}" \
  --template-file "${TEMPLATE}" \
  --capabilities CAPABILITY_NAMED_IAM \
  --no-fail-on-empty-changeset \
  --parameter-overrides \
    "EnvironmentName=${ENVIRONMENT_NAME}" \
    "VpcId=${VPC_ID}" \
    "SubnetIds=${SUBNETS}" \
    "EvidenceBucketName=${EVIDENCE_BUCKET}" \
    "InstanceType=${INSTANCE_TYPE}" \
    "TaskCpu=${TASK_CPU}" \
    "TaskMemoryMiB=${TASK_MEMORY_MIB}" \
    "DataVolumeSizeGiB=${DATA_VOLUME_GIB}" \
    "MaxWorkers=${MAX_WORKERS}" \
    "ImageTag=${IMAGE_TAG}" \
  --tags \
    "Project=package_scanner" \
    "ManagedBy=cloudformation" \
    "EnvironmentName=${ENVIRONMENT_NAME}" \
    "Purpose=reference-file-scanning" \
    "DeploymentLockToken=${LOCK_TOKEN}"

"${AWS[@]}" cloudformation describe-stacks --stack-name "${STACK_NAME}" \
  --query "Stacks[0].Outputs[].[OutputKey,OutputValue]" --output table

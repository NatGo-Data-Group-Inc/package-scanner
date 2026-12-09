#!/usr/bin/env bash
# Start a reference-file load on the reference worker and, by default, wait for
# it and scale the worker back to zero afterwards.
#
#   scripts/start-reference-load.sh --profile <profile> --sources <sources.json> --load-id 2026-12 \
#       [--only id1,id2] [--batch-gib 200] [--no-wait] [--stack-name cyber-scanner-dev-reference-ecs]
#
# The source list is uploaded to s3://<data-bucket>/sources/<load-id>.json so
# every load keeps a record of exactly what it was told to fetch.
set -euo pipefail

REGION="us-east-1"
PROFILE=""
STACK_NAME="cyber-scanner-dev-reference-ecs"
SOURCES=""
LOAD_ID=""
ONLY=""
BATCH_GIB="200"
WAIT="true"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --region) REGION="$2"; shift 2 ;;
    --profile) PROFILE="$2"; shift 2 ;;
    --stack-name) STACK_NAME="$2"; shift 2 ;;
    --sources) SOURCES="$2"; shift 2 ;;
    --load-id) LOAD_ID="$2"; shift 2 ;;
    --only) ONLY="$2"; shift 2 ;;
    --batch-gib) BATCH_GIB="$2"; shift 2 ;;
    --no-wait) WAIT="false"; shift ;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ -n "${PROFILE}" && -n "${SOURCES}" && -n "${LOAD_ID}" ]] || { echo "--profile, --sources and --load-id are required" >&2; exit 2; }
[[ "${LOAD_ID}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || { echo "--load-id may use letters, digits, '.', '_' and '-'" >&2; exit 2; }
[[ -f "${SOURCES}" ]] || { echo "${SOURCES} not found" >&2; exit 2; }
AWS=(aws --region "${REGION}" --profile "${PROFILE}")

# Validate the source list locally before spending anything in AWS.
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
python3 -c "import sys; sys.path.insert(0, '${REPO_ROOT}'); from package_scanner.reference_files import fetch; \
s = fetch.load_sources(open(sys.argv[1]).read()); print(f'{len(s)} sources OK')" "${SOURCES}"

output() {
  "${AWS[@]}" cloudformation describe-stacks --stack-name "${STACK_NAME}" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text
}
BUCKET="$(output DataBucketName)"
CLUSTER="$(output ClusterName)"
ASG="$(output AutoScalingGroupName)"
TASK_DEF="$(output TaskDefinitionArn)"
LOG_GROUP="$(output LogGroupName)"

SOURCES_URI="s3://${BUCKET}/sources/${LOAD_ID}.json"
"${AWS[@]}" s3 cp "${SOURCES}" "${SOURCES_URI}" --only-show-errors
echo "Source list: ${SOURCES_URI}"

scale() {
  "${AWS[@]}" autoscaling update-auto-scaling-group --auto-scaling-group-name "${ASG}" \
    --min-size 0 --desired-capacity "$1"
}
echo "Starting the reference worker (${ASG})"
scale 1
for _ in $(seq 1 60); do
  COUNT=$("${AWS[@]}" ecs list-container-instances --cluster "${CLUSTER}" --status ACTIVE --query 'length(containerInstanceArns)' --output text)
  [[ "${COUNT}" -ge 1 ]] && break
  sleep 15
done
if [[ "${COUNT}" -lt 1 ]]; then
  echo "No worker registered with ${CLUSTER} after 15 minutes; scaling back to 0." >&2
  scale 0
  exit 1
fi

OVERRIDES=$(python3 -c "import json, sys; env = [{'name': k, 'value': v} for k, v in
  [('SOURCES_URI', sys.argv[1]), ('LOAD_ID', sys.argv[2]), ('ONLY_SOURCES', sys.argv[3]), ('BATCH_GIB', sys.argv[4])] if v];
print(json.dumps({'containerOverrides': [{'name': 'reference-scanner', 'environment': env}]}))" \
  "${SOURCES_URI}" "${LOAD_ID}" "${ONLY}" "${BATCH_GIB}")
TASK_ARN=$("${AWS[@]}" ecs run-task --cluster "${CLUSTER}" --task-definition "${TASK_DEF}" --launch-type EC2 \
  --overrides "${OVERRIDES}" --started-by "reference-load-${LOAD_ID}" --query 'tasks[0].taskArn' --output text)
if [[ -z "${TASK_ARN}" || "${TASK_ARN}" == "None" ]]; then
  echo "run-task did not start a task; scaling back to 0." >&2
  scale 0
  exit 1
fi
TASK_ID="${TASK_ARN##*/}"
echo "Task ${TASK_ID} started. Logs: ${LOG_GROUP}, stream reference/reference-scanner/${TASK_ID}"

if [[ "${WAIT}" != "true" ]]; then
  echo "Not waiting. When it finishes, scale the worker back down:"
  echo "  aws --profile ${PROFILE} --region ${REGION} autoscaling update-auto-scaling-group --auto-scaling-group-name ${ASG} --min-size 0 --desired-capacity 0"
  exit 0
fi

while true; do
  STATUS=$("${AWS[@]}" ecs describe-tasks --cluster "${CLUSTER}" --tasks "${TASK_ARN}" --query 'tasks[0].lastStatus' --output text)
  [[ "${STATUS}" == "STOPPED" ]] && break
  sleep 60
done
EXIT_CODE=$("${AWS[@]}" ecs describe-tasks --cluster "${CLUSTER}" --tasks "${TASK_ARN}" --query 'tasks[0].containers[0].exitCode' --output text)
REASON=$("${AWS[@]}" ecs describe-tasks --cluster "${CLUSTER}" --tasks "${TASK_ARN}" --query 'tasks[0].stoppedReason' --output text)
echo "Task stopped: exit ${EXIT_CODE} (${REASON})"
scale 0
echo "Worker scaled back to 0."
echo "Load summary: s3://${BUCKET}/loads/${LOAD_ID}/load-summary.json"
[[ "${EXIT_CODE}" =~ ^[0-9]+$ ]] && exit "${EXIT_CODE}" || exit 1

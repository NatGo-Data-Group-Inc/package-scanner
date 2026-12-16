#!/usr/bin/env bash
# Start a reference-file load on its own worker and, by default, wait for it.
# The worker switches itself off after the load, whether or not anyone is waiting.
# Run it again with another load id to use a second worker at the same time; give
# each load different sources (--only), because a source keeps one state file.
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

# A worker that is connected and has no load. Terminated workers stay listed for a while, disconnected.
free_worker() {
  local arns
  arns=$("${AWS[@]}" ecs list-container-instances --cluster "${CLUSTER}" --status ACTIVE --query 'containerInstanceArns' --output text)
  [[ -n "${arns}" && "${arns}" != "None" ]] || return 0
  # shellcheck disable=SC2086
  "${AWS[@]}" ecs describe-container-instances --cluster "${CLUSTER}" --container-instances ${arns} \
    --query 'containerInstances[?agentConnected && runningTasksCount==`0` && pendingTasksCount==`0`].containerInstanceArn | [0]' --output text
}
WORKER="$(free_worker)"
if [[ -z "${WORKER}" || "${WORKER}" == "None" ]]; then
  read -r DESIRED MAX <<< "$("${AWS[@]}" autoscaling describe-auto-scaling-groups --auto-scaling-group-names "${ASG}" \
    --query 'AutoScalingGroups[0].[DesiredCapacity,MaxSize]' --output text)"
  if [[ "${DESIRED}" -ge "${MAX}" ]]; then
    echo "All ${MAX} workers are busy. Wait for a load to finish, or deploy with a higher --max-workers." >&2
    exit 1
  fi
  echo "Starting a worker (${ASG}: ${DESIRED} running, up to ${MAX})"
  "${AWS[@]}" autoscaling set-desired-capacity --auto-scaling-group-name "${ASG}" --desired-capacity "$((DESIRED + 1))"
  for _ in $(seq 1 60); do
    sleep 15
    WORKER="$(free_worker)"
    [[ -n "${WORKER}" && "${WORKER}" != "None" ]] && break
  done
fi
if [[ -z "${WORKER}" || "${WORKER}" == "None" ]]; then
  echo "No free worker after 15 minutes. One that comes up later removes itself when idle." >&2
  exit 1
fi

OVERRIDES=$(python3 -c "import json, sys; env = [{'name': k, 'value': v} for k, v in
  [('SOURCES_URI', sys.argv[1]), ('LOAD_ID', sys.argv[2]), ('ONLY_SOURCES', sys.argv[3]), ('BATCH_GIB', sys.argv[4])] if v];
print(json.dumps({'containerOverrides': [{'name': 'reference-scanner', 'environment': env}]}))" \
  "${SOURCES_URI}" "${LOAD_ID}" "${ONLY}" "${BATCH_GIB}")
TASK_ARN=$("${AWS[@]}" ecs start-task --cluster "${CLUSTER}" --task-definition "${TASK_DEF}" --container-instances "${WORKER}" \
  --overrides "${OVERRIDES}" --started-by "reference-load-${LOAD_ID}" --query 'tasks[0].taskArn' --output text)
if [[ -z "${TASK_ARN}" || "${TASK_ARN}" == "None" ]]; then
  echo "The task did not start. The worker removes itself when idle." >&2
  exit 1
fi
TASK_ID="${TASK_ARN##*/}"
echo "Task ${TASK_ID} started. Logs: ${LOG_GROUP}, stream reference/reference-scanner/${TASK_ID}"

if [[ "${WAIT}" != "true" ]]; then
  echo "Not waiting. The worker switches itself off when the load ends."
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
echo "The worker switches itself off in a few minutes."
echo "Load summary: s3://${BUCKET}/loads/${LOAD_ID}/load-summary.json"
[[ "${EXIT_CODE}" =~ ^[0-9]+$ ]] && exit "${EXIT_CODE}" || exit 1

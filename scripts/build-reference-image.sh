#!/usr/bin/env bash
# Build and push the reference-file scan image in AWS CodeBuild (no local Docker needed).
#
#   scripts/build-reference-image.sh --profile <profile> [--stack-name cyber-scanner-dev-reference-ecs]
#
# Builds exactly the committed code: the source is `git archive HEAD`, and the
# image tag is the commit's short SHA. Refuses to run with uncommitted changes
# to the files the image contains. Prints the pushed image's digest.
set -euo pipefail

REGION="us-east-1"
PROFILE=""
STACK_NAME="cyber-scanner-dev-reference-ecs"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --region) REGION="$2"; shift 2 ;;
    --profile) PROFILE="$2"; shift 2 ;;
    --stack-name) STACK_NAME="$2"; shift 2 ;;
    -h|--help) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ -n "${PROFILE}" ]] || { echo "--profile is required" >&2; exit 2; }
AWS=(aws --region "${REGION}" --profile "${PROFILE}")

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${REPO_ROOT}"
if ! git diff --quiet HEAD -- docker/reference-linux.Dockerfile package_scanner scripts/run-reference-load.py \
     scripts/run-reference-ecs-task.sh scripts/scan-reference-files.py; then
  echo "Uncommitted changes to files in the image; commit them first so the tag matches the code." >&2
  exit 1
fi
TAG="$(git rev-parse --short=7 HEAD)"

output() {
  "${AWS[@]}" cloudformation describe-stacks --stack-name "${STACK_NAME}" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text
}
BUCKET="$(output DataBucketName)"
PROJECT="$(output ImageBuildProject)"
REPO_URI="$(output RepositoryUri)"
REPO_NAME="${REPO_URI#*/}"

if "${AWS[@]}" ecr describe-images --repository-name "${REPO_NAME}" --image-ids "imageTag=${TAG}" >/dev/null 2>&1; then
  echo "Image ${REPO_URI}:${TAG} already exists (tags are immutable); nothing to build."
  exit 0
fi

ZIP="$(mktemp -t reference-image-source).zip"
git archive --format=zip -o "${ZIP}" HEAD
"${AWS[@]}" s3 cp "${ZIP}" "s3://${BUCKET}/build/reference-image-source.zip" --only-show-errors
rm -f "${ZIP}"

BUILD_ID=$("${AWS[@]}" codebuild start-build --project-name "${PROJECT}" \
  --environment-variables-override "name=IMAGE_TAG,value=${TAG},type=PLAINTEXT" \
  --query build.id --output text)
echo "CodeBuild ${BUILD_ID} building ${REPO_URI}:${TAG}"

while true; do
  STATUS=$("${AWS[@]}" codebuild batch-get-builds --ids "${BUILD_ID}" --query 'builds[0].buildStatus' --output text)
  [[ "${STATUS}" != "IN_PROGRESS" ]] && break
  sleep 20
done
if [[ "${STATUS}" != "SUCCEEDED" ]]; then
  echo "Build ${STATUS}. Logs:" >&2
  "${AWS[@]}" codebuild batch-get-builds --ids "${BUILD_ID}" --query 'builds[0].logs.deepLink' --output text >&2
  exit 1
fi
DIGEST=$("${AWS[@]}" ecr describe-images --repository-name "${REPO_NAME}" --image-ids "imageTag=${TAG}" \
  --query 'imageDetails[0].imageDigest' --output text)
echo "Pushed ${REPO_URI}:${TAG} (${DIGEST})"
echo "If the stack's ImageTag is not ${TAG}, run deploy-reference-ecs-cfn.sh --image-tag ${TAG} to point the task at it."

#!/usr/bin/env bash
set -Eeuo pipefail

TARGET_PLATFORM="${1:?platform argument required}"
TS="${SCAN_TIMESTAMP:-$(date -u +%Y%m%dT%H%M%SZ)}"
RUN_ID="${SCAN_EXECUTION_ID:-manual}"
EVIDENCE_RUN_SEGMENT="${TS}/${RUN_ID}"
BASE_DIR="${SCAN_WORK_DIR:-/var/lib/package-scanner}"
RUN_DIR="${BASE_DIR}/scan-out/${TS}-${RUN_ID}"
ROOT_PREFIX="${BASE_DIR}/micromamba"
ENV_PREFIX="${ROOT_PREFIX}/envs/target"
CHECKPOINT_PREFIX="s3://${EPHEMERAL_BUCKET}/${EPHEMERAL_PREFIX}/checkpoints/python/${RUN_ID}/${TARGET_PLATFORM}"
CHECKPOINT_INTERVAL_SECONDS="${CHECKPOINT_INTERVAL_SECONDS:-900}"
SCRIPT_ROOT="${SCRIPT_ROOT:-/opt/package-scanner/scripts}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
MAMBA_BIN="${MAMBA_BIN:-/usr/local/bin/micromamba}"
PYTHON_CPU_ONLY="${PYTHON_CPU_ONLY:-true}"
CONDA_PACK_BIN="${CONDA_PACK_BIN:-conda-pack}"
PYTHON_RESTORE_ENV_CHECKPOINT="${PYTHON_RESTORE_ENV_CHECKPOINT:-false}"
PYTHON_CHECKPOINT_INCLUDE_PKGS="${PYTHON_CHECKPOINT_INCLUDE_PKGS:-false}"
PYTHON_CHECKPOINT_INCLUDE_ENV="${PYTHON_CHECKPOINT_INCLUDE_ENV:-false}"
INPUT_TYPE="${INPUT_TYPE:-environment-yaml}"
MATERIALIZE_AFTER_SCAN="${MATERIALIZE_AFTER_SCAN:-true}"
SCAN_ONLY="${SCAN_ONLY:-false}"
if [[ "${INPUT_TYPE}" == "requested-packages" ]]; then
  # Requested package manifests must be resolved and materialized before the
  # final pinned inventory and governance scan can be produced.
  MATERIALIZE_AFTER_SCAN="true"
  SCAN_ONLY="false"
fi
CONDA_SUBDIR=""

if [[ -z "${CONDA_OVERRIDE_GLIBC:-}" ]] && command -v getconf >/dev/null 2>&1; then
  glibc_version="$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}')"
  if [[ -n "${glibc_version}" ]]; then
    export CONDA_OVERRIDE_GLIBC="${glibc_version}"
  fi
fi

if [[ "${TARGET_PLATFORM}" == "linux-amd64" && -z "${CONDA_OVERRIDE_ARCHSPEC:-}" ]]; then
  export CONDA_OVERRIDE_ARCHSPEC="x86_64_v3"
fi

checkpoint_pid=""

write_state() {
  local phase="$1"
  cat > "${RUN_DIR}/stage-state.json" <<EOF
{"platform":"${TARGET_PLATFORM}","scan_execution_id":"${RUN_ID}","scan_timestamp":"${TS}","phase":"${phase}","checkpoint_prefix":"${CHECKPOINT_PREFIX#s3://}"}
EOF
  # Publish every transition, not only the restore/completion checkpoints.
  # The GUI reads this object while Step Functions is still waiting on the
  # ECS task, so leaving it local makes a running analysis look stuck at
  # restored.
  aws s3 cp "${RUN_DIR}/stage-state.json" "${CHECKPOINT_PREFIX}/latest/stage-state.json" >/dev/null || true
}

upload_if_exists() {
  local path="$1"
  local dest="$2"
  if [[ -f "${path}" ]]; then
    aws s3 cp "${path}" "${dest}" >/dev/null
  fi
  return 0
}

publish_package_validation_artifacts() {
  local stage="$1"
  local source_dir="${RUN_DIR}/package-validation-${stage}"
  local trace_prefix="s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/traceability/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}"
  local env_prefix="s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/env-artifacts/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}"
  local model_prefix="s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/model-results/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}"
  local requirements_prefix="s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/requirements/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}"
  upload_if_exists "${source_dir}/package-validation-summary.json" "${trace_prefix}/package-validation-${stage}-summary.json"
  upload_if_exists "${source_dir}/conda-dry-run.json" "${trace_prefix}/package-validation-${stage}-conda-dry-run.json"
  upload_if_exists "${source_dir}/resolved-packages.json" "${trace_prefix}/package-validation-${stage}-resolved-packages.json"
  upload_if_exists "${source_dir}/resolved-environment.yml" "${requirements_prefix}/package-validation-${stage}-resolved-environment.yml"
  upload_if_exists "${source_dir}/installed-packages.json" "${trace_prefix}/package-validation-${stage}-installed-packages.json"
  upload_if_exists "${source_dir}/installed-inventory-difference.json" "${trace_prefix}/package-validation-${stage}-inventory-difference.json"
  upload_if_exists "${source_dir}/conda-resolved.cdx.json" "${env_prefix}/package-validation-${stage}-conda-resolved.cdx.json"
  upload_if_exists "${source_dir}/installed-conda.cdx.json" "${env_prefix}/package-validation-${stage}-installed-conda.cdx.json"
  upload_if_exists "${source_dir}/conda-${CONDA_SUBDIR}.explicit.txt" "${requirements_prefix}/package-validation-${stage}-conda-${CONDA_SUBDIR}.explicit.txt"
  upload_if_exists "${source_dir}/osv-report.json" "${model_prefix}/package-validation-${stage}-osv-report.json"
  upload_if_exists "${source_dir}/trivy-sbom-report.json" "${model_prefix}/package-validation-${stage}-trivy-sbom-report.json"
  upload_if_exists "${source_dir}/installed-trivy-sbom-report.json" "${model_prefix}/package-validation-${stage}-trivy-sbom-report.json"
}

render_requirements_environment() {
  local requirements_path="$1"
  local environment_path="$2"
  "${PYTHON_BIN}" - "${requirements_path}" "${environment_path}" <<'PY'
from __future__ import annotations

import json
import sys
from pathlib import Path

requirements_path = Path(sys.argv[1])
environment_path = Path(sys.argv[2])
packages: list[str] = []
for raw in requirements_path.read_text(encoding="utf-8", errors="ignore").splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    packages.append(line)

payload = {
    "name": "target",
    "channels": ["conda-forge"],
    "dependencies": [
        # Keep the generated environment within the compatibility range of
        # the locked pip set: networkx 3.7 requires Python >=3.12 while
        # dynaconf 3.3.5 requires Python <3.15.
        "python=3.13",
        "pip",
        {
            "pip": packages,
        },
    ],
}
environment_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
PY
}

pack_python_env() {
  local output_file="$1"
  local checksum_file="$2"
  if [[ ! -d "${ENV_PREFIX}" ]]; then
    return 0
  fi
  "${CONDA_PACK_BIN}" \
    --prefix "${ENV_PREFIX}" \
    --output "${output_file}" \
    --format tar.gz \
    --ignore-missing-files \
    --force >/dev/null
  "${PYTHON_BIN}" - "${output_file}" "${checksum_file}" <<'PY'
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

archive = Path(sys.argv[1])
checksum_file = Path(sys.argv[2])
h = hashlib.sha256()
with archive.open("rb") as handle:
    for chunk in iter(lambda: handle.read(1024 * 1024), b""):
        h.update(chunk)
checksum_file.write_text(f"{h.hexdigest()}  {archive.name}\n", encoding="utf-8")
PY
}

restore_packed_python_env() {
  local archive_path="$1"
  rm -rf "${ENV_PREFIX}"
  mkdir -p "${ENV_PREFIX}"
  "${PYTHON_BIN}" "${SCRIPT_ROOT}/extract-archive.py" --archive "${archive_path}" --destination "${ENV_PREFIX}"
  if [[ -x "${ENV_PREFIX}/bin/conda-unpack" ]]; then
    "${ENV_PREFIX}/bin/conda-unpack" >/dev/null
  elif [[ -x "${ENV_PREFIX}/Scripts/conda-unpack.exe" ]]; then
    "${ENV_PREFIX}/Scripts/conda-unpack.exe" >/dev/null
  else
    echo "conda-unpack was not found in restored environment ${ENV_PREFIX}" >&2
    exit 2
  fi
}

publish_checkpoint() {
  local phase="${1:-materialize}"
  write_state "${phase}"
  if [[ "${PYTHON_CHECKPOINT_INCLUDE_PKGS}" == "true" && -d "${ROOT_PREFIX}/pkgs" ]]; then
    "${PYTHON_BIN}" "${SCRIPT_ROOT}/bundle-directory.py" \
      --source-dir "${ROOT_PREFIX}/pkgs" \
      --output-file "${RUN_DIR}/checkpoint-python-pkgs.tar.gz" \
      --checksum-file "${RUN_DIR}/checkpoint-python-pkgs.tar.gz.sha256"
    aws s3 cp "${RUN_DIR}/checkpoint-python-pkgs.tar.gz" "${CHECKPOINT_PREFIX}/latest/python-pkgs.tar.gz" >/dev/null
    aws s3 cp "${RUN_DIR}/checkpoint-python-pkgs.tar.gz.sha256" "${CHECKPOINT_PREFIX}/latest/python-pkgs.tar.gz.sha256" >/dev/null
    rm -f "${RUN_DIR}/checkpoint-python-pkgs.tar.gz" "${RUN_DIR}/checkpoint-python-pkgs.tar.gz.sha256"
  fi
  if [[ "${PYTHON_CHECKPOINT_INCLUDE_ENV}" == "true" && -d "${ENV_PREFIX}" ]]; then
    pack_python_env "${RUN_DIR}/checkpoint-python-env.tar.gz" "${RUN_DIR}/checkpoint-python-env.tar.gz.sha256"
    aws s3 cp "${RUN_DIR}/checkpoint-python-env.tar.gz" "${CHECKPOINT_PREFIX}/latest/python-env.tar.gz" >/dev/null
    aws s3 cp "${RUN_DIR}/checkpoint-python-env.tar.gz.sha256" "${CHECKPOINT_PREFIX}/latest/python-env.tar.gz.sha256" >/dev/null
    rm -f "${RUN_DIR}/checkpoint-python-env.tar.gz" "${RUN_DIR}/checkpoint-python-env.tar.gz.sha256"
  fi
  aws s3 cp "${RUN_DIR}/stage-state.json" "${CHECKPOINT_PREFIX}/latest/stage-state.json" >/dev/null
}

stop_checkpoint_loop() {
  if [[ -n "${checkpoint_pid}" ]]; then
    kill "${checkpoint_pid}" >/dev/null 2>&1 || true
    wait "${checkpoint_pid}" 2>/dev/null || true
    checkpoint_pid=""
  fi
}

start_checkpoint_loop() {
  (
    while true; do
      sleep "${CHECKPOINT_INTERVAL_SECONDS}"
      publish_checkpoint "materialize"
    done
  ) &
  checkpoint_pid="$!"
}

publish_failure_diagnostics() {
  local failure_status=$?
  # Diagnostic failures must neither recurse nor resume the failed scan.
  trap - ERR
  set +e
  stop_checkpoint_loop
  write_state "failed"
  upload_if_exists "${RUN_DIR}/restore.log" "${CHECKPOINT_PREFIX}/failures/restore.log"
  publish_package_validation_artifacts plan || true
  publish_package_validation_artifacts installed || true
  upload_if_exists "${RUN_DIR}/stage-state.json" "${CHECKPOINT_PREFIX}/failures/stage-state.json"
  publish_checkpoint "failed"
  exit "${failure_status}"
}
trap publish_failure_diagnostics ERR

mkdir -p "${RUN_DIR}" "${ROOT_PREFIX}" /tmp/scan-input
input_basename="$(basename "${INPUT_OBJECT_KEY}")"
aws s3 cp "s3://${INPUT_BUCKET}/${INPUT_OBJECT_KEY}" "/tmp/scan-input/${input_basename}" >/dev/null

# Prebuilt images (image-conda-pins): the requester built the images; we check
# the conda packages that ship in them against their digest-pinned source
# images. Nothing is solved, materialized or packed. Evidence goes under the
# "images" ecosystem so it never replaces a Python run's records.
if [[ "${INPUT_TYPE}" == "image-conda-pins" ]]; then
  write_state "image-scan"
  IMAGE_OUT="${RUN_DIR}/image-scan"
  export TMPDIR="${RUN_DIR}/tmp"
  mkdir -p "${TMPDIR}"
  IMAGE_SCAN_EXIT=0
  "${PYTHON_BIN}" "${SCRIPT_ROOT}/scan-image-conda-request.py" \
    --request "/tmp/scan-input/${input_basename}" \
    --out "${IMAGE_OUT}" \
    --remediate-medium "${REMEDIATE_MEDIUM:-true}" \
    --fail-on-medium "${FAIL_ON_MEDIUM:-false}" || IMAGE_SCAN_EXIT=$?
  write_state "publish"
  IMG_EVIDENCE="s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}"
  IMG_SEGMENT="${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}"
  aws s3 cp "/tmp/scan-input/${input_basename}" "${IMG_EVIDENCE}/requirements/images/${IMG_SEGMENT}/${input_basename}" >/dev/null
  upload_if_exists "${IMAGE_OUT}/request-error.txt" "${IMG_EVIDENCE}/traceability/images/${IMG_SEGMENT}/request-error.txt"
  for pair in "request:requirements" "sbom:env-artifacts" "grype:model-results" "logs:model-results" "governance:governance"; do
    src="${pair%%:*}"; area="${pair##*:}"
    if [[ -d "${IMAGE_OUT}/${src}" ]]; then
      dest="${IMG_EVIDENCE}/${area}/images/${IMG_SEGMENT}"
      [[ "${src}" == "governance" ]] || dest="${dest}/${src}"
      aws s3 cp "${IMAGE_OUT}/${src}/" "${dest}/" --recursive >/dev/null
    fi
  done
  upload_if_exists "${IMAGE_OUT}/governance-summary.json" "${IMG_EVIDENCE}/traceability/images/${IMG_SEGMENT}/governance-summary.json"
  printf '{"platform":"%s","timestamp_utc":"%s","scan_execution_id":"%s","input_type":"%s","input_object":"s3://%s/%s","exit_code":%d}\n' \
    "${TARGET_PLATFORM}" "${TS}" "${RUN_ID}" "${INPUT_TYPE}" "${INPUT_BUCKET}" "${INPUT_OBJECT_KEY}" "${IMAGE_SCAN_EXIT}" > "${RUN_DIR}/run-metadata.json"
  aws s3 cp "${RUN_DIR}/run-metadata.json" "${IMG_EVIDENCE}/traceability/images/${IMG_SEGMENT}/run-metadata.json" >/dev/null
  write_state "completed"
  aws s3 cp "${RUN_DIR}/stage-state.json" "${CHECKPOINT_PREFIX}/latest/stage-state.json" >/dev/null
  if [[ "${IMAGE_SCAN_EXIT}" -ne 0 ]]; then
    echo "Image conda scan finished with exit ${IMAGE_SCAN_EXIT} (2 invalid request, 3 governance gate, 5 incomplete coverage, 6 tool failure)" >&2
  fi
  exit "${IMAGE_SCAN_EXIT}"
fi

REQUIREMENTS_ONLY_SCAN="false"
if [[ "${INPUT_TYPE}" == "requirements-lock" || "${INPUT_TYPE}" == "requested-packages" ]]; then
  REQUIREMENTS_ONLY_SCAN="true"
  cp "/tmp/scan-input/${input_basename}" "${RUN_DIR}/requirements.lock.txt"
  if [[ "${INPUT_TYPE}" == "requirements-lock" ]]; then
    # A lock is scanned as supplied. Refuse one with unpinned lines rather than
    # silently resolving them to latest and approving a different environment.
    "${PYTHON_BIN}" "${SCRIPT_ROOT}/check-requirements-pinned.py" "${RUN_DIR}/requirements.lock.txt"
  fi
  render_requirements_environment "${RUN_DIR}/requirements.lock.txt" "${RUN_DIR}/environment.yml"
else
  cp "/tmp/scan-input/${input_basename}" "${RUN_DIR}/environment.yml"
fi

# Our own builds of packages whose upstream fix is merged but not yet
# released (patched-packages/ in the repository). An environment opts in by
# listing the channel below; it is fetched from the input bucket and checked
# against its own SHA256SUMS before anything is solved.
PATCHED_CHANNEL_DIR="/tmp/natgo-conda-channel"
if grep -q "file://${PATCHED_CHANNEL_DIR}" "${RUN_DIR}/environment.yml"; then
  rm -rf "${PATCHED_CHANNEL_DIR}"
  aws s3 sync --only-show-errors "s3://${INPUT_BUCKET}/channels/python/patched/" "${PATCHED_CHANNEL_DIR}/"
  (cd "${PATCHED_CHANNEL_DIR}" && sha256sum -c SHA256SUMS) > "${RUN_DIR}/patched-channel-check.txt"
  cp "${PATCHED_CHANNEL_DIR}/SHA256SUMS" "${RUN_DIR}/patched-channel-SHA256SUMS.txt"
fi

# GPU builds opt in by pinning cuda-version in the environment file (for
# example `- cuda-version==12.9`). The CUDA packages are then kept instead of
# being stripped below, and the solver is told that version is available,
# because the scan worker itself has no GPU.
GPU_CUDA_VERSION="$(sed -nE 's/^[[:space:]]*-[[:space:]]*cuda-version[[:space:]]*==?[[:space:]]*([0-9]+\.[0-9]+).*$/\1/p' "${RUN_DIR}/environment.yml" | head -n 1)"
if [[ -n "${GPU_CUDA_VERSION}" ]]; then
  PYTHON_CPU_ONLY="false"
  export CONDA_OVERRIDE_CUDA="${GPU_CUDA_VERSION}"
  echo "GPU build: cuda-version ${GPU_CUDA_VERSION} is pinned, so CUDA packages are kept (CONDA_OVERRIDE_CUDA=${GPU_CUDA_VERSION})" | tee "${RUN_DIR}/gpu-build.txt"
fi

if [[ "${REQUIREMENTS_ONLY_SCAN}" != "true" && "${PYTHON_CPU_ONLY}" == "true" ]]; then
  cp "${RUN_DIR}/environment.yml" "${RUN_DIR}/environment.original.yml"
  "${PYTHON_BIN}" - "${RUN_DIR}/environment.yml" <<'PY'
from __future__ import annotations

import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
lines = path.read_text(encoding="utf-8").splitlines()

gpu_package_prefixes = (
    "cuda",
    "cudnn",
    "cudatoolkit",
    "cupy",
    "libcublas",
    "libcufft",
    "libcurand",
    "libcusolver",
    "libcusparse",
    "libnpp",
    "libnvjitlink",
    "libnvjpeg",
    "nccl",
    "nvidia-",
    "pytorch-cuda",
)
tensorflow_packages = {
    "tensorflow",
    "tensorflow-base",
    "tensorflow-estimator",
    "tensorflow-gpu",
}
dependency_re = re.compile(r"^(?P<indent>\s*)-\s+(?P<spec>[^#\s][^#]*?)(?P<comment>\s+#.*)?$")


def package_name(spec: str) -> str:
    return re.split(r"[=<>!~\s]", spec.strip(), maxsplit=1)[0].lower()


def canonical_package_name(name: str) -> str:
    return name.strip().lower().replace("_", "-").replace(".", "-")


def cpu_tensorflow_spec(spec: str) -> str:
    parts = spec.strip().split("=")
    if len(parts) >= 2:
        return f"{parts[0]}={parts[1]}"
    return spec.strip().replace("tensorflow-gpu", "tensorflow")


sanitized: list[str] = []
removed: list[str] = []
rewritten: list[str] = []
conda_package_names: set[str] = set()
in_pip_section = False
pip_indent: int | None = None

for line in lines:
    match = dependency_re.match(line)
    if not match:
        continue
    indent = match.group("indent")
    spec = match.group("spec").strip()
    if spec == "pip:":
        in_pip_section = True
        pip_indent = len(indent)
        continue
    if in_pip_section and pip_indent is not None and len(indent) > pip_indent:
        continue
    in_pip_section = False
    name = package_name(spec)
    if name and name != "pip":
        conda_package_names.add(canonical_package_name(name))

in_pip_section = False
pip_indent = None

for line in lines:
    match = dependency_re.match(line)
    if not match:
        sanitized.append(line)
        continue

    indent = match.group("indent")
    spec = match.group("spec").strip()
    comment = match.group("comment") or ""
    name = package_name(spec)
    canonical_name = canonical_package_name(name)

    if spec == "pip:":
        in_pip_section = True
        pip_indent = len(indent)
        sanitized.append(line)
        continue

    in_nested_pip_dependency = in_pip_section and pip_indent is not None and len(indent) > pip_indent
    if not in_nested_pip_dependency:
        in_pip_section = False

    if in_nested_pip_dependency and canonical_name in conda_package_names:
        removed.append(f"{spec} (pip duplicate of conda package)")
        continue

    if name.startswith(gpu_package_prefixes):
        removed.append(spec)
        continue

    if name in tensorflow_packages and "cuda" in spec.lower():
        replacement = cpu_tensorflow_spec(spec)
        rewritten.append(f"{spec} -> {replacement}")
        sanitized.append(f"{indent}- {replacement}{comment}")
        continue

    sanitized.append(line)

path.write_text("\n".join(sanitized) + "\n", encoding="utf-8")
if removed or rewritten:
    log_path = path.with_name("environment.cpu-normalization.log")
    with log_path.open("w", encoding="utf-8") as handle:
        if removed:
            handle.write("Removed GPU-only dependencies:\n")
            for item in removed:
                handle.write(f"- {item}\n")
        if rewritten:
            handle.write("Rewritten GPU-pinned dependencies:\n")
            for item in rewritten:
                handle.write(f"- {item}\n")
PY
fi

case "${TARGET_PLATFORM}" in
  linux-amd64) CONDA_SUBDIR="linux-64" ;;
  linux-arm64) CONDA_SUBDIR="linux-aarch64" ;;
  *) echo "Conda package validation is unsupported for target platform: ${TARGET_PLATFORM}" >&2; exit 2 ;;
esac

# Package-validation gate before package archives are downloaded. This is deliberately skipped
# only for an analysis-only pip requirements scan, which has no Conda plan.
if [[ "${REQUIREMENTS_ONLY_SCAN}" != "true" || "${MATERIALIZE_AFTER_SCAN}" == "true" ]]; then
  write_state "package-validation"
  "${PYTHON_BIN}" "${SCRIPT_ROOT}/preflight-conda-environment.py" \
    --environment-file "${RUN_DIR}/environment.yml" \
    --out-dir "${RUN_DIR}/package-validation-plan" \
    --conda-bin "${MAMBA_BIN}" \
    --trivy-bin trivy \
    --platform "${CONDA_SUBDIR}"
  publish_package_validation_artifacts plan
  # The resolved lock is generated in the validation workspace. Keep a
  # canonical copy at the run root so the final evidence publisher and GUI
  # expose the same opt-in artifact for both build and scan-only runs.
  if [[ -f "${RUN_DIR}/package-validation-plan/resolved-environment.yml" ]]; then
    cp "${RUN_DIR}/package-validation-plan/resolved-environment.yml" "${RUN_DIR}/resolved-environment.yml"
  fi
fi

if [[ "${SCAN_ONLY}" == "true" || "${MATERIALIZE_AFTER_SCAN}" != "true" || ( "${REQUIREMENTS_ONLY_SCAN}" == "true" && "${MATERIALIZE_AFTER_SCAN}" != "true" ) ]]; then
  printf '[]\n' > "${RUN_DIR}/conda-list.json"
  : > "${RUN_DIR}/restore.log"
  if [[ "${SCAN_ONLY}" == "true" ]]; then
    "${PYTHON_BIN}" - "${RUN_DIR}/package-validation-plan/resolved-packages.json" "${RUN_DIR}/conda-list.json" "${RUN_DIR}/environment.yml" "${RUN_DIR}/requirements.lock.txt" <<'PY'
import json
import sys
from pathlib import Path
import yaml

resolved = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
Path(sys.argv[2]).write_text(json.dumps(resolved.get("packages", []), indent=2) + "\n", encoding="utf-8")
source = yaml.safe_load(Path(sys.argv[3]).read_text(encoding="utf-8")) or {}
pip = []
for item in source.get("dependencies", []) or []:
    if isinstance(item, dict) and "pip" in item:
        pip.extend(str(value) for value in item.get("pip", []) or [])
Path(sys.argv[4]).write_text("\n".join(pip) + ("\n" if pip else ""), encoding="utf-8")
PY
  fi
  PYTHON_VERSION="$("${PYTHON_BIN}" - <<'PY'
import sys
print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")
PY
)"
else
  "${PYTHON_BIN}" "${SCRIPT_ROOT}/plan-python-environment-install.py" \
    --environment-file "${RUN_DIR}/environment.yml" \
    --run-dir "${RUN_DIR}"

  for planned_file in \
    "${RUN_DIR}/environment.conda-core.yml" \
    "${RUN_DIR}/environment.conda-native.yml" \
    "${RUN_DIR}/environment.conda-python.yml" \
    "${RUN_DIR}/environment.pip.requirements.txt" \
    "${RUN_DIR}/environment.install-plan.json"
  do
    if [[ ! -f "${planned_file}" ]]; then
      echo "planner-error: missing staged install artifact ${planned_file}" >&2
      exit 2
    fi
  done

  EXACT_CONDA_LOCK="${RUN_DIR}/package-validation-plan/conda-${CONDA_SUBDIR}.explicit.txt"
  if [[ ! -s "${EXACT_CONDA_LOCK}" ]]; then
    echo "package-validation-error: missing exact Conda lock ${EXACT_CONDA_LOCK}" >&2
    exit 2
  fi

  if aws s3 ls "${CHECKPOINT_PREFIX}/latest/python-pkgs.tar.gz" >/dev/null 2>&1; then
    aws s3 cp "${CHECKPOINT_PREFIX}/latest/python-pkgs.tar.gz" "${RUN_DIR}/checkpoint-python-pkgs.tar.gz" >/dev/null
    mkdir -p "${ROOT_PREFIX}/pkgs"
    "${PYTHON_BIN}" "${SCRIPT_ROOT}/extract-archive.py" --archive "${RUN_DIR}/checkpoint-python-pkgs.tar.gz" --destination "${ROOT_PREFIX}/pkgs"
    rm -f "${RUN_DIR}/checkpoint-python-pkgs.tar.gz"
  fi
  # Do not restore a prior target prefix here. The exact package-validation
  # lock is the source of truth, so reusing an environment would allow old or
  # newer transitive packages to survive into the delivered artifact.

  write_state "materialize"
  start_checkpoint_loop

  # Install the exact artifacts selected by package validation. The previous
  # implementation performed three independent solves (core/native/python),
  # which could select a different transitive graph before validation.
  if [[ -d "${ENV_PREFIX}" ]]; then
    "${MAMBA_BIN}" env remove -r "${ROOT_PREFIX}" -n target -y > "${RUN_DIR}/restore.log" 2>&1
  fi
  "${MAMBA_BIN}" create -r "${ROOT_PREFIX}" -y -n target -f "${EXACT_CONDA_LOCK}" >> "${RUN_DIR}/restore.log" 2>&1

  if [[ -s "${RUN_DIR}/environment.pip.requirements.txt" ]]; then
    "${MAMBA_BIN}" run -r "${ROOT_PREFIX}" -n target python -m pip install --no-cache-dir --no-input -r "${RUN_DIR}/environment.pip.requirements.txt" >> "${RUN_DIR}/restore.log" 2>&1
  fi

  stop_checkpoint_loop
  publish_checkpoint "restored"

  PYTHON_VERSION="$("${MAMBA_BIN}" run -r "${ROOT_PREFIX}" -n target python - <<'PY'
import sys
print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")
PY
)"

  "${MAMBA_BIN}" run -r "${ROOT_PREFIX}" -n target python -m pip list --format=freeze > "${RUN_DIR}/requirements.lock.txt"
  "${MAMBA_BIN}" list -r "${ROOT_PREFIX}" -n target --json > "${RUN_DIR}/conda-list.json"
  printf '%s\n' "${ENV_PREFIX}" > "${RUN_DIR}/env-prefix.txt"

  # Verify that the built prefix exactly matches a fresh target solve, and
  # scan the installed Conda inventory before it can be delivered.
  write_state "package-validation"
  "${PYTHON_BIN}" "${SCRIPT_ROOT}/preflight-conda-environment.py" \
    --environment-file "${RUN_DIR}/environment.yml" \
    --out-dir "${RUN_DIR}/package-validation-installed" \
    --conda-bin "${MAMBA_BIN}" \
    --trivy-bin trivy \
    --platform "${CONDA_SUBDIR}" \
    --installed-prefix "${ENV_PREFIX}"
  publish_package_validation_artifacts installed
fi
"${PYTHON_BIN}" "${SCRIPT_ROOT}/generate-python-materialization-summary.py" \
  --run-dir "${RUN_DIR}" \
  --platform "${TARGET_PLATFORM}" \
  --python-version "${PYTHON_VERSION}" \
  --root-prefix "${ROOT_PREFIX}" \
  --env-prefix "${ENV_PREFIX}" \
  --input-type "${INPUT_TYPE}"
MATERIALIZATION_VALIDATION_EXIT=0
if [[ "${MATERIALIZE_AFTER_SCAN}" == "true" ]]; then
  "${PYTHON_BIN}" - "${RUN_DIR}/materialization-summary.json" <<'PY' || MATERIALIZATION_VALIDATION_EXIT=$?
from __future__ import annotations

import json
import sys
from pathlib import Path

summary = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
missing_conda = summary.get("missing_requested_conda_packages") or []
missing_pip = summary.get("missing_requested_pip_packages") or []
if missing_conda or missing_pip:
    lines = []
    if missing_conda:
        lines.append("Missing requested conda packages:")
        lines.extend(f"- {item}" for item in missing_conda)
    if missing_pip:
        lines.append("Missing requested pip packages:")
        lines.extend(f"- {item}" for item in missing_pip)
    Path(sys.argv[1]).with_name("materialization-validation-error.txt").write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )
    raise SystemExit(4)
PY
fi

write_state "analysis"
"${PYTHON_BIN}" -m cyclonedx_py requirements "${RUN_DIR}/requirements.lock.txt" -o "${RUN_DIR}/python-packages.cdx.json" || true
trivy sbom --format json --output "${RUN_DIR}/trivy-sbom-report.json" "${RUN_DIR}/python-packages.cdx.json" || true
# Grype covers the native conda packages that Trivy and OSV cannot match
# (openssl, expat, sqlite ...). It needs the built environment, so it runs only
# when one was materialized; a failure is reported, never silently skipped.
GRYPE_EXIT=0
if [[ "${MATERIALIZE_AFTER_SCAN}" == "true" && -d "${ENV_PREFIX}" ]]; then
  "${PYTHON_BIN}" "${SCRIPT_ROOT}/scan-conda-grype.py" \
    --env-prefix "${ENV_PREFIX}" \
    --conda-subdir "${CONDA_SUBDIR}" \
    --out "${RUN_DIR}/grype-report.json" \
    --sbom-out "${RUN_DIR}/grype-sbom.syft.json" > "${RUN_DIR}/grype.log" 2>&1 || GRYPE_EXIT=$?
  cat "${RUN_DIR}/grype.log"
  if [[ "${GRYPE_EXIT}" -ne 0 ]]; then
    echo "Grype scan failed with exit ${GRYPE_EXIT}; conda packages were not vulnerability-checked" >&2
  fi
else
  echo "Grype not run: no materialized environment (scan-only input). Conda packages were not vulnerability-checked." > "${RUN_DIR}/grype.log"
fi
printf '[]\n' > "${RUN_DIR}/safety-report.json"
if [[ -n "${SAFETY_API_KEY:-}" ]]; then
  safety --key "${SAFETY_API_KEY}" scan --file "${RUN_DIR}/requirements.lock.txt" --output json > "${RUN_DIR}/safety-report.json" || true
fi
GOVERNANCE_EXIT=0
write_state "governance"
"${PYTHON_BIN}" "${SCRIPT_ROOT}/generate-governance-artifacts.py" \
  --run-dir "${RUN_DIR}" \
  --platform "${TARGET_PLATFORM}" \
  --remediate-medium "${REMEDIATE_MEDIUM:-true}" \
  --fail-on-medium "${FAIL_ON_MEDIUM:-false}" || GOVERNANCE_EXIT=$?

write_state "publish"
if [[ -d "${ROOT_PREFIX}/pkgs" ]]; then
  "${PYTHON_BIN}" "${SCRIPT_ROOT}/bundle-directory.py" \
    --source-dir "${ROOT_PREFIX}/pkgs" \
    --output-file "${RUN_DIR}/python-pkgs-${TARGET_PLATFORM}-${TS}.tar.gz" \
    --checksum-file "${RUN_DIR}/python-pkgs-${TARGET_PLATFORM}-${TS}.tar.gz.sha256"
fi
if [[ "${MATERIALIZE_AFTER_SCAN}" == "true" ]]; then
  pack_python_env "${RUN_DIR}/python-env-${TARGET_PLATFORM}-${TS}.tar.gz" "${RUN_DIR}/python-env-${TARGET_PLATFORM}-${TS}.tar.gz.sha256"
fi
environment_artifacts=(
  requirements.lock.txt
  python-packages.cdx.json
  materialization-summary.json
)
if [[ -f "${RUN_DIR}/environment.yml" ]]; then
  environment_artifacts=(environment.yml "${environment_artifacts[@]}")
fi
if [[ -f "${RUN_DIR}/conda-list.json" ]]; then
  environment_artifacts+=(conda-list.json)
fi
for optional_artifact in environment.original.yml environment.cpu-normalization.log; do
  if [[ -f "${RUN_DIR}/${optional_artifact}" ]]; then
    environment_artifacts+=("${optional_artifact}")
  fi
done
tar -czf "${RUN_DIR}/environment-artifacts.tar.gz" -C "${RUN_DIR}" "${environment_artifacts[@]}"

aws s3 cp "${RUN_DIR}/" "s3://${EPHEMERAL_BUCKET}/${EPHEMERAL_PREFIX}/${TARGET_PLATFORM}/${TS}/" --recursive >/dev/null
upload_if_exists "${RUN_DIR}/environment.yml" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/requirements/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/environment.yml"
upload_if_exists "${RUN_DIR}/resolved-environment.yml" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/requirements/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/resolved-environment.yml"
upload_if_exists "${RUN_DIR}/environment.original.yml" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/requirements/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/environment.original.yml"
upload_if_exists "${RUN_DIR}/environment.cpu-normalization.log" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/requirements/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/environment.cpu-normalization.log"
upload_if_exists "${RUN_DIR}/patched-channel-SHA256SUMS.txt" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/requirements/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/patched-channel-SHA256SUMS.txt"
upload_if_exists "${RUN_DIR}/patched-channel-check.txt" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/requirements/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/patched-channel-check.txt"
upload_if_exists "${RUN_DIR}/gpu-build.txt" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/requirements/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/gpu-build.txt"
upload_if_exists "${RUN_DIR}/requirements.lock.txt" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/requirements/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/requirements.lock.txt"
upload_if_exists "${RUN_DIR}/approval-candidate-packages.csv" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/requirements/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/approval-candidate-packages.csv"
upload_if_exists "${RUN_DIR}/python-packages.cdx.json" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/env-artifacts/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/python-packages.cdx.json"
upload_if_exists "${RUN_DIR}/conda-list.json" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/env-artifacts/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/conda-list.json"
upload_if_exists "${RUN_DIR}/environment-artifacts.tar.gz" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/env-artifacts/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/environment-artifacts.tar.gz"
upload_if_exists "${RUN_DIR}/restore.log" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/env-artifacts/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/restore.log"
upload_if_exists "${RUN_DIR}/materialization-summary.json" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/traceability/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/materialization-summary.json"
upload_if_exists "${RUN_DIR}/materialization-validation-error.txt" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/traceability/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/materialization-validation-error.txt"
upload_if_exists "${RUN_DIR}/trivy-sbom-report.json" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/model-results/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/trivy-sbom-report.json"
upload_if_exists "${RUN_DIR}/safety-report.json" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/model-results/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/safety-report.json"
upload_if_exists "${RUN_DIR}/grype-report.json" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/model-results/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/grype-report.json"
upload_if_exists "${RUN_DIR}/grype-report.json.coverage.json" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/model-results/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/grype-coverage.json"
upload_if_exists "${RUN_DIR}/grype.log" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/model-results/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/grype.log"
upload_if_exists "${RUN_DIR}/grype-sbom.syft.json" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/env-artifacts/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/grype-sbom.syft.json"
upload_if_exists "${RUN_DIR}/vulnerability-findings.csv" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/governance/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/vulnerability-findings.csv"
upload_if_exists "${RUN_DIR}/remediation-required.csv" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/governance/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/remediation-required.csv"
upload_if_exists "${RUN_DIR}/remediation-exceptions.csv" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/governance/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/remediation-exceptions.csv"
upload_if_exists "${RUN_DIR}/not-applicable-findings.csv" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/governance/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/not-applicable-findings.csv"
upload_if_exists "${RUN_DIR}/remediation-spreadsheet.csv" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/governance/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/remediation-spreadsheet.csv"
upload_if_exists "${RUN_DIR}/governance-summary.json" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/traceability/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/governance-summary.json"
upload_if_exists "${RUN_DIR}/python-pkgs-${TARGET_PLATFORM}-${TS}.tar.gz" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/packages/offline/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/python-pkgs-${TARGET_PLATFORM}-${TS}.tar.gz"
upload_if_exists "${RUN_DIR}/python-pkgs-${TARGET_PLATFORM}-${TS}.tar.gz.sha256" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/packages/offline/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/python-pkgs-${TARGET_PLATFORM}-${TS}.tar.gz.sha256"
upload_if_exists "${RUN_DIR}/python-env-${TARGET_PLATFORM}-${TS}.tar.gz" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/env-artifacts/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/python-env-${TARGET_PLATFORM}-${TS}.tar.gz"
upload_if_exists "${RUN_DIR}/python-env-${TARGET_PLATFORM}-${TS}.tar.gz.sha256" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/env-artifacts/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/python-env-${TARGET_PLATFORM}-${TS}.tar.gz.sha256"
resolved_versions_enabled="false"
if [[ -f "${RUN_DIR}/resolved-environment.yml" ]]; then resolved_versions_enabled="true"; fi
printf '{"platform":"%s","timestamp_utc":"%s","scan_execution_id":"%s","python_version":"%s","input_type":"%s","materialize_after_scan":"%s","allow_resolved_versions":"%s","ephemeral_prefix":"%s/%s/%s","offline_bundle_prefix":"%s/packages/offline/python/%s/%s","cleanup":"requested"}' "${TARGET_PLATFORM}" "${TS}" "${RUN_ID}" "${PYTHON_VERSION}" "${INPUT_TYPE}" "${MATERIALIZE_AFTER_SCAN}" "${resolved_versions_enabled}" "${EPHEMERAL_PREFIX}" "${TARGET_PLATFORM}" "${TS}" "${EVIDENCE_PREFIX}" "${TARGET_PLATFORM}" "${EVIDENCE_RUN_SEGMENT}" > "${RUN_DIR}/run-metadata.json"
aws s3 cp "${RUN_DIR}/run-metadata.json" "s3://${EVIDENCE_BUCKET}/${EVIDENCE_PREFIX}/traceability/python/${TARGET_PLATFORM}/${EVIDENCE_RUN_SEGMENT}/run-metadata.json" >/dev/null
write_state "completed"
aws s3 cp "${RUN_DIR}/stage-state.json" "${CHECKPOINT_PREFIX}/latest/stage-state.json" >/dev/null

if [[ "${GOVERNANCE_EXIT}" -ne 0 ]]; then
  echo "Governance gate failed with exit ${GOVERNANCE_EXIT}" >&2
  exit "${GOVERNANCE_EXIT}"
fi
if [[ "${GRYPE_EXIT}" -ne 0 ]]; then
  echo "Grype scan failed with exit ${GRYPE_EXIT}; the evidence lacks conda coverage" >&2
  exit 6
fi
if [[ "${MATERIALIZATION_VALIDATION_EXIT}" -ne 0 ]]; then
  echo "Materialization validation failed with exit ${MATERIALIZATION_VALIDATION_EXIT}" >&2
  exit "${MATERIALIZATION_VALIDATION_EXIT}"
fi

exit 0

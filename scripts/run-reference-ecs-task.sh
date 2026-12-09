#!/usr/bin/env bash
# Entry point of the reference-file scan task.
#
# Environment (set by the task definition or start-reference-load.sh):
#   SOURCES_URI     approved source list (s3:// or path)          required
#   LOAD_ID         name of this load, e.g. 2026-12                required
#   DATA_URI        s3://<reference-data-bucket>                   required
#   EVIDENCE_URI    s3://<evidence-bucket>/evidence/reference      required
#   ONLY_SOURCES    comma-separated source ids (default: all)
#   BATCH_GIB       scan and publish after this many GiB (default 200)
#   WORK_DIR        scratch on the data volume (default /data/work)
#
# Exit status is the loader's: 0 PASS, 3 REVIEW, 4 FAIL, 5 some downloads
# failed, 2 usage; 6 if the malware signatures could not be refreshed.
set -euo pipefail

: "${SOURCES_URI:?SOURCES_URI is required}"
: "${LOAD_ID:?LOAD_ID is required}"
: "${DATA_URI:?DATA_URI is required}"
: "${EVIDENCE_URI:?EVIDENCE_URI is required}"
WORK_DIR="${WORK_DIR:-/data/work/${LOAD_ID}}"
BATCH_GIB="${BATCH_GIB:-200}"

echo "reference load ${LOAD_ID}: sources ${SOURCES_URI}"
df -h /data 2>/dev/null | tail -1 || true

# Fresh signatures every run; a scan against stale signatures is not evidence.
if ! freshclam --stdout --no-warnings; then
  echo "reference-load-error: freshclam could not update ClamAV signatures" >&2
  exit 6
fi
clamscan --version

mkdir -p "${WORK_DIR}"
ARGS=(--sources "${SOURCES_URI}" --load-id "${LOAD_ID}" --data "${DATA_URI}" --evidence "${EVIDENCE_URI}"
      --work "${WORK_DIR}" --batch-gib "${BATCH_GIB}")
if [[ -n "${ONLY_SOURCES:-}" ]]; then
  ARGS+=(--only "${ONLY_SOURCES}")
fi

set +e
python3 /opt/package-scanner/scripts/run-reference-load.py "${ARGS[@]}"
STATUS=$?
set -e
rm -rf "${WORK_DIR}"
echo "reference load ${LOAD_ID} finished with exit ${STATUS}"
exit "${STATUS}"

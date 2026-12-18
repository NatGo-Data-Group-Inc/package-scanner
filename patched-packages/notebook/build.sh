#!/bin/bash
# Rebuild Notebook's browser code with fixed JavaScript dependencies, then
# install as the conda-forge recipe does. yarn.lock here is the reviewed lock.
set -euxo pipefail
export YARN_ENABLE_TELEMETRY=0 HOME="$SRC_DIR/.home"; mkdir -p "$HOME"
"$PYTHON" "$RECIPE_DIR/../apply-resolutions.py" package.json "$RECIPE_DIR/resolutions.json"
if [[ -f "$RECIPE_DIR/yarn.lock" ]]; then
  cp "$RECIPE_DIR/yarn.lock" yarn.lock
  jlpm install --immutable
else
  jlpm install --no-immutable
fi
mkdir -p "$RECIPE_DIR/../locks" && cp yarn.lock "$RECIPE_DIR/../locks/notebook.yarn.lock"
jlpm run build:prod:release
"$PYTHON" -m pip install . --no-deps -vv --no-build-isolation --disable-pip-version-check --check-build-dependencies

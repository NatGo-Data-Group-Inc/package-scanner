#!/bin/bash
# Rebuild JupyterLab's browser code with fixed JavaScript dependencies, then
# install as the conda-forge recipe does. yarn.lock here is the reviewed lock.
set -euxo pipefail
export YARN_ENABLE_TELEMETRY=0 HOME="$SRC_DIR/.home"; mkdir -p "$HOME"
"$PYTHON" "$RECIPE_DIR/../apply-resolutions.py" jupyterlab/staging/package.json "$RECIPE_DIR/resolutions.json"
pushd jupyterlab/staging
if [[ -f "$RECIPE_DIR/yarn.lock" ]]; then
  cp "$RECIPE_DIR/yarn.lock" yarn.lock
  jlpm install --immutable
else
  jlpm install --no-immutable
fi
mkdir -p "$RECIPE_DIR/../locks" && cp yarn.lock "$RECIPE_DIR/../locks/jupyterlab.yarn.lock"
rm -rf ../static
jlpm run build:prod:release
rm -rf node_modules build .yarn
popd
test -f jupyterlab/static/index.html
test -f jupyterlab/static/third-party-licenses.json
"$PYTHON" -m pip install . -vv --no-deps --no-build-isolation --disable-pip-version-check --check-build-dependencies

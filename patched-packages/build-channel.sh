#!/usr/bin/env bash
# Build every patched package into a local conda channel (linux-64).
#   build-channel.sh <output-dir> [package ...]
# Runs on Linux x86_64 with network access; needs micromamba on PATH.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$(mkdir -p "$1" && cd "$1" && pwd)"; shift
PACKAGES=("$@"); [[ ${#PACKAGES[@]} -gt 0 ]] || PACKAGES=(libexpat icu jupyterlab notebook)
export MAMBA_ROOT_PREFIX="${MAMBA_ROOT_PREFIX:-/tmp/mamba}"
mkdir -p "$OUT/channel/linux-64" "$OUT/channel/noarch"
micromamba create -y -q -n build -c conda-forge --override-channels python=3.12 conda-build conda-index rattler-build conda-forge-pinning
run() { micromamba run -n build "$@"; }
for p in "${PACKAGES[@]}"; do
  echo "== building $p"
  variant=(); [[ -f "$HERE/$p/variant.yaml" ]] && variant=(-m "$HERE/$p/variant.yaml")
  if [[ -f "$HERE/$p/recipe.yaml" ]]; then
    [[ -f "$HERE/$p/variant.yaml" ]] || { printf 'python_min: ["3.11"]\n' > /tmp/python-min.yaml; variant=(-m /tmp/python-min.yaml); }
    run rattler-build build --recipe "$HERE/$p/recipe.yaml" "${variant[@]}" --output-dir "$OUT/channel" \
      -c "file://$OUT/channel" -c conda-forge 2>&1 | tee "$OUT/$p.log"
  else
    run conda build "$HERE/$p" "${variant[@]}" --output-folder "$OUT/channel" --package-format 2 \
      --override-channels -c conda-forge 2>&1 | tee "$OUT/$p.log"
  fi
  run python -m conda_index "$OUT/channel"
done
[[ -d "$HERE/locks" ]] && cp -R "$HERE/locks" "$OUT/"
rm -rf "$OUT/channel/bld" "$OUT/channel/src_cache"
(cd "$OUT/channel" && find . -name '*.conda' | sort | xargs sha256sum | tee SHA256SUMS)

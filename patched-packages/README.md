# Patched conda packages

Our own builds of a few conda-forge packages, for fixes that are merged
upstream but not yet released. Each one is the conda-forge recipe with the
upstream fix added and nothing else changed. The version number stays the
same; the build string starts with `natgo_` (currently `natgo_3` for JupyterLab, `natgo_2` for libexpat, `natgo_1` for the others), so the scanner and anyone reading a
`conda list` can tell our build from conda-forge's.

| Package | Version | What it fixes | Upstream source of the fix | Drop it when |
|---|---|---|---|---|
| libexpat, expat | 2.11.0 | CVE-2026-137992, CVE-2026-141595, CVE-2026-141596, CVE-2026-137951, CVE-2026-139881 | libexpat pull requests #1537, #1535, #1545, #1534, #1542 (merged, not yet released) | conda-forge ships a libexpat release after 2.11.0 |
| icu | 79.1 | CVE-2026-137326 | ICU commit 589ae9b8, ICU-23572 (merged 16 Dec 2026) | conda-forge ships an ICU release with the fix |
| jupyterlab | 4.7.0 | Vega 5 XSS advisories GHSA-7f2v-3qq3-vvjf and GHSA-m9rg-mr6g-75gm; advisories for build tools listed in the shipped `staging/yarn.lock` (glob, minimatch, css-what, semver, terser) and for KaTeX | Browser code rebuilt with Vega 6.4.3, Vega-Lite 6.5.0, vega-embed 7.5.0 and the fixed versions in `resolutions.json`; JupyterLab's own test fixtures (`tests/mock_packages`, sample extensions with old lock files) are left out (JupyterLab's own move to Vega 6 is pull request #20801, open) | conda-forge ships a JupyterLab built with Vega 6 |
| notebook | 7.7.0 | The same Vega advisories (Notebook bundles Vega 5.32.0 without a lock file, so scanners do not see it) | Browser code rebuilt with the same Vega versions | conda-forge ships a Notebook built with Vega 6 |

Only the libexpat test suite has been run locally (it passes with the patch).
ICU runs its own `make check` during the build.

## Files

- `<package>/`: the conda-forge recipe with our changes. For libexpat and ICU,
  the `.patch` file is the upstream fix, cut against the released source.
  `variant.yaml` is conda-forge's linux-64 build variant.
- `jupyterlab/resolutions.json`, `notebook/resolutions.json`: the JavaScript
  versions that are forced. `yarn.lock` is the reviewed result. A build with
  a `yarn.lock` present installs exactly that (`--immutable`). Delete it to
  produce a new one when you change `resolutions.json`, then review it and
  commit it.
- `build-channel.sh`: builds the packages into a local conda channel.
- `buildspec.yml`: runs `build-channel.sh` in the existing CodeBuild project
  `package-scanner-dev-python-scan-linux-amd64` (buildspec and compute
  overridden for the run, nothing about the project changed).

## Building

```bash
zip -qr /tmp/src.zip patched-packages -x '*.DS_Store'
aws s3 cp /tmp/src.zip s3://<input-bucket>/inputs/python/patched-packages/src-<timestamp>.zip
aws codebuild start-build --project-name package-scanner-dev-python-scan-linux-amd64 \
  --buildspec-override "$(cat patched-packages/buildspec.yml)" \
  --compute-type-override BUILD_GENERAL1_LARGE \
  --environment-variables-override \
    name=PATCHED_SOURCE_KEY,value=inputs/python/patched-packages/src-<timestamp>.zip \
    name=PATCHED_PACKAGES,value="libexpat icu jupyterlab notebook"
```

The channel and build logs land in the ephemeral bucket under
`deploy/tmp/python/patched-channel/<build id>/`.

## Publishing the channel for scans

Copy the built packages to `s3://<input-bucket>/channels/python/patched/`
with `linux-64/`, `noarch/`, the repodata and `SHA256SUMS` at the top.

An environment uses them by listing the channel first:

```yaml
channels:
  - file:///tmp/natgo-conda-channel
  - conda-forge
  - nodefaults
```

The scan worker downloads the channel to that path and checks every package
against `SHA256SUMS` before solving. The checksum list and the check result
are published with the scan evidence (`patched-channel-SHA256SUMS.txt`,
`patched-channel-check.txt`).

## How the scanner treats them

Grype matches on version numbers, so it still flags these builds. The rules
in `scripts/conda-cpe-map.json` set those matches aside only for the exact
build (`records`: the conda-meta name-version-build). Every match set aside
is listed in the evidence in `not-applicable-findings.csv`, with the reason.
A different build of the same version is still reported.

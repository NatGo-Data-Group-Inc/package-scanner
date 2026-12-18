# AGENTS.md

Context for AI coding agents working in this repository. Claude Code, Codex and
any other agent should read this first. It is the shared memory between
sessions and between tools.

Keep this file current. If you learn something here that is wrong, fix it in
the same change as the work that proved it wrong.

If `AGENTS.local.md` exists in this directory, read it as well. It holds
operator-specific context and is not committed.

---

## What this project is

An AWS package-security scanner for Python and R environments. It takes a
description of an environment, works out exactly which packages that implies,
scans them for known vulnerabilities, and produces the evidence Cyber needs to
approve the environment for use in the MIP.

It runs in the NatGo dev AWS account, not in the MIP itself.

## Current deployment

| | |
|---|---|
| Account / region | `807497180525` / `us-east-1` |
| Profile | `AdministratorAccess-807497180525` |
| Python ECS stack | `cyber-scanner-dev-python-ecs` |
| Webapp stack | `package-scanner-webapp-dev` |
| Input bucket | `package-scanner-dev-scan-input-807497180525-us-east-1` |
| Evidence bucket | `package-scanner-dev-scan-evidence-807497180525-us-east-1` |
| Ephemeral bucket | `package-scanner-dev-scan-ephemeral-807497180525-us-east-1` |
| Linux worker image | Rocky Linux 8, glibc 2.28, utility Python 3.11 |
| Task family | `package-scanner-dev-python-linux-amd64` |
| Task revision (18 Dec 2026) | 48, image tag `rhel8-py313-requested-grype-imagepins-naexact-gpu-bundled-7215499` (revision 47 plus rules for bundled components and the Panel DOMPurify rules, from `7215499`) |
| R ECS stack | `cyber-scanner-dev-r-ecs`, lock token `20260407-r-preflight` (differs from Python's) |
| Python Linux workers | ASG `package-scanner-dev-python-linux-amd64`, m7i.2xlarge; set to min/desired 0 on 22 Nov 2026 (it had idled at 1 since 18 Sep). No ECS capacity provider, so nothing scales it automatically: `start-python-scan.sh` raises it to 1 before a build, a direct Step Functions start does not. Nothing sets it back to 0 afterwards; do that by hand |
| R Linux task revision (22 Nov 2026) | 38, image tag `20260417T003853Z-lockfix-archive-20261122b` (the 17 Apr image plus two layers: 20 Nov, current `materialize-r-environment.R` and `scan-r-vulnerabilities.py`; 22 Nov, CRAN-archive restore and two more evidence uploads) |
| R Linux workers | ASG `package-scanner-dev-r-linux-amd64`, m7i.xlarge (launch template v5); kept at 0/0/0 between builds to avoid idle cost, raised to max 1 to build (`start-r-scan.sh` then sets min/desired 1) |
| Reference-file stack (16 Dec 2026) | `cyber-scanner-dev-reference-ecs`: task family `package-scanner-dev-reference-linux-amd64` revision 7, image tag `2be2be2`; ASG `package-scanner-dev-reference-linux-amd64` (m7i.4xlarge, 2 TB data volume each, up to 3); `start-reference-load.sh` gives each load its own worker, and a worker removes itself after 10 idle minutes; data bucket `package-scanner-dev-reference-data-807497180525-us-east-1`; evidence under `evidence/reference/`. See `docs/reference-file-scanning.md` |

Always verify the live image digest and task-definition revision before
trusting these. A rebuilt image is not active until the running ECS task shows
the new revision.

**How revision 40 was built.** It is the 22 October image
`rhel8-py313-requested` (every copied script byte-identical to commit
`d3143af`) with one appended layer carrying `check-requirements-pinned.py` and
`run-python-ecs-task.sh` from `5b1c0f1`, built with `crane append` instead of
`build-python-ecs-images.sh`. That kept every tool version exactly as tested.

**Revision 41** is revision 40 plus one more appended layer carrying
`generate-python-materialization-summary.py` from `16130da` (defects 2 and 7).
Every other baked-in file was checked unchanged against `16130da`. Verified
with a materialize test scan (`python-scan-20261110T182111Z-f0d70886`):
SUCCEEDED, 26 conda packages, nothing missing.

**Revision 47** is revision 46 plus one appended layer carrying
`run-python-ecs-task.sh`, `scan-conda-grype.py` and `conda-cpe-map.json` from
`3e6aa67`: an environment that pins `cuda-version` is scanned as a GPU build,
and the gcc CVE-2023-4039 rule applies only to `linux-64`. Revision 46's
copies of the two scripts matched `55bccc1` first. Registered as a copy of
revision 46 with only the image changed; roll back by registering a copy of
revision 46.

**Revision 48** is revision 47 plus one appended layer carrying
`scan-conda-grype.py` and `conda-cpe-map.json` from `7215499`: noise rules
can be limited by `versions` and `paths` for components bundled inside
another package, and Panel 1.11.2's lock-file DOMPurify 3.4.17 matches are
set aside. The layer's files matched `7215499`. Registered as a copy of
revision 47 with only the image changed; roll back by registering a copy of
revision 47.

**Revision 46** is revision 45 plus one appended layer carrying
`scripts/conda-cpe-map.json` from `55bccc1` (more exact-build rules). The
other three scripts in the image were checked to match `55bccc1`. Registered
as a copy of revision 45 with only the image changed. Roll back by
registering a copy of revision 45, or of revision 44 to drop fixed-build
recognition entirely.

**Revision 45** is revision 44 plus one appended layer carrying
`run-python-ecs-task.sh`, `scan-conda-grype.py`, `conda-cpe-map.json` and
`generate-governance-artifacts.py` from `2540c0b` (revision 44's copies of all
four matched `main` byte for byte first). Registered as a copy of revision 44
with only the image changed. Roll back by registering a copy of revision 44.

**Revision 44** is revision 43 plus one appended layer carrying
`run-python-ecs-task.sh` and `scan-image-conda-request.py` from `3c0f6b5`
(revision 43's copies of the replaced script matched `main` byte for byte
first). It was registered as a copy of revision 43's task definition with
only the image changed. The summary Lambda's code was updated in place with
`aws lambda update-function-code` to the template's code, not through a stack
update: see the worker-AMI item under "Not built yet". Roll back by
re-registering revision 43 and restoring the Lambda code from `main` before
`3c0f6b5`.

**Revision 43** is revision 41 plus one appended layer carrying Syft 1.57.2
and Grype 0.122.1 (checksums as in the Dockerfile) in `/usr/local/bin`, and
`scan-conda-grype.py`, `conda-cpe-map.json`, `run-python-ecs-task.sh` and
`generate-governance-artifacts.py` from `74fe25f`. The two replaced scripts
were checked to differ from revision 41's only by the Grype change. It was
registered as a copy of revision 41's task definition with only the image
changed. Verified with the same input as revision 41
(`python-scan-20261208T200147Z-185f7594`): materialization fine, 26 conda
packages, Grype 2 Critical / 18 High (outdated Python 3.11.13, expat, zlib,
util-linux; Trivy reported 0), so the gate stopped it with exit 3 as
intended. Grype downloads its vulnerability database at run time; the DB
build date is recorded in `grype-coverage.json`.

Revision 42 (deregistered) failed to pull: a layer tarred with macOS `tar`
carries `com.apple.provenance` extended attributes, which the Linux host
refuses (`CannotPullContainerError ... lsetxattr`). **Build appended layers
with Python's `tarfile` (GNU format), not macOS `tar`.**

Roll back by registering a copy of revision 41 (image
`<repo>:rhel8-py313-requested-summaryfix-16130da`), or further with
`<repo>:rhel8-py313-requested-pincheck-5b1c0f1` (revision 40). Copying the
old task definition JSON and changing only the image is safer than
`scripts/register-python-task-def.sh --image ...`, which rebuilds the
definition from its own defaults.

**The Python Linux image's toolchain is pinned** to the versions in that tested
image, read from its layers: the base image by digest, 117 RPMs in
`docker/python-linux.rpm-lock.txt`, micromamba 2.9.0-0 with a checksum, 84
Python packages in `docker/python-tools.constraints.txt`, and Trivy 0.69.3.
`tests/test_python_image_pins.py` fails if any of these float again. Changing a
pin is a toolchain change: do it deliberately and validate with a test scan.
The pinned Dockerfile has not yet been built end to end (no Docker on the
machine that wrote it); the first full rebuild is its real test. Only x86_64
has been checked; arm64 is unused (its ASG max is 0).

---

## The three Python input modes

Choosing the wrong one is the most common and most expensive mistake in this
repository. They produce different artifacts from the same packages.

**`environment-yaml` (Blueprint).** A conda `environment.yml`. Version pins act
as constraints, and the solver resolves the full environment around them. The
realized result can differ in transitive detail from what you asked for. Runs a
conda preflight dry-solve before anything is downloaded.

**`requested-packages`.** An unversioned package list. The scanner resolves
each name to whatever is current and always materializes temporarily before the
final scan. Convenient and dangerous: what gets approved is not what you
submitted. Never use this for anything going to Cyber unless the point is
genuinely "give me current versions."

**`requirements-lock` (Locked).** A pinned `package==version` pip list. Scanned
exactly as supplied.

### The one combination that skips the conda solve

```
--input-type requirements-lock  +  --materialize-after-scan false
```

This is the only path that does not run the conda preflight. From
`scripts/run-python-ecs-task.sh`:

```bash
# Package-validation gate before package archives are downloaded. This is deliberately skipped
# only for an analysis-only pip requirements scan, which has no Conda plan.
if [[ "${REQUIREMENTS_ONLY_SCAN}" != "true" || "${MATERIALIZE_AFTER_SCAN}" == "true" ]]; then
```

Use it to scan an environment that already exists and does not need rebuilding.
Note that `render_requirements_environment` hardcodes `python=3.13` in the
environment it generates on this path; it is not used for solving, but it is a
fidelity wrinkle worth disclosing in anything handed to Cyber.

### Prebuilt images (`image-conda-pins`)

A fourth input type, for teams that build their own container images and
need only the conda payload checked. Nothing is solved, built or packed, and
there is no deployable: the requester keeps the images. It runs on the same
Step Functions state machine and ECS task as Python scans.

Input is the requester's package as a zip: a `manifest.json` listing each
conda environment with its digest-pinned `source_image` and a pinned
`environment.yml` (`name==version`, the packages that ship). The format and
the optional `source_prefix` (where the env lives in the source image,
default `/usr/local`) are documented at the top of
`scripts/scan-image-conda-request.py`. `prefix` in the manifest is where the
requester installs the env in their image; it is recorded, not scanned. A
samtools env installed at `/opt/samtools` still lives under `/usr/local` in
its biocontainer.

```bash
./scripts/start-python-scan.sh \
  --stack-name cyber-scanner-dev-python-ecs \
  --input-bucket package-scanner-dev-scan-input-807497180525-us-east-1 \
  --source-image-request ./<request>.zip \
  --region us-east-1 --profile AdministratorAccess-807497180525 \
  --expected-account-id 807497180525 --deployment-lock-token dev-lock-20260306
```

The zip goes to `inputs/images/<zip name>/<zip>` (a per-request key, never
the shared fixed key). Evidence is written under the `images` ecosystem, so
it never replaces Python records: `requirements/images/linux-amd64/<run>/`
(the zip and its contents), `env-artifacts/images/.../sbom/`,
`model-results/images/.../grype/` and `logs/`, `governance/images/.../`
(findings, not-applicable matches with reasons, remediation and exception
lists, summaries per image and per environment), and
`traceability/images/.../` (`governance-summary.json`, `run-metadata.json`).
The run record is `catalog/images/runs/<execution>.json`.

Exit codes: 0 clean, 2 invalid request, 3 Critical/High (the usual gate),
5 incomplete coverage (a pinned package was not found or nothing was
scanned, which is what a wrong `source_prefix` looks like), 6 a tool failed.
Evidence is published for every exit except 2. The same script runs locally
(`--sbom-dir` reuses existing SBOMs instead of pulling images).

The base OS layer of the requester's image is not covered: that is their
image scan's job (Trivy in Harbor for the EDGE images).

---

## Capturing an environment that already exists

Do **not** hand-build a candidate from `conda-meta` filenames or a plain
`conda env export`. Capture the environment where it lives with
`scripts/capture-environment.py`, verify it here with
`scripts/receive-environment-capture.py`, then build the candidate with
**`--pin-versions`**.

```bash
# On the host (e.g. the MIP). Standard library only, Python 3.6+, so the
# RHEL 8 system Python works; no conda or pip needed.
/usr/libexec/platform-python capture-environment.py <env-prefix> --name <name>
# -> <name>-capture.tar.gz and .b64, plus its sha256

# Here, after copying the .b64 out:
python3 scripts/receive-environment-capture.py <name>-capture.b64 --sha256 <sha256> --out <dir>
```

`capture-environment.py` reads `conda-meta/*.json` and the `.dist-info` /
`.egg-info` metadata directly, so it works when the environment's `conda`
launcher or `pip` is broken. It captures the conda list, channels, every
Python distribution (including pip, setuptools and wheel), the dependency
graph (`conda-meta-records.json`) and `conda-meta/history`. Checked against
`conda list --json` and `importlib.metadata` on a real environment: identical.
The receiver rejects a copy whose sha256 or per-file checksums do not match.

```bash
python3 scripts/build-candidate-from-env-artifacts.py \
  --name <candidate-name> \
  --environment-yml <dir>/environment.yml \
  --conda-list-json <dir>/conda-list.json \
  --requirements-txt <dir>/requirements.txt \
  --conda-bin <path-to-conda> \
  --prefer-conda-available --target-subdir linux-64 \
  --pin-versions \
  --output <candidate-name>.yml
```

**Without `--pin-versions` the script emits bare package names** and leaves
core packages (openssl, zlib, libgcc, setuptools ...) to the solver, so a scan
reports on the newest versions instead of the installed environment. The flag
pins every package to its installed version (`name==version`) and refuses to
write a candidate if any installed package cannot be represented.

`--prefer-conda-available` probes the channels (needs conda proper, not
micromamba, and internet access) and keeps a package on conda only when conda
can supply it. `--env-prefix` mode also exists but calls `pip freeze`, which
fails in environments with a broken pip.

**Copying through a terminal** (no file transfer off the MIP). MIP sessions run
inside tmux, which is why PuTTY's scrollback only ever holds one screen. Copy
the whole file in one go instead of in chunks: detach from tmux (`Ctrl+B`, then
`D`), right-click PuTTY's title bar and choose Clear Scrollback, `cat` the
`.b64` file, then title bar, Copy All to Clipboard. Paste into a file here and
run the receiver; non-base64 lines (prompts, the `cat` command) are harmless
because the sha256 check proves the content (the receiver keeps only the
unbroken run of base64 lines). `tmux attach` returns to the session.
PuTTY keeps 2,000 lines of scrollback by default; a 1,093-package environment
was 1,459 lines. Getting a script *onto* the MIP works the same way in
reverse: `cat > file.b64 <<'EOF'`, paste, `EOF`, `base64 -d file.b64 | gunzip >
script.py`, and compare `sha256sum` with the sha256 computed here. Give the
heredoc start line, the block and `EOF` as one paste; pasting the start line
twice puts it inside the file. RHEL 8 hosts have Python 3.6 at
`/usr/libexec/platform-python`. **MIP hosts run in FIPS mode**: `hashlib.md5`
raises in that Python, so the capture scripts use sha256 (the `md5sum`
command still works). R libraries contain renv's hidden `.renv` and
`.renv-backup-*` folders; the R capture skips them, as R does.

**Stray `site-packages` folders.** `capture-environment.py` reads every
`lib/python*/site-packages` folder and warns about any that do not match the
environment's Python version: packages there cannot be imported (installs made
with the wrong interpreter or a mistyped path). The first EFS environment had
`lib/python3.13` and `lib/python3.1` folders beside `lib/python3.11`. They stay
in the inventory because they are on disk; report them as clean-up items.

**Capturing installed R libraries.** `scripts/capture-r-library.py` does the
same for R: it reads each package's `DESCRIPTION` (no R or network needed,
Python 3.6+) across the library paths given, in `.libPaths()` order, and writes
`renv.lock` (effective library), `r-packages.csv` (every copy, with the R
version each was built under), `build-skew.csv` (packages built under a
different R minor version than the one running; compiled ones marked HIGH)
and `installed-packages.csv` (every distinct version on disk). The receiver
handles both capture types. As-is scan without installing anything:
`scripts/scan-r-vulnerabilities.py --installed-packages-file
<dir>/installed-packages.csv --lock-file <dir>/renv.lock --out-file
<dir>/osv-report.json`. Matched `installed.packages()` exactly on a real
library. Scan every distinct version, not only the effective copy: RStudio and
Positron can see different library sets.

If a capture must be done by hand instead: `$ENV/bin/conda` is a launcher that
needs `python` on PATH, so run `$ENV/bin/python $ENV/bin/conda ...`, and build
the Python list with `$ENV/bin/python -I` (`-I` keeps the user's `~/.local`
packages out).

**Exact pins, no build strings.** In conda, `name=0.4` is a prefix match that
also accepts 0.4.2; `name==0.4` is exact. A build string that no longer exists
in the channel makes the solve unsatisfiable. See `docs/troubleshooting.md`,
"Python candidate pin exists by version but not by exact build."

**Old environments may not re-solve exactly.** conda-forge patches the
dependency metadata of published packages; an environment installed months ago
can become impossible to co-solve at its installed versions (seen in Nov 2026:
mamba 2.2.0 and conda-libmamba-solver 25.4.0 later required newer
certifi/ca-certificates). Reproduce the solve locally to see the conflict:
`CONDA_SUBDIR=linux-64 CONDA_OVERRIDE_GLIBC=2.28 CONDA_OVERRIDE_LINUX=5.10
micromamba env create --file <candidate>.yml --dry-run -n test`; the container
discards the solver's explanation (defect 4).

---

## Running a scan

```bash
export AWS_PROFILE=AdministratorAccess-807497180525

./scripts/start-python-scan.sh \
  --stack-name cyber-scanner-dev-python-ecs \
  --input-bucket package-scanner-dev-scan-input-807497180525-us-east-1 \
  --source-environment-file ./<file>.yml \
  --input-type environment-yaml \
  --materialize-after-scan true \
  --platform-set linux-amd64 \
  --region us-east-1 \
  --profile AdministratorAccess-807497180525 \
  --expected-account-id 807497180525 \
  --deployment-lock-token dev-lock-20260306 \
  --remediate-medium true \
  --fail-on-medium false
```

Gotchas that each cost someone an afternoon:

- `--platform-set linux-only` fails. The arm64 ASG has max capacity 0, so use
  `linux-amd64`.
- The CLI uploads to a **fixed key**, `inputs/python/environment.yml`, so your
  filename is lost and two concurrent scans overwrite each other. The per-run
  copy survives at `requirements/<run>/environment.original.yml`. Per-candidate
  keys under `inputs/python/candidates/<name>/` exist for the GUI path.
- The lock token is a stack tag, currently `dev-lock-20260306`.

---

## Reading a failure

**Do not trust the run status.** Check the log, not the clock and not the
status field.

```bash
STREAM=$(aws logs describe-log-streams \
  --log-group-name /ecs/package-scanner-dev/python/linux-amd64 \
  --order-by LastEventTime --descending --limit 1 \
  --region us-east-1 --query "logStreams[0].logStreamName" --output text)

aws logs get-log-events \
  --log-group-name /ecs/package-scanner-dev/python/linux-amd64 \
  --log-stream-name "$STREAM" --region us-east-1 \
  --limit 60 --query "events[].message" --output text | tail -5
```

Use `--limit`, not `--max-items`; the latter appends a pagination token that
corrupts the variable.

What the messages mean:

| Log line | Meaning |
|---|---|
| `Conda dry solve failed` | Genuine unsatisfiable solve. The input is the problem. |
| `requirements.lock.txt` not found | The solve succeeded. Artifact of a conda-only input in scan-only mode. |
| `Materialization validation failed with exit 4` | Requested packages are missing from the built environment; `materialization-validation-error.txt` lists them. On task revisions up to 40 this was usually defect 2 instead, with artifacts present and valid. |
| `materialization-summary-error: ...` (exit 5) | The summary could not read `environment.yml` or `conda-list.json`. The message names the file and the problem. |
| Exit 6, `grype.log` shows an error | Syft or Grype itself failed (often the vulnerability database download). The other evidence is still uploaded; rerun. A Critical/High Grype finding is not exit 6: it fails the governance gate like any other finding. |

The container logs a one-line summary and discards the solver's actual conflict
output, so a failed solve cannot be diagnosed from the log alone.

---

## Before handing anything to Cyber

Run the six checks in `docs/verifying-a-python-artifact.md`. They take about
five minutes and they exist because an artifact has reached Cyber built on the
wrong interpreter with every pin discarded, while reporting success.

The first check is the important one: read back the `environment.yml` the
scanner actually consumed and confirm it is yours. Signs it is not:

- `name: target` with no interpreter pin of yours
- `python=3.13` when you asked for something else
- package names with no `==` version attached

---

## Fixed builds the scanner recognizes

Grype matches conda packages on version number only, so a conda-forge build
that patches a CVE without changing the version is still flagged, as are our
own builds in `patched-packages/` (merged-but-unreleased upstream fixes:
libexpat, ICU, and JupyterLab/Notebook rebuilt with Vega 6). The answer is a
noise rule in `scripts/conda-cpe-map.json` limited by `records` to the exact
conda build (conda-meta `name-version-build`), with the evidence in the
reason. Never write a rule for a whole package version, and check the fix is
really in the build first (for conda-forge builds, the patch list in the
package's `info/recipe`). Every match set aside is published in
`not-applicable-findings.csv`. When conda-forge releases a fixed version,
move to it and delete the rule and our build. See `patched-packages/README.md`.
A rule that holds only on some platforms lists them in `subdirs` (conda
subdirs, e.g. `linux-64`); the worker passes its platform with
`--conda-subdir`, and when the platform is unknown such a rule does not apply.
A component bundled inside another package (an npm or Java library listed in
a lock file) has no conda record, so `records` cannot pin it. Such a rule
gives `versions` (the bundled component's exact versions) and `paths` (the
end of the file path Grype reports), always together, so another version or
the same version elsewhere is still reported.

An environment uses our builds by listing `file:///tmp/natgo-conda-channel`
first in `channels`; the worker syncs it from
`s3://<input-bucket>/channels/python/patched/` and checks `SHA256SUMS`.

## The approval process

As agreed with Cyber (December 2026):

1. **What Cyber receives:** the evidence (requirements, governance CSVs, SBOM,
   scanner reports including Grype, traceability, any functional test log)
   and a cover note. **Never the deliverable itself**; it is identified by its
   sha256 and stays with the team that imports it.
2. **What blocks approval: any Critical or High finding.** Medium and Low do
   not. A High with no fixed release still blocks unless Cyber grants an
   exception, so remediate (swap the library, prune it, or move to a fixed
   version) before submitting where possible.
3. **After Cyber approves,** a change request is filed in SDLCNext to add the
   environment to the MIP and goes to the change board. Only then is it
   imported.
4. **Reference files** (data files bound for the MIP) use the evidence set
   Cyber accepted: inventory with SHA-256 and content type, findings,
   per-file coverage, a PASS / REVIEW / FAIL summary, and verification against
   the source's published checksums for public data. See
   `docs/reference-file-scanning.md`.

---

## Known defects

Verify before relying on any of these; they are as of commit `cd27b79`.

1. **Nothing verifies the environment works on the target.** The pipeline proves
   packages install in the build container and carry no blocking findings. It
   does not prove they import on the host that will run them. A bundle has
   scanned clean and then failed to load on the target because of a glibc
   mismatch.
2. **`conda_package_count: 0` failed good runs.** micromamba 2.x writes
   `conda-list.json` as `{"log_history": [...], "packages": [...]}`, and the
   summary only understood the older bare list, so it saw zero packages and the
   validator reported `python` missing. Every materialize run on the current
   image hit this; the 27 Oct DLMC rebuild was a good run labelled FAILED.
   **Fixed in code**: both shapes are read, and anything else stops the run
   with exit 5. Replayed against the 5 Nov and 27 Oct runs: 26 and 324
   packages, nothing missing. Live from task revision 41, verified 10 Nov 2026
   with a materialize test scan that succeeded with 26 packages.
3. **`packages/offline/` is not the offline bundle.** It is the micromamba conda
   cache. The installable environment is the tarball under `env-artifacts/`.
4. **Container logs truncate on failure**, discarding the detail that would
   explain it.
5. **Fixed input key** prevents concurrent CLI scans, as above.
6. **`requirements-lock` did not check for pins.** `run-python-ecs-task.sh`
   sends `requirements-lock` and `requested-packages` down the same branch. A
   "lock" file with no `==` versions was accepted without warning, resolved
   every package to latest, and materialized on the hardcoded `python=3.13`.
   The scan came back clean for an environment nobody runs.
   **Guarded by `scripts/check-requirements-pinned.py`**, which rejects any
   line that is not an exact pin. `start-python-scan.sh` runs it before
   uploading a `--source-requirements-file`; the scan container runs it for
   every `requirements-lock` input, including files already in S3 (the GUI
   path, or the CLI with `--input-object-key`). Live from task revision 40,
   verified 10 Nov 2026 with one rejected and one passing test scan.
7. **An unreadable `environment.yml` passed materialization validation.**
   `load_requested_packages` caught every exception (including a missing
   PyYAML or a malformed file) and returned "nothing requested", so the
   validator reported nothing missing. **Fixed in code**: a missing,
   unparseable or dependency-less `environment.yml` now stops the run with
   exit 5. Live from task revision 41.
8. **Native conda packages are not vulnerability-checked by the pipeline.**
   OSV has no conda ecosystem (the preflight matches conda names against PyPI
   advisories) and Trivy reports nothing for conda packages. Packages such as
   openssl, curl, libxml2, krb5 and the compiler runtimes are inventoried but
   not checked: 435 of 1,093 packages in the first EFS environment scanned.
   **Fixed: Grype, approved by Cyber 8 Dec 2026, live from task revision 43**
   (materialize runs only; scan-only runs have no environment to read).
   Evidence scanned before revision 43 is Python-layer only; rescan it, or
   run `scripts/scan-conda-grype.py` alongside, before sending it to Cyber.
9. **The CPU-only filter removes GPU packages from conda scans.**
   `run-python-ecs-task.sh` strips `cuda*`/`cudnn*` entries from
   `environment.yml` when `PYTHON_CPU_ONLY=true` (the default), so packages
   such as `cudatoolkit` are neither solved nor scanned. **Fixed in code:**
   an environment that pins `cuda-version` (for example `cuda-version==12.9`)
   is a GPU build. Its CUDA packages are kept and solved with
   `CONDA_OVERRIDE_CUDA` set to that version, and `gpu-build.txt` records this
   in the evidence. Environments without the pin are still CPU-only.
10. **The R scan skipped "recommended" packages.** `scan-r-vulnerabilities.py`
   skipped both `base` and `recommended`. Recommended packages (`Matrix`,
   `MASS`, `survival`, `nlme`, `mgcv` ...) are ordinary CRAN packages updated
   independently of R. **Fixed in code:** only `base` is skipped now (on a
   real library, 123 packages queried instead of 108). Live in the R
   container from R task revision 35.
11. **The R orchestrator could not launch R tasks.** Its role allowed
   `ecs:RunTask` only on the task definition revision the stack created
   (`r-linux-amd64:2`), while the orchestrator runs the latest revision, so
   every R build was refused (`ECS.AccessDeniedException`) and retried
   indefinitely. The Python template already allowed `:*`. **Fixed** live
   (20 Nov 2026) and in `deployment/cfn/ecs-scan-stack.yaml`.
12. **Delivered R libraries were missing packages.** The R image installs
   tooling (renv, BiocManager, ggplot2, isoband, rlang, vctrs and their
   dependencies) into R's own library, and the build treats that library as
   available, so locked packages at versions the image already had were left
   out of the delivered library while the run reported success. A 17-package
   test delivered 13 (no `cli`, `lifecycle`, `R6`, `vctrs`; `dplyr` cannot
   load). **R bundles built before revision 35 may be incomplete.** **Fixed:**
   `materialize-r-environment.R` copies such packages in (same version) or
   installs them, and fails the run if any requested package is still
   missing (`realized-from-build-image.txt` lists what was copied). Also,
   bootstrap installs pulled every `Suggests` tree (37 unrequested packages
   for `BiocManager`); now required dependencies only. Live from R task
   revision 36.

Still open on the R side: the bootstrap step installs from Posit's
"latest" rather than the lock's dated snapshot; and despite its source-only
settings, the build receives Posit's pre-built Linux binaries.

---

## Scanners, and what is not built yet

**Python findings come from Trivy and OSV, not Safety.** The container runs
Safety only when a key arrives in the execution input (`safety_api_key`), and
no Python ECS run has supplied one: every run writes an empty `[]`
`safety-report.json`. The last real Safety scan was on the old CodeBuild path
in March 2026. Do not describe ECS evidence as including a Safety scan. If
Safety is wanted again it needs an organisation-owned key held in AWS Secrets
Manager: passing it as execution input stores it in plaintext in Step
Functions history, and a key was once committed to this public repository and
had to be revoked.

**Grype covers the conda packages** (approved by Cyber 8 Dec 2026; in the
pipeline from task revision 43). `scripts/scan-conda-grype.py` does all of the
below, and runs the same way locally (`--env-prefix`, `--image` with
`--only-pins`/`--path-prefix`, or `--sbom`). Each run writes
`grype-report.json`, `grype-coverage.json` (packages remapped, packages left
on a guessed CPE, DB build date) and `grype-sbom.syft.json`; Grype findings go
through the same Critical/High gate as Trivy's, and a Grype tool failure exits
6. Plain Grype misses most conda packages in two ways, and both must be
handled or the result looks cleaner than it is:

1. **On an image, the conda reader is off by default.** Build the SBOM with
   Syft and turn it on, then scan the SBOM:
   `syft <image> --select-catalogers +conda-meta-cataloger -o syft-json=sbom.json`
   then `grype sbom:sbom.json`. A directory scan of an environment prefix reads
   `conda-meta` without the flag.
2. **Grype guesses each package's NVD identifier as `name:name`**, which is
   wrong for many conda packages (NVD files `libexpat` as
   `libexpat_project:libexpat`, `libsqlite` as `sqlite:sqlite`, `libcurl` as
   `haxx:libcurl`, `libglib` as `gnome:glib`, `pcre2` as `pcre:pcre2`). Those
   packages are silently not matched. Rewrite each conda package's CPE to the
   NVD vendor and product before scanning (`scripts/conda-cpe-map.json`;
   add an entry when coverage lists a native library on a guessed CPE). On one set of 11 bioinformatics
   images this turned "0 Critical" into 4 Critical (expat 2.5.0, glib 2.82.2).

Known noise: CVE-2023-4039 matches the gcc runtime libraries (`libgcc`,
`libgomp`, `libstdcxx`) through a date constraint; it is an ARM64 gcc
stack-protector issue and does not apply to these packages on x86_64. Its
rule is limited by `subdirs` to `linux-64`, so an ARM64 scan still reports it.

**Not built yet:**

- **Pinned worker AMIs.** The Python ECS template resolves each worker
  launch template's AMI from the "recommended" SSM parameter, so any stack
  update, however unrelated, rolls all three worker pools to the newest ECS
  AMI (seen 10 Dec 2026: a Lambda-only change set also replaced the Linux,
  ARM and Windows AMIs). Pin the AMI IDs as parameters and change them
  deliberately; until then, check every change set for launch-template
  changes before executing it.

- **Reference-file loads on a schedule.** Loads are started by hand with `start-reference-load.sh`. The requesting team's source list (28 sources, about 6.2 TB) is pending Cyber approval; GenBank (a subset of about 300,000 files) is still to come, and VFDB must be fetched by hand (its server returns a bot-check page).
- **Periodic re-scanning.** Approved environments need re-checking roughly
  every 60 days, and nothing schedules that; the only scheduled rule is the
  webapp's idle controller. Keep each environment's pinned input at its own
  stable S3 key (`inputs/python/candidates/<name>/`), never only at the
  shared fixed key, so a scheduled scan-only re-run is possible later.
- **Reference-file scanning in the pipeline.** The engine exists
  (`package_scanner/reference_files/`, `scripts/scan-reference-files.py`,
  `docs/reference-file-scanning.md`) and runs locally: content-based
  identification, safe recursive unpacking, per-format checks, a policy file,
  and a coverage report. Not yet in a container or the AWS pipeline, and its
  default policy is provisional until Cyber's acceptance criteria are agreed.
  Requirements known so far: no PHI/PII, monthly loads, files typically 10 GB
  and up to 170 GB, many formats.

---

## Running the tests

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m unittest discover -s tests
```

The suite should be fully green. One test in `test_python_failure_gate.py`
needs bash 4 or later, matching the scan container (bash 4.4 on Rocky Linux 8),
and skips itself on the bash 3.2 that macOS ships. `brew install bash` runs it.
There is no CI on this repository, so run the suite before every pull request
that touches code.

---

## Rules for agents working here

- Never commit to `main` directly. Branch from `main`, push, open a pull
  request against `main`.
- `main` is the baseline. Until December 2026 `feature/conda-preflight-aws`
  was the working trunk; it was fast-forwarded into `main` and is retired.
  Older docs (`docs/lead-handoff-prompt.md`) still name it.
- **This repository is public.** No credentials, no tokens, no personal
  information, no internal correspondence.
- Never `git add .`. Add named files. Scratch output, downloaded evidence and
  extracted archives have ended up in this folder before.
- Do not loosen pins or drop packages to make a scan pass. A green scan of an
  environment nobody runs is worse than a red one.
- When a run fails, read the log before forming a theory, and verify the theory
  before acting on it.

---

## Where to read more

| Document | Covers |
|---|---|
| `docs/handoff-runbook.md` | Operator guide. Written for the CodeBuild path; the Python ECS path differs. |
| `docs/operations-runbook.md` | Current Python ECS procedures, candidate capture, image refresh. Most current of the runbooks. |
| `docs/troubleshooting.md` | Failure modes and exact remediations. Read before debugging anything. |
| `docs/workflow.md` | End-to-end worked examples for Python and R. |
| `docs/cli-switch-reference.md` | Every switch on every script. |
| `docs/cyber-artifacts.md` | File-by-file reference for the Cyber review bundle. |
| `docs/python-preflight-failfast.md` | Why a failed preflight stops the run. Deliberate, since 16 Sep 2026. |
| `docs/lead-handoff-prompt.md` | Tom Jansto's handoff context. |
| `PIPELINE-STATE.local.md` | Current state and the status of every known issue. **Local only, not committed.** Ask the operator if it is missing. |
| `docs/verifying-a-python-artifact.md` | The six checks to run before handing an artifact to Cyber. |
| `docs/reference-file-scanning.md` | Scanning data files bound for the MIP: checks, policy, evidence, limits. |

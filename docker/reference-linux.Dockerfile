# Reference-file scan image: fetch from approved sources, scan, publish.
#
# Built by the reference stack's CodeBuild project (scripts/build-reference-image.sh);
# no local Docker needed. Runs as an ECS task on the reference worker, with the
# worker's large data volume mounted at /data.
#
# ClamAV comes from Debian bookworm (security-updated; not pinned to an exact
# package version, because Debian drops superseded builds from its mirrors).
# Its signatures are refreshed by freshclam at the start of every task, and the
# engine and signature versions are recorded in each load's evidence.
FROM public.ecr.aws/docker/library/python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

ARG AWSCLI_VERSION=1.46.3
ARG OLETOOLS_VERSION=0.60.2

RUN apt-get update \
 && apt-get install -y --no-install-recommends clamav clamav-freshclam ca-certificates gzip unzip \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir "awscli==${AWSCLI_VERSION}" "oletools==${OLETOOLS_VERSION}" \
 && mkdir -p /var/lib/clamav /data \
 && chown -R clamav:clamav /var/lib/clamav

COPY package_scanner/__init__.py /opt/package-scanner/package_scanner/__init__.py
COPY package_scanner/governance.py /opt/package-scanner/package_scanner/governance.py
COPY package_scanner/reference_files /opt/package-scanner/package_scanner/reference_files
COPY scripts/scan-reference-files.py /opt/package-scanner/scripts/scan-reference-files.py
COPY scripts/run-reference-load.py /opt/package-scanner/scripts/run-reference-load.py
COPY scripts/run-reference-ecs-task.sh /opt/package-scanner/scripts/run-reference-ecs-task.sh

RUN chmod 755 /opt/package-scanner/scripts/*.sh /opt/package-scanner/scripts/*.py \
 && python3 -c "import sys; sys.path.insert(0, '/opt/package-scanner'); import package_scanner.reference_files.load"

WORKDIR /opt/package-scanner
ENTRYPOINT ["/opt/package-scanner/scripts/run-reference-ecs-task.sh"]

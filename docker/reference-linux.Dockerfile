# Reference-file scan image: fetch from approved sources, scan, publish.
#
# Built by the reference stack's CodeBuild project (scripts/build-reference-image.sh);
# no local Docker needed. Runs as an ECS task on the reference worker, with the
# worker's large data volume mounted at /data.
#
# Amazon Linux 2023, the same system the worker runs. The digest fixes the package
# repository to that release, so a rebuild installs the same versions; move to a newer
# digest to pick up security updates, including ClamAV's.
# ClamAV's signatures are refreshed by freshclam at the start of every task, and the
# engine and signature versions are recorded in each load's evidence.
FROM public.ecr.aws/amazonlinux/amazonlinux:2023@sha256:e21d9648cbc2158506b0f7568656266afcdc76d9cc2d122b4161ac5f3c549f89

ARG AWSCLI_VERSION=1.46.3
ARG OLETOOLS_VERSION=0.60.2
ENV PATH=/opt/venv/bin:$PATH

# pip is only needed to build, so it is removed from the finished image.
RUN dnf install -y --setopt=install_weak_deps=False clamav1.4 clamav1.4-freshclam python3.12 python3.12-pip gzip unzip \
 && python3.12 -m venv /opt/venv \
 && pip install --no-cache-dir "awscli==${AWSCLI_VERSION}" "oletools==${OLETOOLS_VERSION}" \
 && pip uninstall -y pip \
 && dnf remove -y python3.12-pip \
 && dnf clean all \
 && rm -rf /var/cache/dnf \
 && mkdir -p /data \
 && clamscan --version && freshclam --version && aws --version && python3 --version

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

# syntax=docker/dockerfile:1
#
# PatchProof Jenkins: the official Jenkins LTS image (JDK 21), pinned by digest, plus
#   - every plugin pinned (plugins.txt, made by resolve_plugins.py; the build fails if the
#     installed set differs from it),
#   - the JCasC file (jenkins.yaml): admin user, matrix auth, CSRF, no agent port, the job,
#   - python3 and a hash-checked boto3 for the pipeline helper (scripts/remediate.py).
# CI builds it, makes an SBOM (Syft) and a Grype report, and pushes it to ECR, where
# Inspector scans it: the image that runs is the image that was scanned.
# No AWS keys, no GitHub token: the pipeline uses the instance role and a public repository.

FROM jenkins/jenkins:2.580.3-lts-jdk21@sha256:161ec15b027ea80911256552191034bf2aaede1aa39dd06ca1fef60d9b585be5
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# root for the OS packages; uid 1000 is the image's jenkins user
USER 0
# Debian security fixes arrive as new package versions, so apt versions are not pinned: a
# rebuild takes the fixed ones (the base image itself is pinned by digest above).
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv \
 && rm -rf /var/lib/apt/lists/*
COPY requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/pp \
 && /opt/pp/bin/pip install --no-cache-dir --disable-pip-version-check --require-hashes -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt

USER 1000
COPY --chown=1000:1000 plugins.txt /usr/share/jenkins/ref/plugins.txt
# Install exactly plugins.txt, then prove it: same names, same versions, nothing extra.
WORKDIR /usr/share/jenkins/ref/plugins
RUN jenkins-plugin-cli --plugin-file /usr/share/jenkins/ref/plugins.txt \
 && for f in *.jpi; do \
      printf '%s:%s\n' "${f%.jpi}" "$(unzip -p "$f" META-INF/MANIFEST.MF | tr -d '\r' | sed -n 's/^Plugin-Version: //p')"; \
    done | sort > /tmp/installed.txt \
 && grep -v '^#' /usr/share/jenkins/ref/plugins.txt | sort > /tmp/wanted.txt \
 && diff /tmp/wanted.txt /tmp/installed.txt \
 && echo "plugins: $(wc -l < /tmp/installed.txt) installed, exactly as pinned" \
 && rm /tmp/installed.txt /tmp/wanted.txt

WORKDIR /
COPY --chown=1000:1000 jenkins.yaml /usr/share/jenkins/ref/casc/jenkins.yaml
ENV CASC_JENKINS_CONFIG=/usr/share/jenkins/ref/casc/jenkins.yaml \
    PP_PYTHON=/opt/pp/bin/python

HEALTHCHECK --interval=30s --timeout=5s --start-period=180s --retries=3 \
  CMD ["curl", "-fsS", "-o", "/dev/null", "http://127.0.0.1:8080/login"]

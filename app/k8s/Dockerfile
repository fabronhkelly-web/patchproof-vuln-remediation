# syntax=docker/dockerfile:1
#
# PatchProof Phase 5 image (Kubernetes). Same pattern as app/container: a multi-stage build,
# hash-checked dependencies, a non-root user, no shell in the entrypoint. The pod runs it with a
# read-only root filesystem and all capabilities dropped (app/k8s/chart).
#
# Two bases, both pinned by digest; pick one with --build-arg BASE=old|patched:
#   base-old      python:3.11.5-slim-bookworm, built 2023-08-25 (Debian 12.1). Its libc6 is
#                 2.36-9+deb12u1: CVE-2023-4911 ("Looney Tunables", glibc ld.so GLIBC_TUNABLES),
#                 in CISA KEV since 2023-11-21, fixed by Debian in 2.36-9+deb12u3 (DSA-5514).
#                 The planted vulnerability is this package VERSION only; nothing exploits it.
#   base-patched  python:3.11.18-slim-bookworm, built 2026-12-19 (Debian 12.15), the newest
#                 digest of the same line on 2026-12-25: libc6 2.36-9+deb12u15.
# Only the digest changes between the two, as a real base-image bump would.

ARG BASE=patched

FROM python:3.11.5-slim-bookworm@sha256:edaf703dce209d774af3ff768fc92b1e3b60261e7602126276f9ceb0e3a96874 AS base-old
FROM python:3.11.18-slim-bookworm@sha256:239247b4474bd06f64928957080b8b3f0e6b889288c1d1c9cbe77ad489628254 AS base-patched

# checkov:skip=CKV_DOCKER_7:base-${BASE} is a stage of this file (base-old or base-patched), each pinned by digest above
# hadolint ignore=DL3006
FROM base-${BASE} AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
COPY requirements.txt /tmp/requirements.txt
RUN python -m venv /venv \
 && /venv/bin/pip install --require-hashes -r /tmp/requirements.txt

# hadolint ignore=DL3006
FROM base-${BASE}
ARG BASE
ARG APP_VERSION=dev
ENV APP_VERSION=${APP_VERSION} APP_BASE=${BASE} PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin app
COPY --from=build /venv /venv
COPY app.py /app/app.py
WORKDIR /app
USER 10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2)"]
# --worker-tmp-dir /tmp: the root filesystem is read-only in the pod; /tmp is an emptyDir
ENTRYPOINT ["/venv/bin/gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "--worker-tmp-dir", "/tmp", "--access-logfile", "-", "app:app"]

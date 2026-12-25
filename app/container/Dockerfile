# syntax=docker/dockerfile:1
#
# PatchProof sample image. Multi-stage: dependencies are installed (hash-checked) in a
# build stage, and only the virtualenv and the app are copied into the runtime stage.
#
# Base image: python:3.13.18-slim-trixie (Debian 13.8), built 2026-12-19, pinned by digest.
# Phase 3 moved both stages here from python:3.13.15-slim-trixie (2026-09-25, kept old on
# purpose so the scanners found real OS-package vulnerabilities): the patched base carries
# glibc 2.41-12+deb13u6, openssl 3.5.10-1~deb13u1 and zlib +deb13u1, the fixed versions the
# image's remediation units named.

FROM python:3.13.18-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
COPY requirements.txt /tmp/requirements.txt
RUN python -m venv /venv \
 && /venv/bin/pip install --require-hashes -r /tmp/requirements.txt

FROM python:3.13.18-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
ARG APP_VERSION=dev
ENV APP_VERSION=${APP_VERSION} PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin app
COPY --from=build /venv /venv
COPY app.py /app/app.py
WORKDIR /app
USER 10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2)"]
ENTRYPOINT ["/venv/bin/gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "--access-logfile", "-", "app:app"]

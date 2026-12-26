"""PatchProof Phase 5 app: the same tiny WSGI health service as Phase 1, run on EKS.

Served by gunicorn (see the Dockerfile). The image is built on one of two pinned bases
(--build-arg BASE=old|patched): "old" carries the planted KEV-listed glibc version, which
Trivy Operator finds in the running pods; "patched" is the rebuild that removes it.
"""

import json
import os
import platform

VERSION = os.environ.get("APP_VERSION", "dev")
BASE = os.environ.get("APP_BASE", "unknown")


def _libc():
    name, version = platform.libc_ver()
    return f"{name} {version}".strip() or "unknown"


ROUTES = {
    "/": lambda: {"service": "patchproof-k8s-app", "health": "/health"},
    "/health": lambda: {
        "status": "ok",
        "version": VERSION,
        "base": BASE,
        "python": platform.python_version(),
        "libc": _libc(),
    },
}


def app(environ, start_response):
    handler = ROUTES.get(environ.get("PATH_INFO", "/"))
    status, body = ("200 OK", handler()) if handler else ("404 Not Found", {"error": "not found"})
    data = json.dumps(body).encode()
    start_response(status, [("Content-Type", "application/json"), ("Content-Length", str(len(data)))])
    return [data]

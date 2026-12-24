"""PatchProof sample container app: a tiny WSGI service with a health endpoint.

Served by gunicorn (see the Dockerfile). The image is built on an intentionally older
base image so Inspector and Grype have real OS-package findings; Phase 3 rebuilds it on
a patched base and shows those findings leave the scan.
"""

import json
import os
import platform

VERSION = os.environ.get("APP_VERSION", "dev")

ROUTES = {
    "/": lambda: {"service": "patchproof-app", "health": "/health"},
    "/health": lambda: {"status": "ok", "version": VERSION, "python": platform.python_version()},
}


def app(environ, start_response):
    handler = ROUTES.get(environ.get("PATH_INFO", "/"))
    status, body = ("200 OK", handler()) if handler else ("404 Not Found", {"error": "not found"})
    data = json.dumps(body).encode()
    start_response(status, [("Content-Type", "application/json"), ("Content-Length", str(len(data)))])
    return [data]

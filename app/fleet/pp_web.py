#!/usr/bin/env python3
"""PatchProof sample web app for the EC2 fleet.

Standard library only, so it runs on every fleet OS with the system Python
(3.9 on Amazon Linux 2023 and RHEL 9, 3.10 on Ubuntu 22.04, 3.12 on 24.04).
GET /health answers 200 with a small JSON body; Phase 3 calls it through SSM
after patching to decide whether a host is healthy.
"""

import json
import os
import platform
import socket
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STARTED = time.time()


def os_name():
    """PRETTY_NAME from /etc/os-release, or the kernel name if it is missing."""
    try:
        with open("/etc/os-release", encoding="utf-8") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return platform.system()


def health_body():
    return {
        "status": "ok",
        "name": os.environ.get("PP_NAME", socket.gethostname()),
        "os": os_name(),
        "kernel": platform.release(),
        "uptime_s": int(time.time() - STARTED),
    }


def route(path):
    """Return (status, body) for a GET path."""
    if path in ("/health", "/health/"):
        return 200, health_body()
    if path == "/":
        return 200, {"service": "patchproof-fleet-web", "health": "/health"}
    return 404, {"error": "not found"}


class Handler(BaseHTTPRequestHandler):
    server_version = "pp-web"
    sys_version = ""

    def do_GET(self):  # noqa: N802 (name required by BaseHTTPRequestHandler)
        status, body = route(self.path.split("?", 1)[0])
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):  # quiet: journald gets one line per request
        print("%s %s" % (self.address_string(), fmt % args), flush=True)


def main():
    port = int(os.environ.get("PP_PORT", "8080"))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()

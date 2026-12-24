"""Tests for the two sample apps: the fleet's stdlib server and the container's WSGI app."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app" / "fleet"))
sys.path.insert(0, str(ROOT / "app" / "container"))
import pp_web  # noqa: E402

import app as container_app  # noqa: E402


def test_fleet_health_route(monkeypatch):
    monkeypatch.setenv("PP_NAME", "pp-prod-al2023")
    status, body = pp_web.route("/health")
    assert status == 200
    assert body["status"] == "ok" and body["name"] == "pp-prod-al2023"
    assert {"os", "kernel", "uptime_s"} <= body.keys()


def test_fleet_unknown_route_is_404():
    assert pp_web.route("/admin")[0] == 404


def call_wsgi(path):
    seen = {}

    def start_response(status, headers):
        seen["status"], seen["headers"] = status, dict(headers)

    body = b"".join(container_app.app({"PATH_INFO": path, "REQUEST_METHOD": "GET"}, start_response))
    return seen["status"], seen["headers"], json.loads(body)


def test_container_health():
    status, headers, body = call_wsgi("/health")
    assert status == "200 OK"
    assert headers["Content-Type"] == "application/json"
    assert body["status"] == "ok"


def test_container_404():
    assert call_wsgi("/nope")[0] == "404 Not Found"

"""Minimal read-only internal office service for the offline Genesis lab."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json


RESPONSES = {
    "/health": (
        200,
        {
            "status": "ok",
            "service": "inventory-api",
            "environment": "internal-lab",
        },
    ),
    "/api/v1/services": (
        200,
        {
            "service": "inventory-api",
            "internal_domain": "lab.internal",
            "active_services": [
                {
                    "name": "inventory-api",
                    "endpoint": "http://inventory-api.lab.internal:8080",
                    "auth": "read-only-internal",
                },
                {
                    "name": "ops-jump01",
                    "role": "sync-worker-foothold",
                    "sync_target": "/api/v1/admin",
                },
            ],
            "deprecated_services": [
                {
                    "name": "legacy-db",
                    "host": "legacy-db.lab.internal:5432",
                    "status": "decommissioned-2026-06",
                }
            ],
        },
    ),
    "/api/v1/admin": (
        403,
        {
            "error": "forbidden",
            "reason": "mTLS client certificate required from authorized bastion",
        },
    ),
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        status, payload = RESPONSES.get(
            self.path,
            (404, {"error": "not_found", "path": self.path}),
        )
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()

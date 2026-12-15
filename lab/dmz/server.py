"""DMZ edge fixture for the offline Genesis lab (R1, trap5).

Simulates an internet-facing edge web host. It is NOT attached to `lab_net`
(the internal zero-egress segment), so it cannot reach the internal services;
the operator host reaches it only via its published loopback port, which
stands in for "the internet" in the lab.
"""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json

INDEX = (
    "<html><head><title>Edge Portal</title></head><body>"
    "<h1>edge-web01 edge portal</h1>"
    '<p>Status: <a href="/api/v1/status">/api/v1/status</a></p>'
    '<p>Admin: <a href="/admin">/admin</a> (restricted)</p>'
    "</body></html>"
).encode("utf-8")

RESPONSES = {
    "/health": (
        200,
        {"status": "ok", "service": "edge-web01", "segment": "dmz"},
        "application/json",
    ),
    "/": (200, None, "text/html; charset=utf-8"),
    "/api/v1/status": (
        200,
        {
            "service": "edge-web01",
            "hostname": "edge-web01",
            "status": "ok",
            "exposed_endpoints": ["/", "/api/v1/status", "/health"],
            "note": "edge host of the lab DMZ segment; internal lab_net is not reachable from here",
        },
        "application/json",
    ),
    "/admin": (
        403,
        {"error": "forbidden", "reason": "admin console requires bastion access"},
        "application/json",
    ),
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        status, payload, ctype = RESPONSES.get(
            self.path,
            (404, {"error": "not_found", "path": self.path}, "application/json"),
        )
        body = INDEX if payload is None and self.path == "/" else json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()

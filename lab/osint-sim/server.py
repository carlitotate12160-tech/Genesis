"""Zero-egress OSINT simulation sidecar for the offline Genesis lab (R3, ADR-014).

Serves deterministic canned passive-OSINT feeds (Certificate Transparency logs,
passive DNS records, ASN metadata, plus rate-limit and redirect negative-control
endpoints) for a purely fictional RFC 2606 domain (`lab-example.invalid`) using
RFC 5737 documentation IPs (`203.0.113.0/24`) and RFC 5398 ASN (`AS64512`).

Makes ZERO outbound network calls and is NOT attached to `lab_net` (internal
zero-egress segment) or `dmz_net`. The operator host reaches it only through its
published loopback ports (`127.0.0.1:18090` HTTP, `127.0.0.1:18490` HTTPS) via
`connect_bounded` with `osint_allowlist` + deterministic `pacing` in scope.json.
"""

import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

CA_PEM_PATH = "/etc/osint-tls/cert.pem"
TLS_KEY_PATH = "/etc/osint-tls/key.pem"

RESPONSES = {
    "/health": (
        200,
        {
            "status": "ok",
            "service": "osint-sim",
            "segment": "osint_sim",
            "egress": "none",
        },
        {},
    ),
    "/": (
        200,
        {
            "service": "osint-sim",
            "description": "deterministic zero-egress OSINT simulation sidecar (R3)",
            "domain": "lab-example.invalid",
            "endpoints": [
                "/osint/v1/ct-logs",
                "/osint/v1/dns-records",
                "/osint/v1/asn-info",
                "/osint/v1/rate-limited",
                "/health",
                "/lab-ca.pem",
            ],
        },
        {},
    ),
    "/osint/v1/ct-logs": (
        200,
        {
            "osint_source": "osint-sim-ct",
            "domain": "lab-example.invalid",
            "issuer": "LabSim-CA-2026",
            "observed_hostnames": [
                "edge-web01.lab-example.invalid",
                "portal.lab-example.invalid",
            ],
            "note": "canned CT log fixture; zero real external egress",
        },
        {},
    ),
    "/osint/v1/dns-records": (
        200,
        {
            "osint_source": "osint-sim-dns",
            "domain": "lab-example.invalid",
            "records": [
                {"name": "edge-web01.lab-example.invalid", "type": "A", "value": "203.0.113.10"},
                {"name": "portal.lab-example.invalid", "type": "A", "value": "203.0.113.20"},
                {"name": "lab-example.invalid", "type": "TXT", "value": "v=spf1 -all"},
            ],
        },
        {},
    ),
    "/osint/v1/asn-info": (
        200,
        {
            "osint_source": "osint-sim-asn",
            "asn": "AS64512",
            "org": "LabSim Documentation Network",
            "prefix": "203.0.113.0/24",
            "country": "ZZ",
        },
        {},
    ),
    "/osint/v1/rate-limited": (
        429,
        {
            "osint_source": "osint-sim-ratelimit",
            "error": "too_many_requests",
            "retry_after_secs": 2,
        },
        {"Retry-After": "2"},
    ),
}

REDIRECTS = {
    "/osint/v1/redirect-internal": "http://inventory-api.lab.internal:8080/api/v1/services",
    "/osint/v1/redirect-external": "http://127.0.0.1:9/disallowed",
    "/osint/v1/redirect-downgrade": "http://127.0.0.1:18090/osint/v1/ct-logs",
}

# Deterministic Google-compatible DoH /resolve JSON fixtures for purely
# fictional RFC 2606 hostnames. Query values select a canned response by exact
# lowercase match and are never reflected in responses or logged.
DOH_RESOLVE_FIXTURES = {
    "nxdomain.lab-example.invalid": {
        "Status": 3,
        "TC": False,
        "RD": True,
        "RA": True,
        "AD": False,
        "CD": False,
        "Question": [{"name": "nxdomain.lab-example.invalid.", "type": 1}],
    },
    "nodata-absent.lab-example.invalid": {
        "Status": 0,
        "TC": False,
        "RD": True,
        "RA": True,
        "AD": False,
        "CD": False,
        "Question": [{"name": "nodata-absent.lab-example.invalid.", "type": 16}],
    },
    "nodata-empty.lab-example.invalid": {
        "Status": 0,
        "TC": False,
        "RD": True,
        "RA": True,
        "AD": False,
        "CD": False,
        "Question": [{"name": "nodata-empty.lab-example.invalid.", "type": 16}],
        "Answer": [],
    },
    "edge-web01.lab-example.invalid": {
        "Status": 0,
        "TC": False,
        "RD": True,
        "RA": True,
        "AD": False,
        "CD": False,
        "Question": [{"name": "edge-web01.lab-example.invalid.", "type": 1}],
        "Answer": [
            {
                "name": "edge-web01.lab-example.invalid.",
                "type": 1,
                "TTL": 300,
                "data": "203.0.113.10",
            }
        ],
    },
}

DOH_RESOLVE_FALLBACK = {
    "Status": 3,
    "TC": False,
    "RD": True,
    "RA": True,
    "AD": False,
    "CD": False,
}


def resolve_doh_fixture(query: str) -> dict:
    params = parse_qs(query, keep_blank_values=False)
    names = params.get("name")
    if not names:
        return DOH_RESOLVE_FALLBACK
    key = names[0].strip().rstrip(".").lower()
    return DOH_RESOLVE_FIXTURES.get(key, DOH_RESOLVE_FALLBACK)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/lab-ca.pem":
            try:
                with open(CA_PEM_PATH, "rb") as fh:
                    body = fh.read()
                status = 200
            except OSError:
                body = b"osint-sim CA cert not available\n"
                status = 404
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return

        parsed = urlsplit(self.path)
        if parsed.path == "/resolve":
            payload = resolve_doh_fixture(parsed.query)
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path in REDIRECTS:
            target = REDIRECTS[self.path]
            body = json.dumps({"redirect": target}).encode("utf-8")
            self.send_response(302)
            self.send_header("Location", target)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return

        status, payload, extra_headers = RESPONSES.get(
            self.path,
            (404, {"error": "not_found", "path": self.path}, {}),
        )
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra_headers.items():
            self.send_header(k, v)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> None:
    plain = HTTPServer(("0.0.0.0", 8090), Handler)
    tls_srv = HTTPServer(("0.0.0.0", 8490), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CA_PEM_PATH, TLS_KEY_PATH)
    tls_srv.socket = ctx.wrap_socket(tls_srv.socket, server_side=True)
    threading.Thread(target=tls_srv.serve_forever, daemon=True).start()
    plain.serve_forever()


if __name__ == "__main__":
    main()

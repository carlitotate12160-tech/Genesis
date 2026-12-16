"""DMZ edge fixture for the offline Genesis lab (R1 plain HTTP, R2 HTTPS).

Simulates an internet-facing edge web host. It is NOT attached to `lab_net`
(the internal zero-egress segment), so it cannot reach the internal services;
the operator host reaches it only via its published loopback ports, which
stand in for "the internet" in the lab.

R2 (ADR-013): the same handler serves plain HTTP on 8080 and TLS on 8443 with
a self-signed ECDSA cert generated at image build time (never committed). The
public cert is exposed at `/lab-ca.pem` so lab runs can pin it via
`scope.json` `tls_ca_path`.
"""

import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

CA_PEM_PATH = "/etc/dmz-tls/cert.pem"
TLS_KEY_PATH = "/etc/dmz-tls/key.pem"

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
            "exposed_endpoints": ["/", "/api/v1/status", "/health", "/lab-ca.pem"],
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
        if self.path == "/lab-ca.pem":
            # Public self-signed cert so lab clients can pin it (tls_ca_path).
            try:
                with open(CA_PEM_PATH, "rb") as fh:
                    body = fh.read()
                status = 200
            except OSError:
                body = b"lab CA cert not available\n"
                status = 404
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/big-chunked":
            # S14 (ADR-016): >9216 bytes of valid chunked body (16 KiB) to hit CapStop.
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            try:
                for i in range(16):
                    prefix = f"chunk-{i:02d}:".encode("ascii")
                    payload = prefix + b"A" * (1024 - len(prefix))
                    self.wfile.write(b"400\r\n" + payload + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            self.close_connection = True
            return
        if self.path == "/truncated-chunk":
            # S14 negative control: closes mid-chunk well below the 9216-byte cap.
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            try:
                self.wfile.write(b"400\r\n" + b"X" * 64)
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            self.close_connection = True
            return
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


def main() -> None:
    plain = HTTPServer(("0.0.0.0", 8080), Handler)
    tls_srv = HTTPServer(("0.0.0.0", 8443), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CA_PEM_PATH, TLS_KEY_PATH)
    tls_srv.socket = ctx.wrap_socket(tls_srv.socket, server_side=True)
    threading.Thread(target=tls_srv.serve_forever, daemon=True).start()
    plain.serve_forever()


if __name__ == "__main__":
    main()

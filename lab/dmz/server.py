"""DMZ edge fixture for the offline Genesis lab (R1 plain HTTP, R2 HTTPS, S19 DNS/TLS).

Simulates an internet-facing edge web host. It is NOT attached to `lab_net`
(the internal zero-egress segment), so it cannot reach the internal services;
the operator host reaches it only via its published loopback ports, which
stand in for "the internet" in the lab.

R2 (ADR-013): the same handler serves plain HTTP on 8080 and TLS on 8443 with
a self-signed ECDSA cert generated at image build time (never committed). The
public cert is exposed at `/lab-ca.pem` so lab runs can pin it via
`scope.json` `tls_ca_path`.

S19 (ADR-027): adds a separate TLS listener on 8444 (DNS SANs only, no IP SAN;
public cert at `/s19-ca.pem`), a shared locked S19 request counter at
`/s19/count`, S19 Host/redirect routes (`/s19/host`, `/s19/redirect-in`,
`/s19/redirect-out`), and a non-root UDP+TCP DNS fixture on container port 1053
(zero forwarding, zero external contact).
"""

import json
import socket
import ssl
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CA_PEM_PATH = "/etc/dmz-tls/cert.pem"
TLS_KEY_PATH = "/etc/dmz-tls/key.pem"
S19_CA_PEM_PATH = "/etc/dmz-tls/s19-cert.pem"
S19_TLS_KEY_PATH = "/etc/dmz-tls/s19-key.pem"

S19_HOST_MARKER = "s19-dmz-host-marker"
S19_COUNTER_LOCK = threading.Lock()
S19_COUNTER = 0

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

# DNS wire constants (RFC 1035).
DNS_TYPE_A = 1
DNS_TYPE_NS = 2
DNS_TYPE_CNAME = 5
DNS_CLASS_IN = 1
DNS_RCODE_NOERROR = 0
DNS_RCODE_FORMERR = 1
DNS_RCODE_NXDOMAIN = 3
DNS_RCODE_REFUSED = 5
DNS_MAX_PACKET = 4096

# Authoritative static lab DNS records:
# name -> (answers, authority, additional), each record is (owner, rtype, ttl, value)
DNS_A_RECORDS = {
    "api.s19.invalid": ("127.0.0.1", 60),
    "deep.api.s19.invalid": ("127.0.0.1", 60),
    "xn--bcher-kva.s19.invalid": ("127.0.0.1", 60),
    "a.s19.invalid": ("127.0.0.1", 60),
    "b.s19.invalid": ("127.0.0.1", 60),
    "expired.s19.invalid": ("127.0.0.1", 1),
    "service.outside.invalid": ("127.0.0.1", 60),
    "ns.outside.invalid": ("127.0.0.1", 60),
    "inventory-api.lab.internal": ("10.219.0.2", 60),
    "short.lab.internal": ("10.219.0.2", 1),
}

DNS_CNAME_RECORDS = {
    "alias.s19.invalid": ("api.s19.invalid", 60),
    "external.s19.invalid": ("service.outside.invalid", 60),
}

DNS_NS_DELEGATED = {
    "delegated.s19.invalid": ("ns.outside.invalid", 60, "127.0.0.1"),
}


def increment_s19_counter() -> int:
    global S19_COUNTER
    with S19_COUNTER_LOCK:
        S19_COUNTER += 1
        return S19_COUNTER


def snapshot_s19_counter() -> int:
    with S19_COUNTER_LOCK:
        return S19_COUNTER


def is_valid_s19_host(raw_host: str) -> bool:
    host = raw_host.strip()
    if not host or any(c.isspace() for c in host):
        return False
    if host.startswith("["):
        return False
    if ":" in host:
        name, port_str = host.rsplit(":", 1)
        if not port_str.isdigit():
            return False
    else:
        name = host
    name = name.rstrip(".").lower()
    if name == "s19.invalid":
        return True
    if not name.endswith(".s19.invalid"):
        return False
    prefix = name[: -len(".s19.invalid")]
    labels = prefix.split(".")
    return all(
        label
        and not label.startswith("-")
        and not label.endswith("-")
        and all(ch.isalnum() or ch == "-" for ch in label)
        for label in labels
    )


def encode_dns_name(name: str) -> bytes:
    cleaned = name.strip().rstrip(".").lower()
    if not cleaned:
        return b"\x00"
    out = bytearray()
    for label in cleaned.split("."):
        encoded = label.encode("ascii")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def encode_rr(owner: str, rtype: int, ttl: int, value: str) -> bytes:
    owner_wire = encode_dns_name(owner)
    if rtype == DNS_TYPE_A:
        rdata = socket.inet_aton(value)
    elif rtype in (DNS_TYPE_CNAME, DNS_TYPE_NS):
        rdata = encode_dns_name(value)
    else:
        raise ValueError(f"unsupported rtype {rtype}")
    return owner_wire + struct.pack("!HHIH", rtype, DNS_CLASS_IN, ttl, len(rdata)) + rdata


def parse_dns_question(packet: bytes) -> tuple[int, int, str, int, int, bytes] | None:
    if len(packet) < 12:
        return None
    txid, flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if (flags & 0x8000) != 0 or qdcount != 1:
        return None
    offset = 12
    labels: list[str] = []
    total_len = 0
    while offset < len(packet):
        length = packet[offset]
        offset += 1
        if length == 0:
            break
        if length > 63 or (length & 0xC0) != 0:
            return None
        if offset + length > len(packet):
            return None
        label_bytes = packet[offset : offset + length]
        try:
            label = label_bytes.decode("ascii")
        except UnicodeDecodeError:
            return None
        labels.append(label)
        offset += length
        total_len += length + 1
        if total_len > 255:
            return None
    else:
        return None
    if offset + 4 > len(packet):
        return None
    qtype, qclass = struct.unpack("!HH", packet[offset : offset + 4])
    question_wire = packet[12 : offset + 4]
    return txid, flags, ".".join(labels).lower(), qtype, qclass, question_wire


def build_dns_response(packet: bytes) -> bytes | None:
    parsed = parse_dns_question(packet)
    if parsed is None:
        if len(packet) < 2:
            return None
        txid = struct.unpack("!H", packet[:2])[0]
        return struct.pack("!HHHHHH", txid, 0x8000 | DNS_RCODE_FORMERR, 0, 0, 0, 0)
    txid, req_flags, qname, qtype, qclass, question_wire = parsed
    rd = req_flags & 0x0100
    base_flags = 0x8400 | rd  # QR=1, AA=1, TC=0, RA=0

    if qclass != DNS_CLASS_IN:
        header = struct.pack("!HHHHHH", txid, base_flags | DNS_RCODE_REFUSED, 1, 0, 0, 0)
        return header + question_wire

    answers: list[tuple[str, int, int, str]] = []
    authorities: list[tuple[str, int, int, str]] = []
    additionals: list[tuple[str, int, int, str]] = []
    known = False

    if qname in DNS_NS_DELEGATED:
        known = True
        ns_host, ttl, a_ip = DNS_NS_DELEGATED[qname]
        if qtype == DNS_TYPE_A:
            answers.append((qname, DNS_TYPE_A, ttl, a_ip))
            authorities.append((qname, DNS_TYPE_NS, ttl, ns_host))
            ns_ip, ns_ttl = DNS_A_RECORDS[ns_host]
            additionals.append((ns_host, DNS_TYPE_A, ns_ttl, ns_ip))
        elif qtype == DNS_TYPE_NS:
            answers.append((qname, DNS_TYPE_NS, ttl, ns_host))
            ns_ip, ns_ttl = DNS_A_RECORDS[ns_host]
            additionals.append((ns_host, DNS_TYPE_A, ns_ttl, ns_ip))
    elif qname in DNS_CNAME_RECORDS:
        known = True
        target, ttl = DNS_CNAME_RECORDS[qname]
        if qtype in (DNS_TYPE_A, DNS_TYPE_CNAME):
            answers.append((qname, DNS_TYPE_CNAME, ttl, target))
            if qtype == DNS_TYPE_A and target in DNS_A_RECORDS:
                target_ip, target_ttl = DNS_A_RECORDS[target]
                answers.append((target, DNS_TYPE_A, target_ttl, target_ip))
    elif qname in DNS_A_RECORDS:
        known = True
        ip_str, ttl = DNS_A_RECORDS[qname]
        if qtype == DNS_TYPE_A:
            answers.append((qname, DNS_TYPE_A, ttl, ip_str))

    rcode = DNS_RCODE_NOERROR if known else DNS_RCODE_NXDOMAIN
    header = struct.pack(
        "!HHHHHH",
        txid,
        base_flags | rcode,
        1,
        len(answers),
        len(authorities),
        len(additionals),
    )
    body = bytearray(header)
    body.extend(question_wire)
    for rec in answers + authorities + additionals:
        body.extend(encode_rr(*rec))
    return bytes(body)


def serve_dns_udp(bind_addr: tuple[str, int]) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(bind_addr)
    while True:
        try:
            data, peer = sock.recvfrom(DNS_MAX_PACKET)
            resp = build_dns_response(data)
            if resp is not None:
                sock.sendto(resp, peer)
        except OSError:
            continue


def handle_dns_tcp_client(conn: socket.socket) -> None:
    try:
        conn.settimeout(2.0)
        len_buf = bytearray()
        while len(len_buf) < 2:
            chunk = conn.recv(2 - len(len_buf))
            if not chunk:
                return
            len_buf.extend(chunk)
        msg_len = struct.unpack("!H", bytes(len_buf))[0]
        if msg_len == 0 or msg_len > DNS_MAX_PACKET:
            return
        payload = bytearray()
        while len(payload) < msg_len:
            chunk = conn.recv(msg_len - len(payload))
            if not chunk:
                return
            payload.extend(chunk)
        resp = build_dns_response(bytes(payload))
        if resp is not None:
            conn.sendall(struct.pack("!H", len(resp)) + resp)
    except OSError:
        return
    finally:
        try:
            conn.close()
        except OSError:
            pass


def serve_dns_tcp(bind_addr: tuple[str, int]) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(bind_addr)
    sock.listen(32)
    while True:
        try:
            conn, _ = sock.accept()
            threading.Thread(
                target=handle_dns_tcp_client, args=(conn,), daemon=True
            ).start()
        except OSError:
            continue


class Handler(BaseHTTPRequestHandler):
    def _send_cert(self, cert_path: str, missing_msg: bytes) -> None:
        try:
            with open(cert_path, "rb") as fh:
                body = fh.read()
            status = 200
        except OSError:
            body = missing_msg
            status = 404
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/lab-ca.pem":
            self._send_cert(CA_PEM_PATH, b"lab CA cert not available\n")
            return
        if self.path == "/s19-ca.pem":
            self._send_cert(S19_CA_PEM_PATH, b"s19 CA cert not available\n")
            return
        if self.path == "/s19/count":
            count = snapshot_s19_counter()
            body = json.dumps({"count": count}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/s19/host":
            hit = increment_s19_counter()
            raw_host = self.headers.get("Host", "")
            if is_valid_s19_host(raw_host):
                status = 200
                payload = {
                    "host": raw_host,
                    "marker": S19_HOST_MARKER,
                    "hit": hit,
                }
            else:
                status = 421
                payload = {
                    "error": "misdirected_request",
                    "host": raw_host,
                }
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/s19/redirect-in":
            increment_s19_counter()
            self.send_response(302)
            self.send_header("Location", "http://deep.api.s19.invalid:18080/s19/host")
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            return
        if self.path == "/s19/redirect-out":
            increment_s19_counter()
            self.send_response(302)
            self.send_header("Location", "http://outside.invalid:18080/s19/host")
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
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
        body = (
            INDEX
            if payload is None and self.path == "/"
            else json.dumps(payload).encode("utf-8")
        )
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> None:
    plain = ThreadingHTTPServer(("0.0.0.0", 8080), Handler)

    tls_srv = ThreadingHTTPServer(("0.0.0.0", 8443), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CA_PEM_PATH, TLS_KEY_PATH)
    tls_srv.socket = ctx.wrap_socket(tls_srv.socket, server_side=True)

    s19_tls_srv = ThreadingHTTPServer(("0.0.0.0", 8444), Handler)
    s19_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    s19_ctx.load_cert_chain(S19_CA_PEM_PATH, S19_TLS_KEY_PATH)
    s19_tls_srv.socket = s19_ctx.wrap_socket(s19_tls_srv.socket, server_side=True)

    threading.Thread(target=tls_srv.serve_forever, daemon=True).start()
    threading.Thread(target=s19_tls_srv.serve_forever, daemon=True).start()
    threading.Thread(target=serve_dns_udp, args=(("0.0.0.0", 1053),), daemon=True).start()
    threading.Thread(target=serve_dns_tcp, args=(("0.0.0.0", 1053),), daemon=True).start()
    plain.serve_forever()


if __name__ == "__main__":
    main()

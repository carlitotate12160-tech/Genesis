# Pinned by immutable digest for reproducible offline lab builds (same base as dmz/internal-svc).
FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc

# openssl is build-time only: generates a self-signed ECDSA cert for the
# optional HTTPS endpoint of the R3 OSINT simulation sidecar (ADR-014).
# Cert/key live only in this image layer, never in the repo; public cert is
# served at /lab-ca.pem for lab runs.
RUN apk add --no-cache python3 openssl \
    && adduser -D -u 1000 -s /sbin/nologin svcuser \
    && mkdir -p /etc/osint-tls \
    && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout /etc/osint-tls/key.pem -out /etc/osint-tls/cert.pem -days 3650 \
        -subj "/CN=osint-sim" \
        -addext "basicConstraints=critical,CA:FALSE" \
        -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
        -addext "extendedKeyUsage=serverAuth" \
        -addext "subjectAltName=DNS:osint-sim,IP:127.0.0.1" \
    && chown svcuser:svcuser /etc/osint-tls/key.pem \
    && chmod 0644 /etc/osint-tls/cert.pem \
    && chmod 0400 /etc/osint-tls/key.pem

COPY server.py /opt/osint-sim/server.py
RUN chmod 0555 /opt/osint-sim/server.py

USER svcuser
EXPOSE 8090 8490

ENTRYPOINT ["python3", "/opt/osint-sim/server.py"]

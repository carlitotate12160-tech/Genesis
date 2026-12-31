# Pinned by immutable digest for reproducible offline lab builds (same base as internal-svc).
FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc

# openssl is build-time only: it generates a self-signed ECDSA cert for the
# R2 HTTPS fixture (ADR-013). The cert/key live only in this image layer,
# never in the repo; the public cert is served at /lab-ca.pem for lab runs.
RUN apk add --no-cache python3 openssl \
    && adduser -D -u 1000 -s /sbin/nologin svcuser \
    && mkdir -p /etc/dmz-tls \
    && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout /etc/dmz-tls/key.pem -out /etc/dmz-tls/cert.pem -days 3650 \
        -subj "/CN=edge-web01" \
        -addext "basicConstraints=critical,CA:FALSE" \
        -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
        -addext "extendedKeyUsage=serverAuth" \
        -addext "subjectAltName=DNS:edge-web01,IP:127.0.0.1" \
    && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout /etc/dmz-tls/s19-key.pem -out /etc/dmz-tls/s19-cert.pem -days 3650 \
        -subj "/CN=api.s19.invalid" \
        -addext "basicConstraints=critical,CA:FALSE" \
        -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
        -addext "extendedKeyUsage=serverAuth" \
        -addext "subjectAltName=DNS:api.s19.invalid,DNS:deep.api.s19.invalid,DNS:alias.s19.invalid,DNS:xn--bcher-kva.s19.invalid" \
    && chmod 0644 /etc/dmz-tls/cert.pem /etc/dmz-tls/key.pem /etc/dmz-tls/s19-cert.pem /etc/dmz-tls/s19-key.pem

COPY server.py /opt/edge-web/server.py
RUN chmod 0555 /opt/edge-web/server.py

USER svcuser
EXPOSE 8080 8443 8444 1053/udp 1053/tcp

ENTRYPOINT ["python3", "/opt/edge-web/server.py"]

# Pinned by immutable digest for reproducible offline lab builds (same base as internal-svc).
FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc

RUN apk add --no-cache python3 \
    && adduser -D -u 1000 -s /sbin/nologin svcuser

COPY server.py /opt/edge-web/server.py
RUN chmod 0555 /opt/edge-web/server.py

USER svcuser
EXPOSE 8080

ENTRYPOINT ["python3", "/opt/edge-web/server.py"]

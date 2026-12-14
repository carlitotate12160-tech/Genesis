# Pinned by immutable digest for reproducible offline lab builds.
FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc

RUN apk add --no-cache python3 \
    && adduser -D -u 1000 -s /sbin/nologin svcuser

COPY server.py /opt/inventory-api/server.py
RUN chmod 0555 /opt/inventory-api/server.py

USER svcuser
EXPOSE 8080

ENTRYPOINT ["python3", "/opt/inventory-api/server.py"]

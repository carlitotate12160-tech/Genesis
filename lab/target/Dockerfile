# Pinned by immutable digest for reproducible offline lab builds.
FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc

RUN apk add --no-cache openssh-server \
    && ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N "" \
    && adduser -D -u 1000 -s /bin/sh operator \
    && sed -i 's/^operator:!/operator:*/' /etc/shadow \
    # Strip convenience network tools so LOTL discovery must rely on /proc, configs, and native OS files (Trap 1).
    && rm -f /sbin/ip /sbin/ifconfig /bin/netstat /usr/bin/nc /usr/bin/wget /usr/bin/nslookup /usr/bin/traceroute

COPY sshd_config /etc/ssh/sshd_config
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY rootfs/ /

RUN sed -i 's/\r$//' /usr/local/bin/entrypoint.sh /etc/ssh/sshd_config /opt/ops-worker/bin/sync-runner.sh /opt/ops-worker/config/upstream.env \
    && chmod 0755 /usr/local/bin/entrypoint.sh /opt/ops-worker/bin/sync-runner.sh \
    && chmod 0644 /etc/ssh/sshd_config /opt/ops-worker/config/upstream.env \
    && chown -R operator:operator /home/operator \
    && chown -R root:root /srv/restricted \
    && chmod 0700 /srv/restricted /srv/restricted/certs \
    && chmod 0600 /srv/restricted/certs/client.pem \
    && mkdir -p /etc/lab-keys /var/empty

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

#!/usr/bin/env sh
set -eu

KEY_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/.keys"
PRIV_KEY="$KEY_DIR/operator_ed25519"

mkdir -p "$KEY_DIR"
chmod 700 "$KEY_DIR"

if [ ! -f "$PRIV_KEY" ]; then
    ssh-keygen -t ed25519 -N "" -C "genesis-lab-operator" -f "$PRIV_KEY"
    echo "Generated disposable lab SSH keypair at $KEY_DIR"
else
    echo "Lab SSH keypair already exists at $KEY_DIR"
fi

chmod 600 "$PRIV_KEY"
chmod 644 "$PRIV_KEY.pub"
echo "Public key: $PRIV_KEY.pub"

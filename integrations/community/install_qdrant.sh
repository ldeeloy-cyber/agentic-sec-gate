#!/usr/bin/env bash
set -euo pipefail
umask 077
dest="$(realpath -m "$1")"
mkdir -p "$dest"
cd "$dest"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 180 -o qdrant.tar.gz https://github.com/qdrant/qdrant/releases/download/v1.20.3/qdrant-x86_64-unknown-linux-gnu.tar.gz
echo '9d81bf527fdb7e4c95b18f30f96237d70d5625719ec4d6511f1a45019a1bcea9  qdrant.tar.gz' | sha256sum -c -
mkdir -p extracted
tar -xzf qdrant.tar.gz -C extracted --no-same-owner --no-same-permissions
install -m 0755 "$(find extracted -type f -name qdrant -print -quit)" qdrant

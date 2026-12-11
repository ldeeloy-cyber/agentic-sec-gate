#!/usr/bin/env bash
set -euo pipefail
umask 077
dest="$(realpath -m "$1")"
mkdir -p "$dest"
cd "$dest"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 300 -o ollama.tar.zst https://github.com/ollama/ollama/releases/download/v0.40.21/ollama-linux-amd64.tar.zst
echo 'cd138f8e33433ad7d5c227859e7dc04f6333e69fb1ad1729da5d972602064d7b  ollama.tar.zst' | sha256sum -c -
tar --zstd -xf ollama.tar.zst --no-same-owner --no-same-permissions
test -x bin/ollama

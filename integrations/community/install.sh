#!/usr/bin/env bash
set -euo pipefail
dest="$(realpath -m "$1")"
mkdir -p "$dest"
cd "$dest"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 120 -o bao.tar.gz https://github.com/openbao/openbao/releases/download/v2.7.3/openbao_2.7.3_linux_amd64.tar.gz
echo '131df9a21cf3dd2dff47107110b369c9974cbdaa482bcbc723b81b3403c68ecd  bao.tar.gz' | sha256sum -c -
tar -tzf bao.tar.gz > archive-list.txt
mkdir -p extracted
tar -xzf bao.tar.gz -C extracted --no-same-owner --no-same-permissions
bin="$(find extracted -type f \( -name bao -o -name openbao \) -print -quit)"
test -n "$bin"
install -m 0755 "$bin" bao
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 120 -o opa https://github.com/open-policy-agent/opa/releases/download/v1.23.2/opa_linux_amd64
echo 'a5aa13e8cabb452a326dcf281158f716e3b8efcc80edd32e506d8aa119560c51  opa' | sha256sum -c -
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 120 -o cdx https://github.com/CycloneDX/cyclonedx-cli/releases/download/v0.33.1/cyclonedx-linux-x64
echo 'bfc8b2538da86fe239bc53658bbb63c1c8c510a293c1e6891aa5bea5d3c58746  cdx' | sha256sum -c -
chmod 0755 opa cdx

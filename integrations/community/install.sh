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

curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 120 -o collector.tar.gz https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/v0.166.0/otelcol-contrib_0.166.0_linux_amd64.tar.gz
echo '928cb39c115d428c53211818b7e33cd8b26810b8896dc74e0bd13b8d1457c391  collector.tar.gz' | sha256sum -c -
mkdir -p collector-extracted
tar -xzf collector.tar.gz -C collector-extracted --no-same-owner --no-same-permissions
install -m 0755 "$(find collector-extracted -type f -name otelcol-contrib -print -quit)" collector

curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 180 -o spire.tar.gz https://github.com/spiffe/spire/releases/download/v1.16.0/spire-1.16.0-linux-amd64-musl.tar.gz
echo '7bcf5e167151a1fc58293768462b44e155ba8784214582aefa6adf18c633d1d5  spire.tar.gz' | sha256sum -c -
mkdir -p spire-extracted
tar -xzf spire.tar.gz -C spire-extracted --no-same-owner --no-same-permissions
for binary in spire-server spire-agent; do
  install -m 0755 "$(find spire-extracted -type f -name "$binary" -print -quit)" "$binary"
done
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 180 -o keycloak.tar.gz https://github.com/keycloak/keycloak/releases/download/26.8.2/keycloak-26.8.2.tar.gz
echo 'dd124787283918bc597628887168333465ee2a811a389e0003569e52be7e487f  keycloak.tar.gz' | sha256sum -c -
tar -xzf keycloak.tar.gz --no-same-owner --no-same-permissions

curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 180 -o vault.zip https://releases.hashicorp.com/vault/2.2.2/vault_2.2.2_linux_amd64.zip
echo '5700edf139113609962fe371af7d2a53de8ecb720d545dc39b43de204515d3c4  vault.zip' | sha256sum -c -
unzip -q vault.zip vault
chmod 0755 vault

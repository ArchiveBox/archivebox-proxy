#!/usr/bin/env bash
set -euo pipefail

# Docker pulls images in dockerd, outside the runner step's environment.
# Apply the same CA and route to the service on this disposable hosted VM.
sudo install -m 0644 "$ARCHIVEBOX_PROXY_CA_CERT" /usr/local/share/ca-certificates/archivebox-proxy.crt
sudo update-ca-certificates
sudo install -d /run/systemd/system/docker.service.d
printf '[Service]\nEnvironment="HTTP_PROXY=%s" "HTTPS_PROXY=%s"\n' \
    "$HTTP_PROXY" "$HTTPS_PROXY" | sudo tee /run/systemd/system/docker.service.d/proxy.conf >/dev/null
sudo systemctl daemon-reload
sudo systemctl restart docker
test "$(docker info --format '{{.HTTPSProxy}}')" = "$HTTPS_PROXY"

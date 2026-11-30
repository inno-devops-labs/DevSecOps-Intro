#!/usr/bin/env bash
# Undo everything run-lab12.sh installed.   sudo bash labs/lab12/cleanup-lab12.sh
set -u
[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }
if command -v nerdctl >/dev/null; then
  nerdctl ps -aq | xargs -r nerdctl rm -f
  nerdctl rmi -f alpine:3.20 2>/dev/null
fi
rm -f /usr/local/bin/containerd-shim-kata-v2 /usr/local/bin/nerdctl
rm -rf /opt/kata /etc/kata-containers /run/kata-containers /tmp/lab12-target
echo "removed: /opt/kata /etc/kata-containers nerdctl shim symlink"
echo "containerd config was never modified; Docker untouched"

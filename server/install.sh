#!/usr/bin/env bash
# Install tools and arrange offline boot restore. No immediate rule changes.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
if ((EUID != 0)); then echo '请使用 root 安装' >&2; exit 1; fi
for cmd in nft systemctl systemd-run /usr/bin/python3; do command -v "$cmd" >/dev/null; done
/usr/bin/python3 -I -c 'import sys; sys.exit(0 if sys.version_info >= (3,9) else "需要 Python 3.9+")'
base=/opt/geo-gate
install -d -m 0755 "$base" "$base/server" /usr/local/sbin
install -d -m 0700 /var/lib/geo-gate
install -m 0644 extract_city_cidrs.py IP2REGION-LICENSE.txt "$base/"
install -m 0644 server/*.py server/regions.json server/AREA-LICENSE.txt "$base/server/"
install -m 0755 geoctl "$base/geoctl"
ln -sfn "$base/geoctl" /usr/local/sbin/geoctl
install -m 0644 server/systemd/*.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable geo-gate-restore.service
echo '已安装。首次部署前请执行 geoctl validate 和 geoctl check。'

#!/usr/bin/env bash
# Install tools and arrange offline boot restore. No immediate rule changes.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
if ((EUID != 0)); then echo '请使用 root 安装' >&2; exit 1; fi
for cmd in nft systemctl systemd-run /usr/bin/python3; do command -v "$cmd" >/dev/null; done
/usr/bin/python3 -I -c 'import sys; sys.exit(0 if sys.version_info >= (3,9) else "需要 Python 3.9+")'
exec /usr/bin/python3 -I geoctl _install

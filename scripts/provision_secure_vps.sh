#!/usr/bin/env bash
set -euo pipefail
# Execute on the new VPS after transferring only reviewed code and a verified archive.
# No SSH, package installation, firewall modification, or implicit network switch.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B "$SCRIPT_DIR/lib/secure_vps.py" "$@"

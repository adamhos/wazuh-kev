#!/bin/bash
# install.sh - Install the CISA KEV integration on a Wazuh manager.
# Run as root on the manager node.
set -euo pipefail

WAZUH_DIR="${WAZUH_DIR:-/var/ossec}"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: run as root." >&2
    exit 1
fi
if [ ! -d "${WAZUH_DIR}/integrations" ]; then
    echo "ERROR: ${WAZUH_DIR}/integrations not found. Is this a Wazuh manager?" >&2
    exit 1
fi

echo "[1/5] Installing integration scripts..."
install -o root -g wazuh -m 750 "${SRC_DIR}/custom-kev"     "${WAZUH_DIR}/integrations/custom-kev"
install -o root -g wazuh -m 750 "${SRC_DIR}/custom-kev.py"  "${WAZUH_DIR}/integrations/custom-kev.py"
install -o root -g wazuh -m 750 "${SRC_DIR}/kev_updater.py" "${WAZUH_DIR}/integrations/kev_updater.py"

echo "[2/5] Installing detection rules..."
install -o wazuh -g wazuh -m 660 "${SRC_DIR}/rules/kev_rules.xml" "${WAZUH_DIR}/etc/rules/kev_rules.xml"

echo "[3/5] Installing daily cron job (02:00 UTC)..."
install -o root -g root -m 644 "${SRC_DIR}/config/wazuh-kev.cron" /etc/cron.d/wazuh-kev

echo "[4/5] Performing initial KEV feed download..."
if "${WAZUH_DIR}/framework/python/bin/python3" "${WAZUH_DIR}/integrations/kev_updater.py"; then
    chgrp wazuh "${WAZUH_DIR}/integrations/kev_db.json"
    chmod 640 "${WAZUH_DIR}/integrations/kev_db.json"
    echo "    KEV database ready: ${WAZUH_DIR}/integrations/kev_db.json"
else
    echo "    WARNING: initial download failed (check ${WAZUH_DIR}/logs/kev_updater.log)." >&2
    echo "    The cron job will retry daily; the integration is a no-op until the DB exists." >&2
fi

echo "[5/5] Manual step required:"
echo
echo "  Add the contents of config/ossec.conf.snippet.xml inside <ossec_config>"
echo "  in ${WAZUH_DIR}/etc/ossec.conf, then restart the manager:"
echo
echo "      systemctl restart wazuh-manager"
echo
echo "Done."

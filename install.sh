#!/bin/bash
# install.sh - Install the CISA KEV sweep engine on a Wazuh manager.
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

echo "[1/4] Installing sweep engine..."
install -o root -g wazuh -m 750 "${SRC_DIR}/kev_sweeper.py" "${WAZUH_DIR}/integrations/kev_sweeper.py"
if [ ! -f "${WAZUH_DIR}/integrations/kev_sweeper.conf" ]; then
    install -o root -g wazuh -m 640 "${SRC_DIR}/config/kev_sweeper.conf.template" \
        "${WAZUH_DIR}/integrations/kev_sweeper.conf"
    SWEEPER_CONF_NEW=1
else
    SWEEPER_CONF_NEW=0
fi
if [ ! -f "${WAZUH_DIR}/integrations/kev_sweeper_ignore.conf" ]; then
    install -o root -g wazuh -m 640 "${SRC_DIR}/config/kev_sweeper_ignore.conf.template" \
        "${WAZUH_DIR}/integrations/kev_sweeper_ignore.conf"
fi

echo "[2/4] Installing detection rules..."
install -o wazuh -g wazuh -m 660 "${SRC_DIR}/rules/kev_rules.xml" "${WAZUH_DIR}/etc/rules/kev_rules.xml"

echo "[3/4] Installing cron schedule (every 15 minutes)..."
install -o root -g root -m 644 "${SRC_DIR}/config/wazuh-kev.cron" /etc/cron.d/wazuh-kev

echo "[4/4] Cleaning up v1 (integratord) architecture files, if present..."
for old in custom-kev custom-kev.py custom-kev.debug kev_updater.py; do
    if [ -f "${WAZUH_DIR}/integrations/${old}" ]; then
        rm -f "${WAZUH_DIR}/integrations/${old}"
        echo "    removed ${WAZUH_DIR}/integrations/${old}"
        V1_REMOVED=1
    fi
done

echo
echo "Manual steps:"
echo
echo "  1. Restart the manager to load the rules:"
echo "         systemctl restart wazuh-manager"
if [ "${V1_REMOVED:-0}" = "1" ]; then
    echo "     (v1 files were removed - FIRST delete the <integration>"
    echo "      custom-kev block from ${WAZUH_DIR}/etc/ossec.conf)"
fi
if [ "${SWEEPER_CONF_NEW}" = "1" ]; then
    echo "  2. Set indexer credentials in ${WAZUH_DIR}/integrations/kev_sweeper.conf"
    echo "     (until INDEXER_PASS is set, the sweep logs an error; the KEV feed"
    echo "      still refreshes on schedule)"
fi
echo "  3. Run the first sweep by hand and review the log:"
echo "         ${WAZUH_DIR}/framework/python/bin/python3 ${WAZUH_DIR}/integrations/kev_sweeper.py"
echo "         tail ${WAZUH_DIR}/logs/kev_sweeper.log"
echo
echo "Done."

#!/var/ossec/framework/python/bin/python3
"""
custom-kev.py - Wazuh integration: enrich Vulnerability Detector alerts with
CISA KEV (Known Exploited Vulnerabilities) data.

Invoked by wazuh-integratord for each alert matching the <integration>
block in ossec.conf. If the alert's CVE appears in the local KEV database
(maintained by kev_updater.py), an enriched event is injected back into
analysisd via the local queue socket, where rule 100210 raises it as a
Level 15 (Critical) alert.

Arguments (passed by wazuh-integratord):
    sys.argv[1] - path to a temp file containing the alert JSON
    sys.argv[2] - API key (unused, empty)
    sys.argv[3] - hook URL (unused, empty)
"""

import json
import os
import re
import socket
import sys
from datetime import datetime, timezone

WAZUH_DIR = os.environ.get("WAZUH_DIR", "/var/ossec")
KEV_DB_PATH = os.path.join(WAZUH_DIR, "integrations", "kev_db.json")
SOCKET_PATH = os.path.join(WAZUH_DIR, "queue", "sockets", "queue")
LOG_PATH = os.path.join(WAZUH_DIR, "logs", "integrations.log")

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

# Debug: create /var/ossec/integrations/custom-kev.debug (or set env) to
# get verbose lines in integrations.log.
DEBUG = os.environ.get("KEV_DEBUG") == "1" or os.path.exists(
    os.path.join(WAZUH_DIR, "integrations", "custom-kev.debug")
)


def log(message, force=False):
    if not (DEBUG or force):
        return
    try:
        with open(LOG_PATH, "a") as fh:
            ts = datetime.now(timezone.utc).strftime("%Y/%m/%d %H:%M:%S")
            fh.write(f"{ts} custom-kev: {message}\n")
    except OSError:
        pass


def load_alert(path):
    with open(path) as fh:
        return json.load(fh)


def load_kev_db():
    with open(KEV_DB_PATH) as fh:
        return json.load(fh)


def extract_cve(alert):
    """Pull the CVE ID out of a Vulnerability Detector alert."""
    data = alert.get("data", {})
    vulnerability = data.get("vulnerability", {})

    # 4.7- alerts use vulnerability.cve; the 4.8+ schema uses vulnerability.id
    cve = vulnerability.get("cve") or vulnerability.get("id") or data.get("cve")
    if not cve:
        # Fall back to scanning rule description / full_log for a CVE token.
        for candidate in (
            alert.get("rule", {}).get("description", ""),
            alert.get("full_log", ""),
        ):
            match = CVE_RE.search(candidate or "")
            if match:
                cve = match.group(0)
                break
    return cve.strip().upper() if cve else None


def build_enriched_event(alert, cve, kev_entry, db_meta):
    """Assemble the enriched event injected back into analysisd."""
    agent = alert.get("agent", {})
    vulnerability = alert.get("data", {}).get("vulnerability", {})
    package = vulnerability.get("package", {})

    return {
        "integration": "custom-kev",
        "kev": {
            "cve": cve,
            "vendor_project": kev_entry.get("vendorProject", ""),
            "product": kev_entry.get("product", ""),
            "vulnerability_name": kev_entry.get("vulnerabilityName", ""),
            "date_added": kev_entry.get("dateAdded", ""),
            "due_date": kev_entry.get("dueDate", ""),
            "required_action": kev_entry.get("requiredAction", ""),
            "short_description": kev_entry.get("shortDescription", ""),
            "known_ransomware_campaign_use": kev_entry.get(
                "knownRansomwareCampaignUse", "Unknown"
            ),
            "catalog_version": db_meta.get("catalog_version", "unknown"),
            "references": {
                "cisa_kev": (
                    "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
                ),
                "nvd": f"https://nvd.nist.gov/vuln/detail/{cve}",
            },
        },
        # Named 'original_vulnerability' (not 'vulnerability') so the stock
        # vulnerability-detector rules (23501+) don't capture this event
        # before the custom KEV rules can match it.
        "original_vulnerability": {
            "cve": cve,
            "title": vulnerability.get("title", ""),
            "severity": vulnerability.get("severity", ""),
            "cvss": vulnerability.get("cvss", {}),
            "package": {
                "name": package.get("name", ""),
                "version": package.get("version", ""),
                "architecture": package.get("architecture", ""),
            },
            "status": vulnerability.get("status", ""),
            "published": vulnerability.get("published", ""),
        },
        "asset": {
            "agent_id": agent.get("id", ""),
            "agent_name": agent.get("name", ""),
            "agent_ip": agent.get("ip", ""),
        },
        "source_alert": {
            "id": alert.get("id", ""),
            "rule_id": alert.get("rule", {}).get("id", ""),
            "rule_level": alert.get("rule", {}).get("level", ""),
            "description": alert.get("rule", {}).get("description", ""),
            "timestamp": alert.get("timestamp", ""),
        },
    }


def send_event(event, agent):
    """
    Inject the enriched event into analysisd through the local queue socket.

    Message format: '1:<location>:<json>' (1 = SYSLOG queue). The location
    embeds the originating agent so the resulting alert is attributed to
    the affected endpoint rather than the manager.
    """
    agent_id = agent.get("id")
    agent_name = agent.get("name")
    if agent_id and agent_name and agent_id != "000":
        location = "[{0}] ({1}) {2}->kev".format(
            agent_id, agent_name, agent.get("ip", "any")
        )
    else:
        location = "kev"
    # '|' escapes ':' inside location per the socket protocol.
    location = location.replace("|", "||").replace(":", "|:")

    message = f"1:{location}:{json.dumps(event)}"
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        sock.connect(SOCKET_PATH)
        sock.send(message.encode())
    finally:
        sock.close()


def main():
    if len(sys.argv) < 2:
        log("ERROR: no alert file argument supplied", force=True)
        return 2

    alert_path = sys.argv[1]
    try:
        alert = load_alert(alert_path)
    except (OSError, json.JSONDecodeError) as exc:
        log(f"ERROR: cannot read alert file {alert_path}: {exc}", force=True)
        return 3

    # Never process our own enriched alerts (loop guard).
    if alert.get("data", {}).get("integration") == "custom-kev":
        log("Ignoring self-generated KEV alert")
        return 0

    cve = extract_cve(alert)
    if not cve:
        log("No CVE found in alert, skipping")
        return 0

    # Don't escalate remediation events (package upgraded/removed).
    status = str(
        alert.get("data", {}).get("vulnerability", {}).get("status", "")
    ).lower()
    rule_desc = str(alert.get("rule", {}).get("description", "")).lower()
    if status == "solved" or "solved" in rule_desc:
        log(f"{cve} reported as solved, skipping")
        return 0

    try:
        db = load_kev_db()
    except (OSError, json.JSONDecodeError) as exc:
        log(f"ERROR: cannot load KEV database {KEV_DB_PATH}: {exc}", force=True)
        return 4

    kev_entry = db.get("vulnerabilities", {}).get(cve)
    if not kev_entry:
        log(f"{cve} not in KEV catalog, skipping")
        return 0

    event = build_enriched_event(alert, cve, kev_entry, db)
    try:
        send_event(event, alert.get("agent", {}))
    except OSError as exc:
        log(f"ERROR: cannot write to analysisd socket: {exc}", force=True)
        return 5

    log(
        f"KEV MATCH: {cve} on agent "
        f"{alert.get('agent', {}).get('name', 'unknown')} "
        f"(due {kev_entry.get('dueDate', 'n/a')})",
        force=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

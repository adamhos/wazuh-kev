#!/usr/bin/env python3
"""
Local smoke test for the custom-kev integration (no Wazuh install needed).

Builds a fake WAZUH_DIR in a temp directory containing a miniature KEV
database and a Unix datagram socket standing in for analysisd, runs
custom-kev.py against test/sample_vd_alert.json, and prints the enriched
event the integration would inject.

Usage:  python3 test/run_local_test.py
"""

import json
import os
import socket
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
INTEGRATION = os.path.join(REPO, "custom-kev.py")
SAMPLE_ALERT = os.path.join(HERE, "sample_vd_alert.json")

FAKE_KEV_DB = {
    "catalog_version": "2026.07.21",
    "date_released": "2026-07-21T00:00:00.000Z",
    "fetched_at": "2026-07-21T02:00:05+00:00",
    "count": 1,
    "vulnerabilities": {
        "CVE-2021-44228": {
            "vendorProject": "Apache",
            "product": "Log4j2",
            "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
            "dateAdded": "2021-12-10",
            "shortDescription": (
                "Apache Log4j2 contains a vulnerability where JNDI features "
                "do not protect against attacker-controlled JNDI-related "
                "endpoints, allowing remote code execution."
            ),
            "requiredAction": "Apply updates per vendor instructions.",
            "dueDate": "2021-12-24",
            "knownRansomwareCampaignUse": "Known",
            "notes": "",
            "cwes": ["CWE-20", "CWE-400", "CWE-502"],
        }
    },
}


def main():
    with tempfile.TemporaryDirectory() as wazuh_dir:
        # Fake Wazuh layout
        os.makedirs(os.path.join(wazuh_dir, "integrations"))
        os.makedirs(os.path.join(wazuh_dir, "queue", "sockets"))
        os.makedirs(os.path.join(wazuh_dir, "logs"))

        with open(os.path.join(wazuh_dir, "integrations", "kev_db.json"), "w") as fh:
            json.dump(FAKE_KEV_DB, fh)

        # Stand-in for the analysisd queue socket
        sock_path = os.path.join(wazuh_dir, "queue", "sockets", "queue")
        server = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        server.bind(sock_path)
        server.settimeout(5)

        env = dict(os.environ, WAZUH_DIR=wazuh_dir, KEV_DEBUG="1")
        result = subprocess.run(
            [sys.executable, INTEGRATION, SAMPLE_ALERT, "", ""],
            env=env, capture_output=True, text=True,
        )
        if result.returncode != 0:
            print(f"FAIL: integration exited {result.returncode}")
            print(result.stdout, result.stderr)
            with open(os.path.join(wazuh_dir, "logs", "integrations.log")) as fh:
                print(fh.read())
            return 1

        payload = server.recv(65536).decode()
        server.close()

        queue_id, location, event_json = payload.split(":", 2)
        event = json.loads(event_json)

        assert queue_id == "1", f"unexpected queue id {queue_id}"
        assert event["integration"] == "custom-kev"
        assert event["kev"]["cve"] == "CVE-2021-44228"
        assert event["kev"]["due_date"] == "2021-12-24"
        assert event["kev"]["known_ransomware_campaign_use"] == "Known"
        assert event["asset"]["agent_name"] == "web-prod-01"
        assert event["original_vulnerability"]["package"]["name"] == "log4j-core"
        assert "vulnerability" not in event  # must not collide with rules 23501+
        assert event["kev"]["references"]["nvd"].endswith("CVE-2021-44228")

        print(f"socket location : {location}")
        print("enriched event  :")
        print(json.dumps(event, indent=2))
        print("\nPASS: KEV match enriched and injected correctly.")

        with open(os.path.join(wazuh_dir, "logs", "integrations.log")) as fh:
            print("\nintegrations.log:")
            print(fh.read().rstrip())
    return 0


if __name__ == "__main__":
    sys.exit(main())

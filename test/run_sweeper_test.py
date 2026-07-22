#!/usr/bin/env python3
"""
Local smoke test for kev_sweeper.py (no Wazuh, no indexer, no network).

Spins up:
  - a mock CISA feed server (ETag / 304 conditional-GET support),
  - a mock indexer (index create, scroll search, _bulk),
  - a mock analysisd socket,
inside a fake WAZUH_DIR, then runs the sweeper three times:

  run 1: fresh feed download; one finding pre-alerted via a v1-format state
         file (migration check) -> exactly one new alert; both findings
         upserted active into kev-findings.
  run 2: feed unchanged (304); no new alerts; active findings re-upserted.
  run 3: one finding remediated -> no alerts, finding flagged
         status=remediated in kev-findings, state entry pruned.

Usage:  python3 test/run_sweeper_test.py
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SWEEPER = os.path.join(REPO, "kev_sweeper.py")

FEED_ETAG = '"feed-v1"'

REAL_ENTRIES = [
    {
        "cveID": "CVE-2026-24061", "vendorProject": "GNU", "product": "InetUtils",
        "vulnerabilityName": "GNU InetUtils Argument Injection Vulnerability",
        "dateAdded": "2026-01-26", "dueDate": "2026-02-16",
        "shortDescription": "telnetd auth bypass",
        "requiredAction": "Apply mitigations per vendor instructions.",
        "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": ["CWE-88"],
    },
    {
        "cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2",
        "vulnerabilityName": "Apache Log4j2 RCE", "dateAdded": "2021-12-10",
        "dueDate": "2021-12-24", "shortDescription": "JNDI RCE",
        "requiredAction": "Apply updates per vendor instructions.",
        "knownRansomwareCampaignUse": "Known", "notes": "", "cwes": [],
    },
]
# Padding so the feed clears the sweeper's truncation sanity check.
PAD_ENTRIES = [
    {"cveID": f"CVE-1999-{10000 + i}", "vendorProject": "Pad", "product": "Pad",
     "vulnerabilityName": "pad", "dateAdded": "1999-01-01", "dueDate": "1999-02-01",
     "shortDescription": "", "requiredAction": "", "knownRansomwareCampaignUse": "Unknown",
     "notes": "", "cwes": []}
    for i in range(510)
]
FEED = {"catalogVersion": "2026.07.22", "dateReleased": "2026-07-22T00:00:00Z",
        "vulnerabilities": REAL_ENTRIES + PAD_ENTRIES}

DOC_TELNET = {
    "agent": {"id": "009", "name": "infowatch"},
    "package": {"architecture": "amd64", "name": "inetutils-telnet",
                "version": "2:2.4-2ubuntu1.1"},
    "vulnerability": {"id": "CVE-2026-24061", "severity": "Critical",
                      "score": {"base": 9.8, "version": "3.1"},
                      "detected_at": "2026-07-22T14:47:34.035Z"},
}
DOC_LOG4J = {
    "agent": {"id": "007", "name": "web-prod-01"},
    "package": {"architecture": "noarch", "name": "log4j-core", "version": "2.14.1"},
    "vulnerability": {"id": "CVE-2021-44228", "severity": "Critical",
                      "score": {"base": 10.0, "version": "3.1"},
                      "detected_at": "2026-07-20T09:00:00.000Z"},
}

STATE = {
    "docs": [DOC_TELNET, DOC_LOG4J],  # mutable inventory
    "feed_requests": [],              # conditional-GET headers seen
    "bulk_bodies": [],                # raw _bulk payloads seen
    "index_created": 0,
}


class MockServices(BaseHTTPRequestHandler):
    """One server plays both the CISA feed and the indexer."""

    def _reply(self, code, payload):
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        if self.path == "/feed":
            self.send_header("ETag", FEED_ETAG)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        assert self.path == "/feed", f"unexpected GET {self.path}"
        inm = self.headers.get("If-None-Match")
        STATE["feed_requests"].append(inm)
        if inm == FEED_ETAG:
            self.send_response(304)
            self.end_headers()
            return
        self._reply(200, FEED)

    def do_PUT(self):
        # findings index creation
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if STATE["index_created"]:
            self._reply(400, {"error": {"type": "resource_already_exists_exception"}})
        else:
            STATE["index_created"] += 1
            self._reply(200, {"acknowledged": True})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        assert self.headers.get("Authorization", "").startswith("Basic ")
        if "/_search/scroll" in self.path:
            self._reply(200, {"_scroll_id": "s1", "hits": {"hits": []}})
        elif "/_bulk" in self.path:
            STATE["bulk_bodies"].append(body)
            self._reply(200, {"errors": False, "items": []})
        elif "/_search" in self.path:
            cves = json.loads(body)["query"]["bool"]["filter"][0]["terms"]["vulnerability.id"]
            hits = [{"_source": d} for d in STATE["docs"]
                    if d["vulnerability"]["id"] in cves]
            self._reply(200, {"_scroll_id": "s1", "hits": {"hits": hits}})
        else:
            raise AssertionError(f"unexpected POST {self.path}")

    def log_message(self, *args):
        pass


def run_sweep(wazuh_dir, sock):
    result = subprocess.run(
        [sys.executable, SWEEPER],
        env=dict(os.environ, WAZUH_DIR=wazuh_dir),
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        print(f"FAIL: sweeper exited {result.returncode}")
        print(result.stdout, result.stderr)
        print(open(os.path.join(wazuh_dir, "logs", "kev_sweeper.log")).read())
        sys.exit(1)
    events = []
    sock.settimeout(0.5)
    while True:
        try:
            payload = sock.recv(65536).decode()
        except socket.timeout:
            break
        events.append(json.loads(payload.split(":", 2)[2]))
    return events


def bulk_ops(body):
    """Parse an ndjson _bulk payload into (action_line, doc_line) pairs."""
    lines = [json.loads(x) for x in body.strip().split("\n")]
    return list(zip(lines[::2], lines[1::2]))


def main():
    server = HTTPServer(("127.0.0.1", 0), MockServices)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    with tempfile.TemporaryDirectory() as wazuh_dir:
        os.makedirs(os.path.join(wazuh_dir, "integrations"))
        os.makedirs(os.path.join(wazuh_dir, "queue", "sockets"))
        os.makedirs(os.path.join(wazuh_dir, "logs"))
        with open(os.path.join(wazuh_dir, "integrations", "kev_sweeper.conf"), "w") as fh:
            fh.write(f"FEED_URL={base}/feed\nINDEXER_URL={base}\n"
                     "INDEXER_USER=test\nINDEXER_PASS=test\n"
                     "FINDINGS_INDEX=kev-findings\n")
        # v1-format state: log4j finding was already alerted by the old version
        with open(os.path.join(wazuh_dir, "integrations", "kev_sweeper_state.json"), "w") as fh:
            json.dump({"alerted": {
                "007:CVE-2021-44228:log4j-core": "2026-07-01T00:00:00+00:00"}}, fh)

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        sock.bind(os.path.join(wazuh_dir, "queue", "sockets", "queue"))

        # ---- run 1: fresh feed, v1-state migration, one new alert ----
        events = run_sweep(wazuh_dir, sock)
        assert STATE["feed_requests"] == [None], "first run must be unconditional GET"
        db = json.load(open(os.path.join(wazuh_dir, "integrations", "kev_db.json")))
        assert db["feed_etag"] == FEED_ETAG and db["count"] == 512
        assert len(events) == 1, f"expected 1 new alert, got {len(events)}"
        ev = events[0]
        assert ev["integration"] == "kev"
        assert ev["kev"]["cve"] == "CVE-2026-24061"
        assert ev["kev"]["due_date"] == "2026-02-16"
        assert ev["asset"]["agent_name"] == "infowatch"
        assert ev["original_vulnerability"]["package"]["name"] == "inetutils-telnet"
        assert "vulnerability" not in ev  # must not collide with rules 23501+
        assert STATE["index_created"] == 1
        ops = bulk_ops(STATE["bulk_bodies"][-1])
        actives = [a for a, _ in ops if "index" in a]
        assert len(actives) == 2 and len(ops) == 2
        print("run 1: feed fetched, v1 state migrated, 1 new alert, 2 active docs  OK")

        # ---- run 2: 304, dedup, idempotent upsert ----
        events = run_sweep(wazuh_dir, sock)
        assert STATE["feed_requests"][-1] == FEED_ETAG, "must send If-None-Match"
        assert events == [], "no re-alerts expected"
        ops = bulk_ops(STATE["bulk_bodies"][-1])
        assert len([a for a, _ in ops if "index" in a]) == 2
        print("run 2: 304 feed skip, dedup, active docs refreshed              OK")

        # ---- run 3: log4j remediated ----
        STATE["docs"] = [DOC_TELNET]
        events = run_sweep(wazuh_dir, sock)
        assert events == []
        ops = bulk_ops(STATE["bulk_bodies"][-1])
        updates = [(a, d) for a, d in ops if "update" in a]
        assert len(updates) == 1
        assert updates[0][0]["update"]["_id"] == "007:CVE-2021-44228:log4j-core"
        assert updates[0][1]["doc"]["status"] == "remediated"
        state = json.load(open(os.path.join(
            wazuh_dir, "integrations", "kev_sweeper_state.json")))
        assert list(state["findings"]) == ["009:CVE-2026-24061:inetutils-telnet"]
        print("run 3: remediated finding flagged in index, state pruned        OK")

        # ---- run 4: log4j reappears but is allowlisted (wildcard package) ----
        ignore_path = os.path.join(wazuh_dir, "integrations",
                                   "kev_sweeper_ignore.conf")
        with open(ignore_path, "w") as fh:
            fh.write("# test suppressions\n"
                     "007:CVE-2021-44228:log4j-*  # accepted risk OPS-123\n")
        STATE["docs"] = [DOC_TELNET, DOC_LOG4J]
        events = run_sweep(wazuh_dir, sock)
        assert events == [], "suppressed finding must not alert"
        docs = {a["index"]["_id"]: d for a, d in bulk_ops(STATE["bulk_bodies"][-1])
                if "index" in a}
        assert docs["007:CVE-2021-44228:log4j-core"]["status"] == "suppressed"
        assert docs["007:CVE-2021-44228:log4j-core"]["suppress_reason"] == \
            "accepted risk OPS-123"
        assert docs["009:CVE-2026-24061:inetutils-telnet"]["status"] == "active"
        print("run 4: allowlisted finding suppressed with reason, no alert     OK")

        # ---- run 5: entry removed -> finding never alerted, alerts now ----
        os.remove(ignore_path)
        events = run_sweep(wazuh_dir, sock)
        assert len(events) == 1 and events[0]["kev"]["cve"] == "CVE-2021-44228", \
            "unsuppressed never-alerted finding must alert"
        docs = {a["index"]["_id"]: d for a, d in bulk_ops(STATE["bulk_bodies"][-1])
                if "index" in a}
        assert docs["007:CVE-2021-44228:log4j-core"]["status"] == "active"
        print("run 5: unsuppressed finding alerted late, back to active        OK")

        print("\nPASS: sweep engine — feed sync, alerting, dedup, "
              "enrichment, suppression all good.")
    server.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())

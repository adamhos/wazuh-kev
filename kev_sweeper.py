#!/var/ossec/framework/python/bin/python3
"""
kev_sweeper.py - CISA KEV detection for Wazuh, sweep-driven architecture.

One scheduled job (every 15 minutes via cron) that:

  1. FEED    - refreshes the local CISA KEV database when the feed changed
               (conditional GET; a 304 or a network failure never disturbs
               the existing database),
  2. SWEEP   - queries the wazuh-states-vulnerabilities index for every
               KEV-listed CVE currently present on any agent,
  3. ALERT   - injects an enriched event into analysisd for each NEW
               finding, where rules 100210-100212 raise a Level 15
               (Critical) alert (once per agent/CVE/package; remediated
               findings re-alert if they reappear),
  4. ENRICH  - upserts every active finding into a dedicated indexer index
               (default: kev-findings) so the dashboard has a live,
               KEV-enriched inventory view; remediated findings are kept
               and flagged status=remediated.

Because the sweep reads the vulnerability inventory (the module's source
of truth) rather than its alert stream, it has none of the alert-path
blind spots: baseline scans, agent-restart resyncs, and CVEs added to the
KEV catalog after detection are all covered within one sweep cycle.

Configuration: /var/ossec/integrations/kev_sweeper.conf
    (see config/kev_sweeper.conf.template)

Exit codes:
    0 - success
    1 - configuration error (feed may still have been refreshed)
    2 - indexer/sweep failure
    3 - feed failure with no existing local database
"""

import base64
import fnmatch
import gzip
import json
import logging
import os
import socket
import ssl
import sys
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timezone

WAZUH_DIR = os.environ.get("WAZUH_DIR", "/var/ossec")
KEV_DB_PATH = os.path.join(WAZUH_DIR, "integrations", "kev_db.json")
CONF_PATH = os.path.join(WAZUH_DIR, "integrations", "kev_sweeper.conf")
IGNORE_PATH = os.path.join(WAZUH_DIR, "integrations", "kev_sweeper_ignore.conf")
STATE_PATH = os.path.join(WAZUH_DIR, "integrations", "kev_sweeper_state.json")
SOCKET_PATH = os.path.join(WAZUH_DIR, "queue", "sockets", "queue")
LOG_PATH = os.path.join(WAZUH_DIR, "logs", "kev_sweeper.log")

DEFAULT_CONF = {
    "FEED_URL": (
        "https://www.cisa.gov/sites/default/files/feeds/"
        "known_exploited_vulnerabilities.json"
    ),
    "INDEXER_URL": "https://127.0.0.1:9200",
    "INDEXER_USER": "admin",
    "INDEXER_PASS": "",
    "INDEXER_CA": "",
    "INDEXER_VERIFY": "yes",
    "INDEXER_INDEX": "wazuh-states-vulnerabilities-*",
    "FINDINGS_INDEX": "kev-findings",  # empty string disables enrichment
}

# CA bundles to try when the default SSL context has no CAs loaded
# (Wazuh's embedded Python ships its own OpenSSL and may not know the OS
# trust store) or for the indexer's self-signed chain.
CA_BUNDLE_CANDIDATES = (
    "/etc/ssl/certs/ca-certificates.crt",   # Debian/Ubuntu
    "/etc/pki/tls/certs/ca-bundle.crt",     # RHEL/CentOS/Amazon
    "/etc/ssl/ca-bundle.pem",               # SUSE
    "/etc/ssl/cert.pem",                    # Alpine/macOS
)
INDEXER_CA_CANDIDATES = (
    "/etc/wazuh-indexer/certs/root-ca.pem",
    "/etc/filebeat/certs/root-ca.pem",
) + CA_BUNDLE_CANDIDATES

# A KEV feed far below this entry count is a truncated/bogus download; the
# catalog has held >1000 entries since 2023.
MIN_EXPECTED_ENTRIES = 500

HTTP_TIMEOUT = 60
SCROLL_KEEPALIVE = "2m"
PAGE_SIZE = 1000
USER_AGENT = "wazuh-kev-integration/2.0"

FINDINGS_MAPPING = {
    "mappings": {
        "properties": {
            "status": {"type": "keyword"},
            "suppress_reason": {"type": "text"},
            "first_seen": {"type": "date"},
            "last_seen": {"type": "date"},
            "remediated_at": {"type": "date"},
            "agent": {
                "properties": {
                    "id": {"type": "keyword"},
                    "name": {"type": "keyword"},
                }
            },
            "package": {
                "properties": {
                    "name": {"type": "keyword"},
                    "version": {"type": "keyword"},
                    "architecture": {"type": "keyword"},
                }
            },
            "vulnerability": {
                "properties": {
                    "id": {"type": "keyword"},
                    "severity": {"type": "keyword"},
                    "detected_at": {"type": "date"},
                    "score": {
                        "properties": {
                            "base": {"type": "float"},
                            "version": {"type": "keyword"},
                        }
                    },
                }
            },
            "kev": {
                "properties": {
                    "vendor_project": {"type": "keyword"},
                    "product": {"type": "keyword"},
                    "vulnerability_name": {"type": "text"},
                    "date_added": {"type": "date"},
                    "due_date": {"type": "date"},
                    "known_ransomware_campaign_use": {"type": "keyword"},
                    "required_action": {"type": "text"},
                    "catalog_version": {"type": "keyword"},
                }
            },
        }
    }
}


def setup_logging():
    logging.basicConfig(
        filename=LOG_PATH if os.path.isdir(os.path.dirname(LOG_PATH)) else None,
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] kev_sweeper: %(message)s",
    )
    return logging.getLogger("kev_sweeper")


def load_conf(log):
    conf = dict(DEFAULT_CONF)
    if not os.path.isfile(CONF_PATH):
        log.error("Config file %s not found (copy kev_sweeper.conf.template)", CONF_PATH)
        return None
    with open(CONF_PATH) as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            conf[key.strip()] = value.strip()
    if not conf["INDEXER_PASS"]:
        log.error("INDEXER_PASS not set in %s", CONF_PATH)
        return None
    return conf


def load_allowlist(log):
    """
    Parse suppressions from kev_sweeper_ignore.conf.

    One entry per line:  <agent>:<CVE>[:<package>]  # reason

    Every field supports shell-style wildcards (*, ?) via fnmatch, so
    entries range from a single finding on one agent to fleet-wide
    patterns:
        009:CVE-2026-31431:linux-image-*   # one agent, package glob
        *:CVE-2022-22965                   # every agent, every package
    Package omitted = every package for that CVE. The reason (after '#')
    is stored on the suppressed finding in the findings index.
    """
    rules = []
    if not os.path.isfile(IGNORE_PATH):
        return rules
    with open(IGNORE_PATH) as fh:
        for lineno, line in enumerate(fh, 1):
            entry, _, reason = line.partition("#")
            entry = entry.strip()
            if not entry:
                continue
            parts = [p.strip() for p in entry.split(":")]
            cve_ok = len(parts) >= 2 and (
                parts[1].upper().startswith("CVE-") or "*" in parts[1]
            )
            if len(parts) not in (2, 3) or not parts[0] or not cve_ok:
                log.warning(
                    "Ignoring malformed allowlist entry (line %d): %r "
                    "(expected <agent>:<CVE>[:<package>])", lineno, entry,
                )
                continue
            rules.append({
                "agent": parts[0],
                "cve": parts[1].upper(),
                "package": parts[2] if len(parts) == 3 and parts[2] else "*",
                "reason": reason.strip(),
            })
    if rules:
        log.info("Loaded %d allowlist suppression(s)", len(rules))
    return rules


def match_allowlist(rules, agent_id, cve, package):
    for rule in rules:
        if fnmatch.fnmatch(agent_id, rule["agent"]) \
                and fnmatch.fnmatch(cve, rule["cve"]) \
                and fnmatch.fnmatch(package or "", rule["package"]):
            return rule
    return None


# ---------------------------------------------------------------------------
# Phase 1: KEV feed refresh
# ---------------------------------------------------------------------------

def feed_ssl_context(log):
    override = os.environ.get("KEV_CA_BUNDLE")
    if override:
        return ssl.create_default_context(cafile=override)
    context = ssl.create_default_context()
    if context.cert_store_stats().get("x509_ca", 0) > 0:
        return context
    try:
        import certifi
        log.info("Default SSL context has no CAs; using certifi bundle")
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        pass
    for path in CA_BUNDLE_CANDIDATES:
        if os.path.isfile(path):
            log.info("Default SSL context has no CAs; using bundle %s", path)
            return ssl.create_default_context(cafile=path)
    log.warning("No CA bundle found anywhere; feed TLS verification may fail")
    return context


def load_kev_db():
    try:
        with open(KEV_DB_PATH) as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None


def build_lookup(feed, log):
    vulns = feed.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValueError("feed missing 'vulnerabilities' list")
    lookup = {}
    for entry in vulns:
        cve = str(entry.get("cveID", "")).strip().upper()
        if not cve.startswith("CVE-"):
            log.warning("Skipping entry with invalid cveID: %r", entry.get("cveID"))
            continue
        lookup[cve] = {
            "vendorProject": entry.get("vendorProject", ""),
            "product": entry.get("product", ""),
            "vulnerabilityName": entry.get("vulnerabilityName", ""),
            "dateAdded": entry.get("dateAdded", ""),
            "shortDescription": entry.get("shortDescription", ""),
            "requiredAction": entry.get("requiredAction", ""),
            "dueDate": entry.get("dueDate", ""),
            "knownRansomwareCampaignUse": entry.get(
                "knownRansomwareCampaignUse", "Unknown"
            ),
            "notes": entry.get("notes", ""),
            "cwes": entry.get("cwes", []),
        }
    if len(lookup) < MIN_EXPECTED_ENTRIES:
        raise ValueError(
            f"feed contained only {len(lookup)} valid entries "
            f"(expected >= {MIN_EXPECTED_ENTRIES}); refusing to update"
        )
    return lookup


def write_atomic(path, payload):
    directory = os.path.dirname(path)
    fd, tmp_path = tempfile.mkstemp(prefix=".kev_", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w") as fh:
            json.dump(payload, fh, separators=(",", ":"))
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o640)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def refresh_feed(conf, log):
    """
    Refresh kev_db.json from the CISA feed if it changed (conditional GET).
    Returns the current database dict; raises only if the feed is
    unreachable AND no local database exists.
    """
    existing = load_kev_db()
    headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"}
    if existing:
        if existing.get("feed_etag"):
            headers["If-None-Match"] = existing["feed_etag"]
        if existing.get("feed_last_modified"):
            headers["If-Modified-Since"] = existing["feed_last_modified"]

    request = urllib.request.Request(conf["FEED_URL"], headers=headers)
    context = feed_ssl_context(log) if conf["FEED_URL"].startswith("https") else None
    try:
        with urllib.request.urlopen(
            request, timeout=HTTP_TIMEOUT, context=context
        ) as resp:
            raw = resp.read()
            if resp.headers.get("Content-Encoding") == "gzip":
                raw = gzip.decompress(raw)
            etag = resp.headers.get("ETag", "")
            last_modified = resp.headers.get("Last-Modified", "")
    except urllib.error.HTTPError as exc:
        if exc.code == 304 and existing:
            log.info("KEV feed unchanged (304), database is current")
            return existing
        if existing:
            log.warning("Feed fetch failed (HTTP %s); using existing database", exc.code)
            return existing
        raise
    except (urllib.error.URLError, OSError) as exc:
        if existing:
            log.warning("Feed fetch failed (%s); using existing database", exc)
            return existing
        raise

    feed = json.loads(raw)
    db = {
        "catalog_version": feed.get("catalogVersion", "unknown"),
        "date_released": feed.get("dateReleased", "unknown"),
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "feed_etag": etag,
        "feed_last_modified": last_modified,
        "vulnerabilities": build_lookup(feed, log),
    }
    db["count"] = len(db["vulnerabilities"])
    write_atomic(KEV_DB_PATH, db)
    log.info(
        "KEV database updated: %d CVEs, catalog version %s",
        db["count"], db["catalog_version"],
    )
    return db


# ---------------------------------------------------------------------------
# Phase 2: inventory sweep
# ---------------------------------------------------------------------------

def indexer_ssl_context(conf, log):
    if conf["INDEXER_URL"].startswith("http://"):
        return None
    if conf["INDEXER_VERIFY"].lower() in ("no", "false", "0"):
        log.warning("Indexer TLS verification DISABLED by configuration")
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    candidates = [conf["INDEXER_CA"]] if conf["INDEXER_CA"] else []
    candidates += list(INDEXER_CA_CANDIDATES)
    for path in candidates:
        if path and os.path.isfile(path):
            return ssl.create_default_context(cafile=path)
    return ssl.create_default_context()


def indexer_request(conf, context, path, body=None, method="POST", ndjson=False):
    auth = base64.b64encode(
        f"{conf['INDEXER_USER']}:{conf['INDEXER_PASS']}".encode()
    ).decode()
    if ndjson:
        data = body.encode()
        content_type = "application/x-ndjson"
    else:
        data = json.dumps(body).encode() if body is not None else None
        content_type = "application/json"
    request = urllib.request.Request(
        conf["INDEXER_URL"].rstrip("/") + path,
        data=data,
        headers={"Content-Type": content_type, "Authorization": f"Basic {auth}"},
        method=method,
    )
    with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT, context=context) as resp:
        return json.loads(resp.read())


def fetch_kev_matches(conf, context, kev_cves, log):
    """Yield inventory docs whose CVE is KEV-listed, via a scroll query."""
    query = {
        "size": PAGE_SIZE,
        "query": {"bool": {"filter": [{"terms": {"vulnerability.id": kev_cves}}]}},
    }
    result = indexer_request(
        conf, context,
        f"/{conf['INDEXER_INDEX']}/_search?scroll={SCROLL_KEEPALIVE}",
        query,
    )
    total = 0
    while True:
        hits = result.get("hits", {}).get("hits", [])
        if not hits:
            break
        for hit in hits:
            total += 1
            yield hit.get("_source", {})
        scroll_id = result.get("_scroll_id")
        if not scroll_id:
            break
        result = indexer_request(
            conf, context, "/_search/scroll",
            {"scroll": SCROLL_KEEPALIVE, "scroll_id": scroll_id},
        )
    log.info("Inventory sweep matched %d KEV-listed findings", total)


# ---------------------------------------------------------------------------
# Phase 3: alerting via analysisd
# ---------------------------------------------------------------------------

def build_event(finding, db):
    kev_entry = finding["kev_entry"]
    cve = finding["cve"]
    return {
        "integration": "kev",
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
            "catalog_version": db.get("catalog_version", "unknown"),
            "references": {
                "cisa_kev": (
                    "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
                ),
                "nvd": f"https://nvd.nist.gov/vuln/detail/{cve}",
            },
        },
        # Not 'vulnerability': that field namespace belongs to the stock
        # vulnerability-detector rules (23501+), which would capture the
        # event before the KEV rules could match it.
        "original_vulnerability": {
            "cve": cve,
            "severity": finding["vulnerability"].get("severity", ""),
            "score": finding["vulnerability"].get("score", {}),
            "detected_at": finding["vulnerability"].get("detected_at", ""),
            "package": finding["package"],
        },
        "asset": {
            "agent_id": finding["agent"].get("id", ""),
            "agent_name": finding["agent"].get("name", ""),
        },
    }


def send_event(event):
    asset = event["asset"]
    if asset["agent_id"] and asset["agent_id"] != "000":
        location = "[{0}] ({1}) any->kev".format(
            asset["agent_id"], asset["agent_name"] or "unknown"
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


# ---------------------------------------------------------------------------
# Phase 4: findings-index enrichment
# ---------------------------------------------------------------------------

def ensure_findings_index(conf, context, log):
    try:
        indexer_request(
            conf, context, f"/{conf['FINDINGS_INDEX']}", FINDINGS_MAPPING, method="PUT"
        )
        log.info("Created findings index %s", conf["FINDINGS_INDEX"])
    except urllib.error.HTTPError as exc:
        if exc.code == 400:  # resource_already_exists_exception
            return
        raise


def upsert_findings(conf, context, findings, remediated_keys, now_iso, db, log):
    """Bulk-upsert active findings; flag vanished ones as remediated."""
    lines = []
    for key, finding in findings.items():
        kev_entry = finding["kev_entry"]
        doc = {
            "status": "suppressed" if finding["suppressed"] else "active",
            "suppress_reason": finding.get("suppress_reason", ""),
            "first_seen": finding["first_seen"],
            "last_seen": now_iso,
            "agent": finding["agent"],
            "package": finding["package"],
            "vulnerability": {
                "id": finding["cve"],
                "severity": finding["vulnerability"].get("severity", ""),
                "score": finding["vulnerability"].get("score", {}),
                "detected_at": finding["vulnerability"].get("detected_at", ""),
            },
            "kev": {
                "vendor_project": kev_entry.get("vendorProject", ""),
                "product": kev_entry.get("product", ""),
                "vulnerability_name": kev_entry.get("vulnerabilityName", ""),
                "date_added": kev_entry.get("dateAdded", ""),
                "due_date": kev_entry.get("dueDate", ""),
                "required_action": kev_entry.get("requiredAction", ""),
                "known_ransomware_campaign_use": kev_entry.get(
                    "knownRansomwareCampaignUse", "Unknown"
                ),
                "catalog_version": db.get("catalog_version", "unknown"),
            },
        }
        lines.append(json.dumps({"index": {
            "_index": conf["FINDINGS_INDEX"], "_id": key}}))
        lines.append(json.dumps(doc))
    for key in remediated_keys:
        lines.append(json.dumps({"update": {
            "_index": conf["FINDINGS_INDEX"], "_id": key}}))
        lines.append(json.dumps({"doc": {
            "status": "remediated", "remediated_at": now_iso}}))
    if not lines:
        return
    result = indexer_request(
        conf, context, "/_bulk", "\n".join(lines) + "\n", ndjson=True
    )
    if result.get("errors"):
        failed = [
            item for item in result.get("items", [])
            for op in item.values()
            if op.get("status", 200) >= 300 and op.get("status") != 404
        ]
        if failed:
            log.warning("Bulk upsert reported %d failed items", len(failed))


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

def load_state():
    """Return (findings, pending_remediated) from the state file."""
    try:
        with open(STATE_PATH) as fh:
            state = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return {}, []
    if "findings" in state:
        findings = {
            # 'alerted' defaults True for entries written before the
            # allowlist existed: presence in state implied alerted then.
            k: {"first_seen": f.get("first_seen"),
                "alerted": f.get("alerted", True),
                "suppressed": f.get("suppressed", False)}
            for k, f in state["findings"].items()
        }
        return findings, state.get("pending_remediated", [])
    # v1 format: {"alerted": {key: iso_ts}}
    return (
        {k: {"first_seen": ts, "alerted": True, "suppressed": False}
         for k, ts in state.get("alerted", {}).items()},
        [],
    )


def save_state(findings, pending_remediated):
    write_atomic(STATE_PATH, {
        "findings": {
            k: {"first_seen": f["first_seen"], "alerted": f["alerted"],
                "suppressed": f["suppressed"]}
            for k, f in findings.items()
        },
        # Remediation flags not yet confirmed written to the findings index;
        # retried next run so an indexer hiccup can't lose them.
        "pending_remediated": pending_remediated,
    })


# ---------------------------------------------------------------------------

def main():
    log = setup_logging()

    # Phase 1: feed refresh happens even if the sweep can't run, so the
    # local database stays current while credentials are being sorted out.
    conf = load_conf(log)
    try:
        db = refresh_feed(conf or dict(DEFAULT_CONF), log)
    except Exception as exc:  # noqa: BLE001
        log.error("KEV feed unavailable and no local database exists: %s", exc)
        return 3
    if conf is None:
        log.error("Sweep skipped: configuration incomplete")
        return 1
    kev_vulns = db.get("vulnerabilities", {})

    allowlist = load_allowlist(log)
    context = indexer_ssl_context(conf, log)
    previous, pending = load_state()
    now_iso = datetime.now(timezone.utc).isoformat()
    findings = {}
    new_alerts = 0

    try:
        for doc in fetch_kev_matches(conf, context, sorted(kev_vulns), log):
            cve = str(doc.get("vulnerability", {}).get("id", "")).upper()
            kev_entry = kev_vulns.get(cve)
            agent = doc.get("agent", {})
            package = doc.get("package", {})
            if not kev_entry or not agent.get("id"):
                continue
            key = f"{agent.get('id')}:{cve}:{package.get('name', '')}"
            prev = previous.get(key, {})
            rule = match_allowlist(
                allowlist, agent.get("id", ""), cve, package.get("name", "")
            )
            findings[key] = {
                "cve": cve,
                "kev_entry": kev_entry,
                "agent": {"id": agent.get("id", ""), "name": agent.get("name", "")},
                "package": {
                    "name": package.get("name", ""),
                    "version": package.get("version", ""),
                    "architecture": package.get("architecture", ""),
                },
                "vulnerability": doc.get("vulnerability", {}),
                "first_seen": prev.get("first_seen", now_iso),
                "alerted": prev.get("alerted", False),
                "suppressed": rule is not None,
                "suppress_reason": rule["reason"] if rule else "",
            }
            if rule:
                if not prev.get("suppressed"):
                    log.info(
                        "Suppressed by allowlist: %s (%s)",
                        key, rule["reason"] or "no reason given",
                    )
                continue
            if findings[key]["alerted"]:
                continue
            try:
                send_event(build_event(findings[key], db))
            except OSError as exc:
                log.error("Cannot write to analysisd socket: %s", exc)
                return 2
            findings[key]["alerted"] = True
            new_alerts += 1
            log.info(
                "KEV MATCH: %s on agent %s (%s %s, KEV since %s, due %s)",
                cve, agent.get("name", "unknown"),
                package.get("name", ""), package.get("version", ""),
                kev_entry.get("dateAdded", "?"), kev_entry.get("dueDate", "?"),
            )

    except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError) as exc:
        log.error("Sweep failed: %s", exc)
        return 2

    # State is saved as soon as alerting is done: an enrichment-index
    # failure below must not cause duplicate alerts on the next run (the
    # index is fully re-upserted every sweep anyway, so it catches up).
    # Remediation flags ride in the state file until confirmed written.
    remediated = sorted((set(previous) | set(pending)) - set(findings))
    save_state(findings, remediated)
    if conf["FINDINGS_INDEX"]:
        try:
            ensure_findings_index(conf, context, log)
            upsert_findings(conf, context, findings, remediated, now_iso, db, log)
        except (urllib.error.URLError, urllib.error.HTTPError, OSError) as exc:
            log.error("Findings-index update failed (alerting unaffected): %s", exc)
            return 2
        save_state(findings, [])
    suppressed = sum(1 for f in findings.values() if f["suppressed"])
    log.info(
        "Sweep complete: %d active KEV findings, %d suppressed, "
        "%d new alerts, %d newly remediated",
        len(findings) - suppressed, suppressed, new_alerts, len(remediated),
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

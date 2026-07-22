#!/var/ossec/framework/python/bin/python3
"""
kev_updater.py - CISA Known Exploited Vulnerabilities (KEV) feed updater.

Downloads the CISA KEV JSON feed and maintains a local lookup database
keyed by CVE ID for fast enrichment by the custom-kev Wazuh integration.

Intended to be run daily at 02:00 UTC via cron:
    0 2 * * * root /var/ossec/framework/python/bin/python3 /var/ossec/integrations/kev_updater.py

Exit codes:
    0 - success (database updated or already current)
    1 - download / validation failure (existing database left untouched)
"""

import gzip
import json
import logging
import os
import ssl
import sys
import tempfile
import urllib.request
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
KEV_FEED_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
WAZUH_DIR = os.environ.get("WAZUH_DIR", "/var/ossec")
KEV_DB_PATH = os.path.join(WAZUH_DIR, "integrations", "kev_db.json")
LOG_PATH = os.path.join(WAZUH_DIR, "logs", "kev_updater.log")
HTTP_TIMEOUT = 60  # seconds
USER_AGENT = "wazuh-kev-integration/1.0"

# Minimum sane entry count. The KEV catalog has held >1000 entries since
# 2023; a feed far below this indicates a truncated or bogus download and
# we refuse to clobber the existing database with it.
MIN_EXPECTED_ENTRIES = 500


def setup_logging():
    logging.basicConfig(
        filename=LOG_PATH if os.path.isdir(os.path.dirname(LOG_PATH)) else None,
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] kev_updater: %(message)s",
    )
    return logging.getLogger("kev_updater")


# Common system CA bundle locations, tried when the default SSL context has
# no CAs loaded (Wazuh's embedded Python ships its own OpenSSL and may not
# know the OS certificate store).
CA_BUNDLE_CANDIDATES = (
    "/etc/ssl/certs/ca-certificates.crt",   # Debian/Ubuntu
    "/etc/pki/tls/certs/ca-bundle.crt",     # RHEL/CentOS/Amazon
    "/etc/ssl/ca-bundle.pem",               # SUSE
    "/etc/ssl/cert.pem",                    # Alpine/macOS
)


def build_ssl_context(log):
    """Return an SSL context with a working CA store."""
    # Explicit override wins (e.g. a corporate TLS-inspection proxy CA).
    override = os.environ.get("KEV_CA_BUNDLE")
    if override:
        log.info("Using CA bundle from KEV_CA_BUNDLE: %s", override)
        return ssl.create_default_context(cafile=override)

    context = ssl.create_default_context()
    if context.cert_store_stats().get("x509_ca", 0) > 0:
        return context

    # No system CAs found; try certifi (bundled with Wazuh's Python).
    try:
        import certifi
        log.info("Default SSL context has no CAs; using certifi bundle")
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        pass

    for path in CA_BUNDLE_CANDIDATES:
        if path and os.path.isfile(path):
            log.info("Default SSL context has no CAs; using bundle %s", path)
            return ssl.create_default_context(cafile=path)

    log.warning("No CA bundle found anywhere; TLS verification will likely fail")
    return context


def download_feed(log):
    """Fetch the KEV feed and return the parsed JSON document."""
    request = urllib.request.Request(
        KEV_FEED_URL,
        headers={"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"},
    )
    context = build_ssl_context(log)
    with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT, context=context) as resp:
        raw = resp.read()
        if resp.headers.get("Content-Encoding") == "gzip":
            raw = gzip.decompress(raw)
    log.info("Downloaded %d bytes from %s", len(raw), KEV_FEED_URL)
    return json.loads(raw)


def build_lookup(feed, log):
    """
    Transform the CISA feed into a lookup dict keyed by upper-cased CVE ID.

    Output shape:
    {
      "catalog_version": "...",
      "date_released": "...",
      "fetched_at": "...",
      "count": N,
      "vulnerabilities": {
         "CVE-2024-1234": {
             "vendorProject": "...", "product": "...",
             "vulnerabilityName": "...", "dateAdded": "...",
             "shortDescription": "...", "requiredAction": "...",
             "dueDate": "...", "knownRansomwareCampaignUse": "...",
             "notes": "...", "cwes": [...]
         }, ...
      }
    }
    """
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

    return {
        "catalog_version": feed.get("catalogVersion", "unknown"),
        "date_released": feed.get("dateReleased", "unknown"),
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "count": len(lookup),
        "vulnerabilities": lookup,
    }


def write_atomic(db, log):
    """Write the database atomically so the integration never reads a partial file."""
    directory = os.path.dirname(KEV_DB_PATH)
    fd, tmp_path = tempfile.mkstemp(prefix=".kev_db_", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w") as fh:
            json.dump(db, fh, separators=(",", ":"))
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o640)
        os.replace(tmp_path, KEV_DB_PATH)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    log.info(
        "KEV database updated: %d CVEs, catalog version %s, released %s",
        db["count"], db["catalog_version"], db["date_released"],
    )


def main():
    log = setup_logging()
    try:
        feed = download_feed(log)
        db = build_lookup(feed, log)
        write_atomic(db, log)
    except Exception as exc:  # noqa: BLE001 - top-level cron entry point
        log.error("KEV update failed, existing database preserved: %s", exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

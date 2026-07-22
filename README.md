# Wazuh CISA KEV Integration

Enriches Wazuh Vulnerability Detector alerts with the [CISA Known Exploited
Vulnerabilities (KEV) catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
When a detected CVE is one that CISA has confirmed is being exploited in the
wild, the integration raises a **Level 15 (Critical)** alert with full KEV
metadata, so actively-exploited vulnerabilities surface above the noise of
routine Level 7 detections.

## How it works

```
02:00 UTC daily                        real time
┌──────────────────┐          ┌─────────────────────────┐
│ cron: kev_updater│          │ Vulnerability Detector  │
│ downloads CISA   │          │ alert (e.g. level 7)    │
│ KEV JSON feed    │          └───────────┬─────────────┘
└────────┬─────────┘                      │ wazuh-integratord
         ▼                                ▼
  /var/ossec/integrations/       ┌─────────────────────┐
  kev_db.json  ◄─────────────────│ custom-kev.py       │
  (CVE-keyed lookup DB)          │ CVE in KEV catalog? │
                                 └───────────┬─────────┘
                                     match   │ analysisd queue socket
                                             ▼
                                 ┌─────────────────────────┐
                                 │ Rule 100211: Level 15   │
                                 │ CRITICAL enriched alert │
                                 └─────────────────────────┘
```

1. **Daily KEV feed updates** — `kev_updater.py` downloads CISA's KEV JSON
   feed every day at 02:00 UTC (cron) and writes an atomic, CVE-keyed lookup
   database to `/var/ossec/integrations/kev_db.json`. A failed or truncated
   download never clobbers the existing database.
2. **Real-time enrichment** — `custom-kev.py` is invoked by
   `wazuh-integratord` for every `vulnerability-detector` alert. It extracts
   the CVE and checks the local database (a dict lookup — no network calls in
   the alert path).
3. **Critical alert generation** — on a match, an enriched event is injected
   back into `analysisd`, where rule **100211** fires at **Level 15** (and
   **100212** additionally tags CVEs CISA links to known ransomware
   campaigns). The alert contains:
   - the original vulnerability data (CVE, severity, CVSS, package),
   - KEV metadata (vendor, product, date added, CISA remediation due date,
     required action, ransomware-campaign use),
   - asset information (agent id, name, IP),
   - reference links (CISA KEV catalog, NVD).

## Files

| File | Installs to | Purpose |
|---|---|---|
| `kev_updater.py` | `/var/ossec/integrations/` | Daily KEV feed downloader |
| `custom-kev` | `/var/ossec/integrations/` | Wrapper run by integratord |
| `custom-kev.py` | `/var/ossec/integrations/` | Enrichment logic |
| `rules/kev_rules.xml` | `/var/ossec/etc/rules/` | Level 12/15 rules (IDs 100210–100212) |
| `config/ossec.conf.snippet.xml` | manual merge into `ossec.conf` | Integration hook |
| `config/wazuh-kev.cron` | `/etc/cron.d/wazuh-kev` | 02:00 UTC schedule |
| `install.sh` | — | Installer (run as root on the manager) |
| `test/run_local_test.py` | — | Local smoke test, no Wazuh required |

## Installation (Wazuh manager, 4.x)

```bash
sudo ./install.sh
```

Then merge `config/ossec.conf.snippet.xml` into `<ossec_config>` in
`/var/ossec/etc/ossec.conf`:

```xml
<integration>
  <name>custom-kev</name>
  <group>vulnerability-detector</group>
  <alert_format>json</alert_format>
</integration>
```

and restart the manager:

```bash
sudo systemctl restart wazuh-manager
```

To trigger only on High/Critical detector alerts instead of the whole group,
use `<rule_id>23505,23506</rule_id>` in place of the `<group>` element.

## Example enriched alert fields

```
rule.id: 100211            rule.level: 15
data.kev.cve: CVE-2021-44228
data.kev.vendor_project: Apache        data.kev.product: Log4j2
data.kev.date_added: 2021-12-10       data.kev.due_date: 2021-12-24
data.kev.known_ransomware_campaign_use: Known
data.asset.agent_name: web-prod-01     data.asset.agent_ip: 10.20.30.41
data.original_vulnerability.package.name: log4j-core (2.14.1)
data.kev.references.nvd: https://nvd.nist.gov/vuln/detail/CVE-2021-44228
data.kev.references.cisa_kev: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
```

## Verifying

```bash
# 1. Local smoke test (any machine with Python 3):
python3 test/run_local_test.py

# 2. On the manager — force a feed refresh:
sudo /var/ossec/framework/python/bin/python3 /var/ossec/integrations/kev_updater.py
sudo tail /var/ossec/logs/kev_updater.log

# 3. Watch for matches in production:
sudo tail -f /var/ossec/logs/integrations.log        # "KEV MATCH: CVE-..."
sudo tail -f /var/ossec/logs/alerts/alerts.json | grep '"id":"10021'
```

Enable verbose integration logging by creating
`/var/ossec/integrations/custom-kev.debug` (delete it to disable).

## Operational notes

- **Alert-path safety:** the integration only reads a local JSON file; the
  CISA feed is never fetched during alert processing. If the database is
  missing or corrupt, the integration logs an error and exits without
  blocking other integrations.
- **Rule IDs** 100210–100219 are reserved here; change them in
  `rules/kev_rules.xml` if your deployment already uses that range.
- **Cluster:** install on the node(s) running `wazuh-integratord` — the
  master, or every worker that generates alerts, in a multi-node cluster.
- The KEV catalog updates a few times per week; daily refresh at 02:00 UTC is
  well within CISA's cadence.

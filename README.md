# Wazuh CISA KEV Integration

Enriches Wazuh Vulnerability Detection alerts with the [CISA Known Exploited
Vulnerabilities (KEV) catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
When a detected CVE is one that CISA has confirmed is being exploited in the
wild, the integration raises a **Level 15 (Critical)** alert with full KEV
metadata, so actively-exploited vulnerabilities surface above the noise of
routine Level 7 detections.

Tested on Wazuh 4.14 (manager) with Ubuntu 24.04 agents.

## How it works

```
02:00 UTC daily                        real time
┌──────────────────┐          ┌─────────────────────────┐
│ cron: kev_updater│          │ Vulnerability Detection │
│ downloads CISA   │          │ alert (rule 2350x)      │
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
   the CVE (handles both the legacy `vulnerability.cve` and the 4.8+
   `vulnerability.id` field names) and checks the local database — a dict
   lookup, no network calls in the alert path. Remediation events
   ("solved" alerts from package upgrades/removals) and its own enriched
   alerts are ignored.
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
| `test/sample_vd_alert.json` | — | Sample detector alert for manual tests |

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

Confirm the integration loaded:

```bash
sudo grep -i integratord /var/ossec/logs/ossec.log | tail -5
# expect: "Enabling integration for: 'custom-kev'."
```

**Email:** Level 15 clears the default `email_alert_level` of 12, so the
enriched alerts are mailed automatically as long as
`<email_notification>yes</email_notification>` and SMTP are configured in the
manager's `ossec.conf`. No per-rule email option is needed.

## Updating to a newer version of the scripts

The scripts are stateless; only `kev_db.json` (regenerated daily) and the
optional `custom-kev.debug` flag file live alongside them. To upgrade,
reinstall the changed files and restart:

```bash
sudo install -o root -g wazuh -m 750 custom-kev      /var/ossec/integrations/custom-kev
sudo install -o root -g wazuh -m 750 custom-kev.py   /var/ossec/integrations/custom-kev.py
sudo install -o root -g wazuh -m 750 kev_updater.py  /var/ossec/integrations/kev_updater.py
sudo install -o wazuh -g wazuh -m 660 rules/kev_rules.xml /var/ossec/etc/rules/kev_rules.xml
sudo systemctl restart wazuh-manager     # required for rule changes; integratord
                                         # re-reads the scripts on each alert, but a
                                         # restart also refreshes its config safely
```

`install.sh` is idempotent and can be re-run instead — it will not overwrite
your `ossec.conf` or an existing `kev_db.json` (a fresh feed download replaces
the database atomically).

**Wazuh upgrades:** files under `/var/ossec/integrations/` and
`/var/ossec/etc/rules/` are preserved across Wazuh package upgrades, but
verify after major version jumps that (a) rule IDs 100210–100219 still don't
collide with the shipped ruleset and (b) the `<integration>` block survived in
`ossec.conf`.

## Testing

Work up this ladder — each step exercises one more layer of the pipeline.

### 1. Local smoke test (no Wazuh needed)

```bash
python3 test/run_local_test.py
```

Runs `custom-kev.py` against `test/sample_vd_alert.json` with a fake KEV
database and a mock analysisd socket; verifies the enriched event.

### 2. Rules only — `wazuh-logtest`

```bash
sudo /var/ossec/bin/wazuh-logtest
```

Paste this line (note the field is `original_vulnerability`, not
`vulnerability` — see [Design notes](#design-notes)):

```json
{"integration":"custom-kev","kev":{"cve":"CVE-2021-44228","vendor_project":"Apache","product":"Log4j2","date_added":"2021-12-10","due_date":"2021-12-24","known_ransomware_campaign_use":"Known","required_action":"Apply updates per vendor instructions."},"asset":{"agent_id":"007","agent_name":"web-prod-01","agent_ip":"10.20.30.41"},"original_vulnerability":{"cve":"CVE-2021-44228"}}
```

Expected: **rule 100212, level 15** (the ransomware escalation; a
non-ransomware KEV CVE stops at 100211, also level 15). If you get rule 23501
instead, you are running an old version of these files where the enriched
event still used the `vulnerability.*` field namespace — upgrade.

### 3. Integration script → analysisd, on the manager

```bash
sudo touch /var/ossec/integrations/custom-kev.debug     # verbose logging
sudo /var/ossec/integrations/custom-kev /path/to/sample_vd_alert.json "" ""
sudo tail -5 /var/ossec/logs/integrations.log           # "KEV MATCH: CVE-2021-44228 ..."
sudo tail /var/ossec/logs/alerts/alerts.json | grep '"id":"1002'
```

This exercises script → socket → analysisd → rules for real; a level-15 alert
(and email) should appear. If this works, everything downstream of
integratord is good.

### 4. Organic end-to-end — a genuinely vulnerable agent

This is the step with pitfalls. Three facts about the 4.8+ Vulnerability
Detection module dictate the procedure:

- **The test CVE must be in the KEV catalog.** Most CVEs — even Critical
  9.8s — are not. Check first:
  ```bash
  sudo /var/ossec/framework/python/bin/python3 -c \
    "import json; d=json.load(open('/var/ossec/integrations/kev_db.json')); \
     print('CVE-2026-24061' in d['vulnerabilities'])"
  ```
  A known-good vector on Ubuntu 24.04: `inetutils-telnet 2:2.4-2ubuntu1.1`
  carries **CVE-2026-24061** (GNU InetUtils, KEV since 2026-01-26).
- **The baseline scan never alerts.** The first scan after enabling the
  module (or enrolling an agent) populates the inventory silently. Only
  *subsequent package changes* generate alerts.
- **Restart-driven scans don't alert either.** A package change picked up
  because you restarted the agent is processed as inventory resync — the
  states index updates, but no alert is emitted, so integratord never runs.
  The change must be caught by a *scheduled* syscollector scan while the
  agent runs continuously.

Procedure:

```bash
# Agent: shorten the syscollector interval for the test, restart once, settle
sudo sed -i 's|<interval>1h</interval>|<interval>5m</interval>|' /var/ossec/etc/ossec.conf
sudo systemctl restart wazuh-agent
sleep 180

# Manager: watch in two terminals
sudo tail -f /var/ossec/logs/integrations.log
sudo tail -f /var/ossec/logs/alerts/alerts.json | grep --line-buffered '"id":"1002'

# Agent: install the vulnerable package and DO NOT restart the agent — wait ~6-7 min
sudo apt-get install -y --allow-downgrades inetutils-telnet=2:2.4-2ubuntu1.1
```

Expected: stock 23505/23506 alerts, then `KEV MATCH: CVE-2026-24061 ...
(due 2026-02-16)` in `integrations.log`, then rule **100211 level 15** in
`alerts.json`, then the email. Non-KEV CVEs on the same package log
`not in KEV catalog, skipping` — proof the trigger path ran.

Cleanup: upgrade/remove the package (you'll see `reported as solved,
skipping` — remediation events are deliberately not escalated), restore the
`1h` interval, restart the agent, and:

```bash
sudo rm /var/ossec/integrations/custom-kev.debug
```

### Negative test

Feed step 3 an alert whose CVE is not in KEV (edit the sample's CVE to e.g.
`CVE-2020-99999`): expect `not in KEV catalog, skipping` in debug logs and no
new alert.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `CERTIFICATE_VERIFY_FAILED` from `kev_updater.py` | Wazuh's embedded Python ships its own OpenSSL and may not find the OS trust store. The updater handles this automatically (certifi → common system CA bundle paths) and logs which source it used. Behind a TLS-inspecting proxy, set `KEV_CA_BUNDLE=/path/to/proxy-ca.pem` on the cron line. |
| Vulnerability in dashboard inventory but no KEV alert | The inventory (`wazuh-states-vulnerabilities` index) is not the alert stream. Check whether a 2350x alert exists in `alerts.json` — if not, the detection came from a baseline or restart-resync scan (see Testing step 4) and integratord was never invoked. |
| No alerts at all for a package change | Change happened while the agent was stopped, or was picked up by a restart-forced scan. Let a scheduled syscollector scan catch it. |
| `wazuh-logtest` matches rule 23501 instead of 100211 | Old script version emitting the `vulnerability.*` namespace — upgrade the scripts (see Design notes). |
| Alert fires but no email | Check `<email_notification>` / SMTP settings in `ossec.conf`; level 15 exceeds the default `email_alert_level` of 12, so no per-rule config is needed. |
| Nothing in `integrations.log` | Confirm `Enabling integration for: 'custom-kev'` appears in `ossec.log` after manager restart, and that the `<integration>` block is present in `ossec.conf`. Create `/var/ossec/integrations/custom-kev.debug` for verbose per-alert logging. |

## Design notes

- **Field namespace:** the enriched event carries the original detection data
  under `original_vulnerability`, *not* `vulnerability` — the stock ruleset
  owns the `vulnerability.*` fields (rule 23501 matches any JSON event with
  `vulnerability.cve` and would capture the event before the KEV rules).
- **Loop prevention:** the KEV rules group is `kev,cisa` and deliberately
  does **not** include `vulnerability-detector`, otherwise the enriched
  alerts would re-trigger the integration forever. The script also ignores
  events whose `integration` field is `custom-kev` as a second guard.
- **Remediation events:** "solved" alerts (package upgraded/removed) are
  skipped so cleanups don't raise false criticals.
- **Alert-path safety:** the integration only reads a local JSON file; the
  CISA feed is never fetched during alert processing. A missing/corrupt
  database logs an error and exits without blocking other integrations.
- **Rule IDs** 100210–100219 are reserved here; change them in
  `rules/kev_rules.xml` if your deployment already uses that range.
- **Cluster:** install on the node(s) running `wazuh-integratord` — the
  master, or every worker that generates alerts, in a multi-node cluster.
- The KEV catalog updates a few times per week; daily refresh at 02:00 UTC is
  well within CISA's cadence.

## Known gaps

The real-time path only sees vulnerabilities the moment Wazuh *alerts* on
them. Two classes are invisible to it:

1. Vulnerabilities that entered the inventory during a baseline or
   restart-resync scan (no alert was ever generated).
2. CVEs added to the KEV catalog *after* the vulnerability was detected —
   CISA regularly lists years-old CVEs.

Covering these requires a companion job that periodically sweeps the
`wazuh-states-vulnerabilities` indexer index against the KEV database and
injects matches through the same rules. Planned as a future addition
(requires indexer credentials).

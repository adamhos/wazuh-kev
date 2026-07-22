# Wazuh CISA KEV Integration (v2 — sweep-driven)

Detects when any vulnerability in your Wazuh fleet is listed in the
[CISA Known Exploited Vulnerabilities (KEV) catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
and raises a **Level 15 (Critical)** alert with full KEV metadata, plus a
live KEV-enriched inventory index for dashboards. Actively-exploited
vulnerabilities surface above the noise of routine detections.

Tested on Wazuh 4.14 (manager + indexer) with Ubuntu 24.04 agents.

## Why sweep-driven (v2) instead of alert-driven (v1)

v1 hooked `wazuh-integratord` to enrich Vulnerability Detection alerts in
"real time". In practice, on Wazuh 4.8+ that path is blind to three things:

- vulnerabilities recorded during the **baseline scan** (no alert is ever
  generated for them),
- package changes picked up by **agent-restart resyncs** (inventory updates
  silently, no alert),
- CVEs **added to the KEV catalog after** the vulnerability was detected —
  CISA regularly lists years-old CVEs.

And its latency was dominated by the syscollector scan interval anyway, so
"real time" bought fragility without speed. v2 instead treats the
`wazuh-states-vulnerabilities` index — the Vulnerability Detection module's
source of truth, updated in *every* scan mode — as the thing to watch.

## How it works

```
 every 15 min (cron)
┌─────────────────────────────────────────────────────────────┐
│ kev_sweeper.py                                              │
│                                                             │
│  1 FEED    conditional GET of CISA KEV feed ──► kev_db.json │
│  2 SWEEP   query wazuh-states-vulnerabilities-*             │
│            for all ~1,700 KEV CVEs (server-side filter)     │
│  3 ALERT   NEW findings ──► analysisd queue socket          │
│                └► rules 100210-100212 ──► Level 15 alert,   │
│                   alerts.json, email, dashboard             │
│  4 ENRICH  ALL findings upserted ──► kev-findings index     │
│            (remediated ones kept, flagged)                  │
└─────────────────────────────────────────────────────────────┘
```

One script, one cron entry, one state file:

1. **Feed sync** — refreshes the local KEV database only when CISA's feed
   actually changed (ETag / If-Modified-Since; most runs are a cheap 304).
   A failed or truncated download never disturbs the existing database.
2. **Sweep** — asks the indexer which KEV-listed CVEs exist on which agents.
   The terms filter runs server-side, so only real matches cross the wire.
3. **Alerting** — each **new** finding (`agent:CVE:package`) is injected
   into `analysisd`, where rule **100211** fires at **Level 15** (rule
   **100212** additionally tags CVEs CISA links to ransomware campaigns).
   Findings alert once; if a finding is remediated and later reappears, it
   alerts again. Alert latency is at most one sweep interval (15 min) after
   the vulnerability reaches the inventory.
4. **Enrichment index** — every active finding is upserted into
   `kev-findings` (deterministic `_id`, so re-runs are idempotent) with
   agent, package, vulnerability, and KEV metadata plus
   `first_seen`/`last_seen`; remediated findings are flagged
   `status: remediated` with `remediated_at`, giving you a KEV posture
   history, not just a point-in-time view.

The enriched alert carries: the original vulnerability data (CVE, severity,
CVSS score, package), KEV metadata (vendor, product, date added, CISA
remediation due date, required action, ransomware-campaign use), asset
information (agent id/name), and reference links (CISA KEV catalog, NVD).

## Files

| File | Installs to | Purpose |
|---|---|---|
| `kev_sweeper.py` | `/var/ossec/integrations/` | The whole engine (feed + sweep + alert + enrich) |
| `config/kev_sweeper.conf.template` | `/var/ossec/integrations/kev_sweeper.conf` | Indexer credentials & settings |
| `config/kev_sweeper_ignore.conf.template` | `/var/ossec/integrations/kev_sweeper_ignore.conf` | Suppressions (false positives / accepted risk) |
| `rules/kev_rules.xml` | `/var/ossec/etc/rules/` | Level 12/15 rules (IDs 100210–100212) |
| `config/wazuh-kev.cron` | `/etc/cron.d/wazuh-kev` | 15-minute schedule |
| `install.sh` | — | Installer (run as root on the manager) |
| `dashboards/kev-dashboard.ndjson` | imported via the dashboard UI | "CISA KEV Exposure" dashboard (8 panels) |
| `dashboards/generate_dashboard.py` | — | Regenerates the NDJSON after edits |
| `test/run_sweeper_test.py` | — | Full local smoke test, no Wazuh required |

## Installation (Wazuh manager, 4.x)

```bash
sudo ./install.sh
sudo systemctl restart wazuh-manager          # loads the rules
sudo vi /var/ossec/integrations/kev_sweeper.conf   # set INDEXER_PASS at minimum
sudo /var/ossec/framework/python/bin/python3 /var/ossec/integrations/kev_sweeper.py
sudo tail -5 /var/ossec/logs/kev_sweeper.log
```

No `ossec.conf` changes are needed — v2 does not use integratord.

The config template documents all options. Notes:

- Prefer a **read-only indexer user** scoped to
  `wazuh-states-vulnerabilities-*` (read) and `kev-findings` (write) over
  admin.
- TLS to the indexer: if `INDEXER_CA` is unset the sweeper tries
  `/etc/wazuh-indexer/certs/root-ca.pem`, `/etc/filebeat/certs/root-ca.pem`,
  then the system store. `INDEXER_VERIFY=no` exists as a last resort.
- Set `FINDINGS_INDEX=` (empty) to disable the enrichment index.

**First run:** expect a burst of Level 15 alerts — that's the backlog of
KEV-listed vulnerabilities already in your inventory being drained, not a
malfunction. To rebuild from scratch later, delete
`/var/ossec/integrations/kev_sweeper_state.json` and re-run.

**Email:** Level 15 clears the default `email_alert_level` of 12, so alerts
are mailed automatically as long as `<email_notification>` and SMTP are
configured in the manager's `ossec.conf`.

**Cluster:** run the sweeper on one node only (the master) — it reads the
cluster-wide inventory from the indexer, so one instance covers the fleet.

### Dashboard

The built-in Vulnerability Detection page can't be extended (it's hardcoded
in the Wazuh app), so KEV metrics live on a companion dashboard built from
the `kev-findings` index and the KEV alerts.

**Import the prebuilt dashboard** (run the sweeper at least once first, so
the `kev-findings` index exists):

1. Wazuh dashboard → *☰ → Dashboards Management → Saved objects → Import*,
   select `dashboards/kev-dashboard.ndjson`, import.
2. If prompted to resolve a missing index-pattern reference for the alert
   panels, pick your existing `wazuh-alerts-*` index pattern.
3. Open *☰ → Dashboards Management → Index patterns → kev-findings* and hit
   the **refresh fields** icon (↻) so field types/formats load.
4. Open *☰ → Dashboard → "CISA KEV Exposure"*.

The dashboard contains:

| Panel | Shows |
|---|---|
| KEV: Active findings | Count of current KEV-listed vulnerabilities fleet-wide |
| KEV: Past CISA deadline | Active findings whose `kev.due_date` has passed |
| KEV: Ransomware-linked | Active findings CISA ties to ransomware campaigns |
| KEV: Remediation worklist | Table: agent / package / CVE / due date / first seen |
| KEV: Exposure by asset | Which agents carry the most KEV findings |
| KEV: Exposure by vendor/product | Donut of `kev.vendor_project` → `kev.product` |
| KEV: New detections over time | Rule 100211 alert histogram from `wazuh-alerts-*` |
| KEV: Active vs remediated | Finding status trend from `kev-findings` |

Time-range note: `last_seen` refreshes every sweep, so "Last 24 hours"
shows the full active picture; widen the range to bring remediated
findings' history into the trend panels.

**Building panels by hand instead:** create an index pattern for
`kev-findings` (time field `last_seen`) and use Lucene queries such as
`status:active`, `status:active AND kev.due_date:[* TO now]`, and
`status:active AND kev.known_ransomware_campaign_use:Known` as panel
filters. To change the prebuilt set, edit
`dashboards/generate_dashboard.py` and re-run it, then re-import (existing
objects are overwritten by id).

## Suppressing false positives / accepted risk

Before suppressing, verify it's actually a false positive — on Ubuntu the
feed already accounts for backported fixes (source: Canonical Security
Tracker), and the common "latest version still alerts" cases are real:
lingering old kernel image packages (`apt autoremove --purge` after
rebooting into the fixed kernel) and universe packages Canonical never
fixes (remediation is removal). Compare the inventory doc's
`scanner.condition` against `dpkg-query -W <package>`; genuine feed errors
should be reported upstream (wazuh/wazuh GitHub issues).

For confirmed FPs and accepted risk, add entries to
`/var/ossec/integrations/kev_sweeper_ignore.conf` (installed from the
template; changes apply on the next sweep, no restart):

```
<agent>:<CVE>[:<package>]   # reason
```

All three fields take shell-style wildcards (`*`, `?`); package omitted
means every package for that CVE. Examples:

```
009:CVE-2026-31431:linux-image-6.8.0-71-generic  # old image installed, not running; purge scheduled
009:CVE-2026-31431:linux-image-*                 # same, any lingering kernel image
*:CVE-2022-22965:libspring-*                     # accepted fleet-wide: legacy spring, ticket OPS-123
```

Suppression records the decision instead of hiding the data:

- suppressed findings don't alert, but appear in `kev-findings` as
  `status: suppressed` with the `# reason` stored in `suppress_reason` —
  the dashboard's `status:active` panels exclude them, the status-trend
  panel shows them;
- removing an entry re-activates the finding on the next sweep, and a
  finding that never alerted while suppressed alerts at that point;
- remediation tracking is unaffected — suppressed findings still flip to
  `remediated` when they leave the inventory.

## Migrating from v1 (the integratord architecture)

`install.sh` removes the old `custom-kev*` and `kev_updater.py` files from
`/var/ossec/integrations/` automatically. Two things it can't do for you:

```bash
# 1. Delete the v1 integration block from /var/ossec/etc/ossec.conf:
#      <integration><name>custom-kev</name>...</integration>
# 2. Then restart (also loads the v2 rules):
sudo systemctl restart wazuh-manager
```

The v1 alert-dedup state is migrated automatically: findings the old
sweeper already alerted on will not re-alert. v1's rules file is replaced
in-place (same path, same rule IDs); the injected field changed from
`integration: custom-kev` to `integration: kev`, so don't mix v1 rules with
the v2 script or vice versa.

## Testing

### 1. Local smoke test (any machine with Python 3)

```bash
python3 test/run_sweeper_test.py
```

Mocks the CISA feed (including conditional-GET/304), the indexer (scroll
search, bulk upserts), and the analysisd socket; verifies feed sync,
alerting, once-per-finding dedup, v1-state migration, and remediation
flagging.

### 2. Rules — `wazuh-logtest`

```bash
sudo /var/ossec/bin/wazuh-logtest
```

Paste (one line):

```json
{"integration":"kev","kev":{"cve":"CVE-2021-44228","vendor_project":"Apache","product":"Log4j2","date_added":"2021-12-10","due_date":"2021-12-24","known_ransomware_campaign_use":"Known","required_action":"Apply updates per vendor instructions."},"asset":{"agent_id":"007","agent_name":"web-prod-01"},"original_vulnerability":{"cve":"CVE-2021-44228"}}
```

Expected: **rule 100212, level 15** (ransomware escalation; non-ransomware
KEV CVEs stop at 100211, also level 15).

### 3. End-to-end on the manager

The sweep reads the inventory, so — unlike v1 — the test does **not**
depend on alert-generation quirks (baseline scans and agent restarts are
fine; anything visible in the dashboard's vulnerability inventory will be
swept):

```bash
# Agent: install a KEV-listed vulnerable package. On Ubuntu 24.04:
sudo apt-get install -y --allow-downgrades inetutils-telnet=2:2.4-2ubuntu1.1
sudo systemctl restart wazuh-agent      # fine in v2 - forces a quick scan

# Manager: once it shows in the dashboard vulnerability inventory, sweep:
sudo /var/ossec/framework/python/bin/python3 /var/ossec/integrations/kev_sweeper.py
sudo tail -5 /var/ossec/logs/kev_sweeper.log
# expect: "KEV MATCH: CVE-2026-24061 on agent <name> (... due 2026-02-16)"
sudo tail /var/ossec/logs/alerts/alerts.json | grep '"id":"1002'
```

The Level 15 alert (and email) should appear within seconds, and the
finding shows up in the `kev-findings` index. Re-running the sweeper is
silent (dedup). Remove/upgrade the package, wait for the inventory to
update, sweep again: the finding flips to `status: remediated`.

Verify the CVE you're testing with is actually in KEV first:

```bash
sudo /var/ossec/framework/python/bin/python3 -c \
  "import json; d=json.load(open('/var/ossec/integrations/kev_db.json')); \
   print('CVE-2026-24061' in d['vulnerabilities'])"
```

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `INDEXER_PASS not set` in `kev_sweeper.log` | Edit `/var/ossec/integrations/kev_sweeper.conf`. The KEV feed still refreshes while this is unresolved; only the sweep is skipped. |
| TLS error talking to the indexer | Set `INDEXER_CA` to the CA that signed the indexer cert (usually `/etc/wazuh-indexer/certs/root-ca.pem`); `INDEXER_VERIFY=no` as a last resort. |
| `IP address mismatch` / `hostname mismatch` from the indexer | The cert's SAN doesn't cover the address in `INDEXER_URL`. Check what it does cover with `openssl s_client -connect 127.0.0.1:9200 </dev/null 2>/dev/null \| openssl x509 -noout -subject -ext subjectAltName` and point `INDEXER_URL` at a listed name/IP (deployment certs often carry only the node's configured IP, not 127.0.0.1). If the indexer ends up addressed via a public IP, make sure 9200 is firewalled. |
| One CVE alerts once per affected package | By design — findings are keyed `agent:CVE:package` for per-package remediation tracking. `wazuh-maild` batches near-simultaneous alerts into one email, so this doesn't multiply email volume. |
| `CERTIFICATE_VERIFY_FAILED` fetching the feed | Wazuh's embedded Python can't find the OS trust store; the sweeper falls back to certifi/system bundles automatically and logs which it used. Behind a TLS-inspecting proxy, set `KEV_CA_BUNDLE=/path/to/proxy-ca.pem` in the cron environment. |
| Vulnerability in inventory but no alert after a sweep | Is the CVE in KEV? (see check above) Was it already alerted? (`kev_sweeper_state.json` — delete to re-alert everything) Is it suppressed? (check `kev_sweeper_ignore.conf` and the log's "Suppressed by allowlist" lines) |
| Detection looks wrong (package is patched) | See "Suppressing false positives / accepted risk" — verify with `dpkg-query -W` vs the inventory doc's `scanner.condition` first; kernel packages usually mean an old image is still installed. |
| `wazuh-logtest` gives rule 23501 instead of 100211+ | The event contains a top-level `vulnerability` field — that namespace belongs to the stock ruleset. v2 events use `original_vulnerability`; check you pasted the v2 sample / are running the v2 script. |
| Alert fires but no email | `<email_notification>` / SMTP not configured in `ossec.conf`; level 15 exceeds the default threshold of 12, so nothing else is needed. |
| Sweep finds 0 matches on a fleet with old packages | Confirm the inventory index name matches `INDEXER_INDEX` (default `wazuh-states-vulnerabilities-*`) and the vulnerability dashboard is populated at all. |

## Design notes

- **Alert once per finding**, keyed `agent:CVE:package` in
  `kev_sweeper_state.json`; remediation prunes the key so regressions
  re-alert. The state file is the only mutable state — delete it to replay.
- **Field namespace:** injected events use `original_vulnerability`, never
  `vulnerability`, because the stock ruleset (rule 23501) captures any JSON
  event with `vulnerability.cve` before custom rules run. The rules group
  is `kev,cisa` — deliberately not `vulnerability-detector`.
- **Rule IDs** 100210–100219 are reserved; adjust in `rules/kev_rules.xml`
  if your deployment already uses that range.
- **Failure isolation:** feed problems never break sweeping (last good
  database is used); indexer problems never corrupt state (state saves only
  after a successful sweep); enrichment-index problems don't block alerting
  for the current run's new findings.
- The KEV catalog updates a few times per week; the conditional GET makes
  the 15-minute cadence essentially free between catalog releases.

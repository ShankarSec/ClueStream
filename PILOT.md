# Pilot and tuning guide (Phase 7)

CLUESTREAM detections are heuristic. A pilot exists to measure how they behave
on **your** logs before you trust them. This guide is a workflow, not a promise
of specific detection rates.

## Guiding rule

> Treat detections, risk scores, correlations and attack chains as analyst
> leads, not proof. A missing alert is never proof that an event did not occur.

## Seven-day pilot

### Day 0 — baseline

1. Keep the current configuration. Start live collection:
   ```bash
   cd ~/Music/CLUESTREAM_v1.0.0_DASHBOARD_REBUILT
   CLUESTREAM_CONFIG=config_collect.yaml .venv/bin/cluestream live --no-browser
   ```
2. Point one Windows host (Winlogbeat + Sysmon) and one Linux host
   (`auth.log`/`syslog` via Filebeat or rsyslog) at the collector.
   See [`COLLECTION.md`](COLLECTION.md).
3. Save the first canonical report as your baseline. Reports are written under
   `reports/<scan_id>/incident_report.json`.
4. Run the evidence baseline:
   ```bash
   cluestream coverage
   cluestream quality
   cluestream audit reports/<scan_id>/incident_report.json
   ```

### Days 1–7 — collect and review

- Review the dashboard queue daily. Record false positives with their
  `source_ip`, `username`, `hostname`, detector name and timestamp.
- Do **not** change thresholds during the first three days; you need a stable
  baseline.
- Keep collecting raw source logs at the host even though CLUESTREAM discards
  normal events — you will need them if a rule is missed.

### Day 7 — derive tuning advice

```bash
cluestream tune reports/<scan_id>/incident_report.json -o reports/<scan_id>
cluestream ioc reports/<scan_id>/incident_report.json
cat reports/<scan_id>/tuning_report.txt
```

`tune` produces **derived, labelled** guidance:

- `OBSERVED` counts: events, alerts, incidents, chains, IOCs, ingestion quality,
  severity and detector breakdown.
- `HYPOTHESIS` threshold review: observed occurrence ranges for detectors that
  map to a config threshold.
- `INFERRED` suppression candidates: entities seen repeatedly in
  low-confidence alerts, **filtered against HIGH/CRITICAL alerts in the same
  report**.
- `coverage_gaps`: data-quality and unsupported-Sigma issues.
- `false_positive_risk`: low-confidence and single-evidence alert ratios.

### Apply changes conservatively

1. Add an allowlist entry only after verifying the entity is genuinely benign.
   Never allowlist an IP/user/host seen in a HIGH or CRITICAL alert.
   ```yaml
   suppression:
     source_ips: ["10.0.0.10"]      # verified printer / scanner
     usernames: ["svc_monitoring"]
     allow_critical: false          # keep false
   ```
2. Change **one** detector threshold at a time. A smaller threshold increases
   sensitivity (more alerts, more noise); a larger one reduces noise but can
   hide real activity.
3. Re-run analysis and compare against the baseline:
   ```bash
   cluestream analyze <same-logs> -o reports/after
   cluestream diff reports/<baseline>/incident_report.json reports/after/<scan_id>/incident_report.json
   cluestream tune reports/after/<scan_id>/incident_report.json
   ```

## Detector thresholds (starting points)

Defaults from `config.yaml`. These are starting points, not recommended values
for your environment — derive changes from your own `tune` output.

| Detector | Config key | Default threshold | Window | Observed signal used by `tune` |
|---|---|---|---|---|
| SSH brute-force | `detection.ssh_bruteforce.threshold` | 4 | 10 min | `occurrence_count` of `SSH_BRUTEFORCE` / `AUTH_BRUTE_FORCE` |
| HTTP brute-force | `detection.http_bruteforce.threshold` | 10 | 10 min | `HTTP_BRUTEFORCE` |
| Web recon | `detection.web_recon.threshold` | 10 | 10 min | `WEB_RECON` / `WEB_RECONNAISSANCE` |
| Port scan | `detection.port_scan.threshold` | 10 | 2 min | `PORT_SCAN` |
| DNS tunneling | `detection.dns_tunneling.threshold` | 8 | 1 min | `DNS_TUNNELING` |
| Generic window | `detection.window_minutes` | 10 | — | affects all windowed detectors |

Other knobs: `dedup.window_minutes` (5), `correlation.window_minutes` (60),
`suppression.*` allowlists, and `sigma.enabled`.

## What to measure before and after

| Signal | Where | Direction |
|---|---|---|
| `alert_count` / severity mix | `summary`, `tuning_report.txt` | fewer low-confidence alerts |
| `low_confidence_ratio_pct` | `tuning_report.txt` | down |
| `coverage_pct`, technique count | `coverage`, `mitre_coverage` | up or stable |
| `ingestion_quality_pct` | `tuning_report.txt` | up / 100 |
| `files_skipped`, `parse_failures` | `ingestion` | down |
| MTTD proxy | earliest source timestamp → first alert `first_seen` | down |
| Storage footprint | `/api/v1/status` storage counts | bounded |

## Guardrails

- Never raise a threshold solely to make alerts disappear.
- Never suppress a source present in a HIGH/CRITICAL alert.
- Do not treat `alert_count == 0` as a clean host.
- Keep `normal_events_hours: 0`; if you enable the evidence vault, keep its TTL
  short and protect the key file.
- Re-run `tune` after every config change; the advisory is only as good as the
  report it was derived from.

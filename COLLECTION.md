# CLUESTREAM live log collection

> **Status:** All phases 1–7 of the collection roadmap are implemented.
> The pilot workflow and threshold guidance are in [`PILOT.md`](PILOT.md).

CLUESTREAM is an **investigation engine**, not a replacement for a SIEM.
This guide describes the new push-based collection path: standard forwarders
on Windows/Linux send events over HTTP to a token-authenticated collector;
CLUESTREAM normalizes, detects, correlates and stores **results only**.

## Architecture

```text
Windows (Sysmon + Event Log) ─┐
Linux  (auth/syslog/auditd)  ─┼─► Winlogbeat / Filebeat ─► Logstash ─┐
Network devices / rsyslog ────┼─► Fluent Bit / rsyslog omhttp ───────┤
                                                                    ▼
                                          POST /api/v1/logs  (127.0.0.1:9000)
                                          Bearer token, 64 MB cap, rate limit
                                                    │
Network devices ──► syslog UDP/TCP :5140 ───────────┤
Exported logs ────► FileWatcher drop folder ────────┤
                                                    ▼
                                  LogParser → EventBuffer → StreamingDetector
                                                    │  (periodic flush)
                                                    ▼
                                  SQLite: alerts, IOCs, cases, evidence
                                  Raw events are analysed and discarded
                                                    │
                                                    ▼
                                  Dashboard :8765 / REST API :8080
```

## Quick start

1. Edit `config_live.yaml` (or a copy referenced by `CLUESTREAM_CONFIG`):

   ```yaml
   mode:
     name: live
   collectors:
     enabled: true
     http:
       enabled: true
       host: "127.0.0.1"      # keep loopback; use a TLS proxy for remote hosts
       port: 9000
       token_file: "./cluestream_collector.token"
     syslog:
       enabled: true
       host: "127.0.0.1"
       port: 5140
       protocol: "udp"
     file_watcher:
       enabled: false         # set directory first, then enable
       directory: ""
       poll_interval: 5.0
   ```

2. Start live mode (a ready-made enabled config is provided as
   `config_collect.yaml`):

   ```bash
   CLUESTREAM_CONFIG=config_collect.yaml .venv/bin/cluestream live --no-browser
   ```

   On first start the token file is created with `0600` permissions. The token
   is **never printed**. Copy it to the forwarder configuration as a Bearer
   token.

3. Test the collector:

   ```bash
   TOKEN=$(cat cluestream_collector.token)
   curl -X POST http://127.0.0.1:9000/api/v1/logs \
     -H "Authorization: Bearer $TOKEN" \
     -H 'Content-Type: application/json' \
     --data-binary @cluestream/collector-config/sample_forwarded_events.json
   ```

4. Check results:

   ```bash
   curl -H "Authorization: Bearer <dashboard-session>" http://127.0.0.1:8080/api/v1/alerts
   curl -H "Authorization: Bearer <dashboard-session>" http://127.0.0.1:8080/api/v1/status
   ```

   The dashboard login password is printed once at startup by `cluestream web`;
   use that session token for `/api/v1/*` endpoints.

## Endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/api/v1/logs` | collector Bearer token | Ingest vendor/raw log batches |
| `POST` | `/api/v1/analyze` | dashboard session | Analyze already-normalized events |
| `GET` | `/api/v1/status` | dashboard session | Collector + storage statistics |
| `GET` | `/api/v1/alerts` | dashboard session | Stored alerts |
| `GET` | `/api/v1/iocs` | dashboard session | Stored alert-linked IOCs |
| `GET` | `/api/v1/health` | none | Liveness and mode |

`POST /api/v1/logs` accepts a JSON array, `{"events": [...]}` (also `logs`
or `records`), or a single event object. Strings are parsed as raw log lines;
objects are mapped through the same normalization path used for offline files
(Sysmon JSON, CloudTrail, Suricata, vendor aliases). A raw line inside
`message`/`msg` is parsed as text when the object itself is unrecognized.

## Forwarder recipes

Ready-to-adapt configurations live in `cluestream/collector-config/`:

| File | Use |
|---|---|
| `winlogbeat.yml` | Windows Security, Sysmon, PowerShell, System log |
| `filebeat.yml` | Linux `auth.log`/`secure`, `syslog`, journald, auditd |
| `logstash-http.conf` | Beats → Logstash → `/api/v1/logs` |
| `rsyslog.conf` | rsyslog `omhttp` for Linux/network devices |
| `fluent-bit.conf` | Lightweight container/host forwarder |
| `sample_forwarded_events.json` | NDJSON/array sample for testing |

Replace `REPLACE_WITH_COLLECTOR_TOKEN` in each recipe with the token file
contents. See `cluestream/collector-config/README.md` for deployment steps.

### Direct syslog (Phase 4)

With `collectors.syslog.enabled: true`, CLUESTREAM listens on UDP or TCP
(default `127.0.0.1:5140`). Each raw message is parsed through the same
`LogParser.parse_text()` path as an offline syslog file. Point rsyslog or a
network device at that port:

```conf
# /etc/rsyslog.d/60-cluestream-syslog.conf
*.* action(type="omfwd" target="127.0.0.1" port="5140" protocol="udp"
           template="RSYSLOG_SyslogProtocol23Format")
```

Test it locally:

```bash
logger -n 127.0.0.1 -P 5140 -d -T "Jan 15 00:01:02 web-01 sshd[1]: Failed password for root from 203.0.113.45 port 1 ssh2"
```

### Drop folder / file watcher (Phase 4)

With `collectors.file_watcher.enabled: true` and a non-empty `directory`,
new or modified files with allowed extensions are parsed with the full offline
`LogParser` (including `.evtx`, `.pcap`, `.gz`, `.zip`). Symlinks and files
over `max_file_mb` are rejected. This is useful for air-gapped sites: copy an
export into the folder, no network needed.

```bash
curl -X POST http://127.0.0.1:9000/api/v1/logs ...   # not needed for drop folder
cp /path/to/exported/auth.log /var/log/cluestream-drop/
```

`GET /api/v1/status` lists each active source with its own counters.

## Storage policy: "malicious only"

The live SQLite database stores `alerts`, `iocs`, `cases`, `evidence` and —
when enabled — `raw_evidence` plus a `retention_audit` table. There is
deliberately **no normal raw-event table**. Normal events are analyzed and
discarded; only alerts and IOCs linked to an alert (`alert_linked: true`) are
persisted.

### Optional sealed evidence vault (Phase 5)

Set `storage.retention.alert_evidence_hours` to a positive value and a
`vault_key_file` to keep a sealed, expiring copy of the source events behind
each alert. The key file is created `0600`; evidence is sealed with an
HMAC-SHA256 counter-mode stream plus an authentication tag, hashed with
SHA-256, and deleted after the TTL by the `RetentionPurger` thread. Every
purge is recorded in `retention_audit`.

```bash
GET /api/v1/retention                  # active policy (never returns the key)
GET /api/v1/raw-evidence               # sealed evidence metadata
GET /api/v1/raw-evidence/{id}          # verified + decrypted record
POST /api/v1/maintenance/purge         # Admin session only
```

> `normal_events_hours` must remain `0`: normal raw events are never stored.
> The vault is at-rest protection, not a substitute for audited AEAD encryption
> or full-disk encryption in high-value deployments.

**Important limitation:** a malicious action that does not match a heuristic
or Sigma rule produces no alert and therefore leaves no record. Missing alerts
are not proof of clean activity. Keep your original Windows/Linux logs
archived separately (compressed) if you need retroactive hunting, and review
`cluestream coverage` regularly.

## Security notes

- Collector token is generated with `secrets.token_urlsafe(32)`, stored `0600`,
  and compared with `hmac.compare_digest`. No token is logged or returned by
  `/api/v1/status`.
- Config validation refuses an enabled HTTP collector without a token file.
- Bind to `127.0.0.1` and terminate TLS at a trusted reverse proxy before
  exposing the port to remote forwarders. The collector itself is plain HTTP.
- Per-source rate limiting and a 64 MB body cap bound hostile input. The
  in-memory buffer is bounded; excess events are dropped and counted.
- Offline mode imports no network modules and never starts a collector.

## Hardening and operations (Phase 6)

- **Durable queue:** `collectors.durable_buffer.enabled` spills overflow events
  into a private `0600` SQLite spool instead of dropping the oldest events.
  The spool is deleted on clean shutdown.
- **Token rotation:**
  ```bash
  cluestream collect-token --config config_collect.yaml rotate
  cluestream collect-token --config config_collect.yaml status
  ```
  Rotation is atomic, prints only the path, and requires a `cluestream live`
  restart plus a forwarder config update.
- **TLS packaging:** `packaging/nginx-cluestream.conf`, `packaging/Caddyfile`,
  `packaging/cluestream-collector.service`, `packaging/run_collector.bat` and
  `packaging/docker-compose.collect.yml`. Never expose plain HTTP directly.
- **Retention purging:** runs automatically at `purge_interval_sec`; can be
  triggered by an Admin via `POST /api/v1/maintenance/purge`.

## Pilot and tuning (Phase 7)

```bash
cluestream tune reports/<scan_id>/incident_report.json -o reports/<scan_id>
```

`tune` is deterministic and evidence-derived. It reports observed counts,
severity/detector breakdowns, threshold-review items labelled `HYPOTHESIS`,
suppression candidates labelled `INFERRED` (filtered against HIGH/CRITICAL
alerts), coverage/data-quality gaps and a next-step checklist. Use
`config_pilot.yaml` for the seven-day baseline and follow [`PILOT.md`](PILOT.md)
for the threshold table, before/after measurement and guardrails.

Out of scope by design: agentless SSH/SMB/WinRM host pull and distributed
multi-node collector fleet management.

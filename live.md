# CLUESTREAM Live Logging — Kali / Linux and Windows

**Audience:** analyst or administrator who needs to turn live collection on, verify it, and turn it off again safely.
**Scope:** the local dashboard (`8765`), REST API (`8080`), HTTP log collector (`9000`), syslog listener (`5140`), drop-folder watcher, and the optional sealed evidence vault.
**Time to complete:** quick start ~5 minutes; full forwarder setup ~30 minutes.

---

## 0. Read this first

### 0.1 What "live log" means in CLUESTREAM

CLUESTREAM is an **investigation engine**, not a SIEM. Enabling live logging means it will start one or more *local* sources that receive events, normalise them, run detection, and store **only results**:

| Source | What it receives | Default endpoint |
|---|---|---|
| HTTP collector | Forwarders pushing JSON batches (Winlogbeat, Filebeat, rsyslog omhttp, Fluent Bit) | `127.0.0.1:9000/api/v1/logs` |
| Syslog listener | Raw syslog messages from network devices or `rsyslog` | `udp://127.0.0.1:5140` |
| File watcher | Log files copied into a drop folder (no network needed) | configured `directory` |

Events are analysed and **discarded**. The live database keeps alerts, alert-linked IOCs, cases, evidence metadata, and — if you enable it — a sealed, expiring copy of the raw events behind each alert. Normal raw logs are never stored.

### 0.2 Port map

| Port | Service | Bind default | Authentication |
|---|---|---|---|
| `8765` | Local dashboard | `127.0.0.1` | Username/password (password printed once at startup) |
| `8080` | REST API | `127.0.0.1` | Dashboard session Bearer token |
| `9000` | HTTP log collector | `127.0.0.1` | Collector Bearer token from `cluestream_collector.token` |
| `5140/udp` | Syslog listener | `127.0.0.1` | None — firewall it / trusted network only |

### 0.3 Golden rules

1. **Never expose plain HTTP to an untrusted network.** Use loopback + TLS reverse proxy (`packaging/nginx-cluestream.conf` or `packaging/Caddyfile`) and a firewall allow-list.
2. **Never paste the collector token or dashboard password into a screenshot, ticket, or chat.**
3. **A missing alert is not proof of a clean host.** Keep original logs archived at the source.
4. Changing configuration requires a **restart** of `cluestream live`. Rotating a token also requires a restart.

---

## 1. Kali / Linux

### 1.1 Quick start (recommended)

The repository ships `config_collect.yaml` with collection already enabled:

```bash
cd ~/Music/CLUESTREAM_v1.0.0_DASHBOARD_REBUILT
CLUESTREAM_CONFIG=config_collect.yaml .venv/bin/cluestream live --no-browser
```

You should see:

```text
[+] ClueStream live API starting on 127.0.0.1:8080
[+] ClueStream live dashboard starting on 127.0.0.1:8765
[+] Raw evidence vault disabled (results-only storage)
[+] Durable event buffer enabled (disk spill)
[+] HTTP log collector on 127.0.0.1:9000/api/v1/logs (Bearer token from ./cluestream_collector.token)
[+] Syslog listener on udp://127.0.0.1:5140
[-] File watcher disabled (collectors.file_watcher.enabled: false)
URL: http://127.0.0.1:8765
Username: admin
Password: <generated once>
```

The token file is created on first start and is never printed:

```bash
cat cluestream_collector.token
stat -c '%a %n' cluestream_collector.token   # must be 600
```

### 1.2 Manual configuration — every key explained

If you prefer your own config or want to enable everything, copy `config_collect.yaml` or edit `config.yaml` and add these blocks:

```yaml
mode:
  name: live                # offline | live | hybrid. "live" enables network components.

collectors:
  enabled: true             # MASTER SWITCH. Nothing starts if this is false.

  batch_size: 100           # events per detection flush
  buffer_size: 10000        # in-memory queue size
  flush_interval_sec: 5.0   # low-volume streams still get checked every 5s
  window_minutes: 10        # detection correlation window

  durable_buffer:           # optional disk spill instead of dropping events
    enabled: true
    max_size: 10000
    spill_threshold_events: 5000
    max_spool_mb: 256
    spool_dir: ""           # "" = private system temp dir (0700/0600, deleted on exit)

  http:
    enabled: true
    host: "127.0.0.1"       # use TLS proxy for remote forwarders; 0.0.0.0 needs a firewall
    port: 9000
    token_file: "./cluestream_collector.token"   # REQUIRED when enabled
    rate_limit_requests: 1000
    rate_limit_window: 60

  syslog:
    enabled: true
    host: "127.0.0.1"
    port: 5140
    protocol: "udp"         # udp | tcp
    max_message_size: 65535

  file_watcher:
    enabled: true
    directory: "/var/log/cluestream-drop"   # MUST exist and be non-empty when enabled
    poll_interval: 5.0
    max_file_mb: 64         # larger files are skipped
    max_events_per_file: 10000
    file_patterns: [".log", ".txt", ".json", ".jsonl", ".csv", ".xml", ".gz", ".zip"]

storage:
  retention:
    normal_events_hours: 0        # MUST be 0 — normal raw events are never stored
    alert_evidence_hours: 72      # 0 = strict results-only; >0 = sealed raw evidence TTL
    max_events_per_alert: 25
    vault_key_file: "./cluestream_vault.key"  # created 0600 on first start
    purge_interval_sec: 3600
```

Create the drop folder if you enabled the watcher:

```bash
sudo mkdir -p /var/log/cluestream-drop
sudo chmod 750 /var/log/cluestream-drop
```

Then start with that config:

```bash
CLUESTREAM_CONFIG=config_collect.yaml .venv/bin/cluestream live --no-browser
```

### 1.3 Verify it is actually working

```bash
# 1. Collector accepts the token
TOKEN=$(cat cluestream_collector.token)
curl -X POST http://127.0.0.1:9000/api/v1/logs \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  --data-binary @cluestream/collector-config/sample_forwarded_events.json

# 2. Wrong token is rejected (expect 401)
curl -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:9000/api/v1/logs \
  -H 'Authorization: Bearer wrong-token' -H 'Content-Type: application/json' -d '{}'

# 3. Ports are listening on loopback only
ss -ltnup | grep -E ':(8080|8765|9000|5140)\b'

# 4. Dashboard works
xdg-open http://127.0.0.1:8765
```

### 1.4 Forward logs from the same Linux machine

**rsyslog → HTTP collector** (`omhttp`):

Use `cluestream/collector-config/rsyslog.conf`, replace `REPLACE_WITH_COLLECTOR_TOKEN`, then:

```bash
sudo cp cluestream/collector-config/rsyslog.conf /etc/rsyslog.d/60-cluestream.conf
sudo rsyslogd -N1 && sudo systemctl restart rsyslog
```

**rsyslog → UDP syslog listener** (simpler, no token):

```conf
*.* action(type="omfwd" target="127.0.0.1" port="5140" protocol="udp"
           template="RSYSLOG_SyslogProtocol23Format")
```

**Fluent Bit:** see `cluestream/collector-config/fluent-bit.conf` (replace the token).
**Filebeat:** see `cluestream/collector-config/filebeat.yml` (sends to a Logstash relay).

### 1.5 Drop folder (air-gapped / no network)

With `file_watcher.enabled: true`, simply copy an exported log into the directory:

```bash
cp /path/to/exported/auth.log /var/log/cluestream-drop/
```

The watcher parses it through the full offline parser (including `.evtx`, `.pcap`, `.gz`, `.zip`), refuses symlinks and files over `max_file_mb`, and deletes nothing.

### 1.6 Enable the sealed evidence vault

In `config.yaml` / `config_collect.yaml`:

```yaml
storage:
  retention:
    alert_evidence_hours: 72
    vault_key_file: "./cluestream_vault.key"
```

Restart `live`. You will see:

```text
[+] Raw evidence vault enabled (72h TTL, sealed)
```

The key file is random 32 bytes, mode `0600`. Each alert can hold a sealed copy of its source events; expired records are purged automatically. Purge manually with an Admin dashboard session:

```bash
# Get a dashboard session token first via POST /api/login, then:
curl -X POST http://127.0.0.1:8080/api/v1/maintenance/purge \
  -H "Authorization: Bearer <dashboard-session-token>" \
  -H "X-CSRF-Token: <csrf-token>"
```

---

## 2. Windows

### 2.1 Install Python and CLUESTREAM

```bat
cd C:\cluestream
python -m venv .venv
.venv\Scripts\pip install -e .
.venv\Scripts\cluestream.exe version
```

Python 3.10 or newer is required.

### 2.2 Configuration

Copy `config_collect.yaml` to `C:\cluestream\config_collect.yaml` and set, at minimum:

```yaml
mode:
  name: live
collectors:
  enabled: true
  http:
    enabled: true
    host: "127.0.0.1"     # or a specific LAN IP behind a TLS proxy
    port: 9000
    token_file: "C:\\cluestream\\cluestream_collector.token"
```

Create the token once:

```bat
.venv\Scripts\cluestream.exe collect-token --config config_collect.yaml rotate
```

### 2.3 Windows event forwarding (Winlogbeat + Sysmon + Logstash)

1. Install **Sysmon** and **Winlogbeat** on the Windows host.
2. Copy `cluestream/collector-config/winlogbeat.yml` to the Winlogbeat config directory; it enables Security, Sysmon, PowerShell 4104 and System channels and flattens the fields CLUESTREAM reads.
3. On a Logstash relay, deploy `cluestream/collector-config/logstash-http.conf` and replace `REPLACE_WITH_COLLECTOR_TOKEN` with the contents of `cluestream_collector.token`.
4. Point Winlogbeat at the relay (`output.logstash.hosts`).
5. Start Winlogbeat as a service.

Alternative agents: `filebeat.yml`, `rsyslog.conf`, `fluent-bit.conf` in the same folder.

### 2.4 Run CLUESTREAM as a Windows service

Use [NSSM](https://nssm.cc/) with the included launcher:

```bat
nssm install ClueStreamCollector "C:\cluestream\packaging\run_collector.bat"
nssm set ClueStreamCollector AppDirectory C:\cluestream
nssm set ClueStreamCollector Start SERVICE_AUTO_START
nssm start ClueStreamCollector
nssm status ClueStreamCollector
```

Full instructions: `packaging/collector-windows.md`.

### 2.5 Windows firewall and remote access

If forwarders are on other machines, do **not** simply bind `0.0.0.0`. Put nginx/Caddy TLS in front (`packaging/nginx-cluestream.conf`, `packaging/Caddyfile`) and allow only your management/forwarder subnets:

```powershell
New-NetFirewallRule -DisplayName "ClueStream TLS proxy" -Direction Inbound `
  -Protocol TCP -LocalPort 443 -Action Allow -RemoteAddress 10.0.0.0/8
```

### 2.6 Verify on Windows

```bat
curl -X POST http://127.0.0.1:9000/api/v1/logs ^
  -H "Authorization: Bearer <token>" -H "Content-Type: application/json" ^
  --data-binary @cluestream\collector-config\sample_forwarded_events.json
```

Open `http://127.0.0.1:8765`, sign in with the password shown in the service console/log.

---

## 3. How to disable live logging

### 3.1 Stop vs disable

| Goal | What to do |
|---|---|
| Stop temporarily | `Ctrl+C` in the terminal, or `nssm stop ClueStreamCollector`, or `sudo systemctl stop cluestream-collector` |
| Stop permanently at boot | disable the service (`nssm set ... Start SERVICE_DISABLED` / `sudo systemctl disable ...`) |
| Stop accepting logs but keep dashboard | set `collectors.enabled: false`, restart |
| Return to fully offline | set `mode.name: offline` or use `config_offline.yaml`, restart |

### 3.2 Disable each source individually

```yaml
collectors:
  enabled: false        # master switch — overrides all sources
  http:
    enabled: false
  syslog:
    enabled: false
  file_watcher:
    enabled: false
  durable_buffer:
    enabled: false
```

Restart `cluestream live` (or start `cluestream web` if you only want the dashboard). Confirm the ports are closed:

```bash
pgrep -af "cluestream live"          # should show nothing
ss -ltnup | grep -E ':(9000|5140)\b' # should show nothing
```

On Windows:

```bat
nssm stop ClueStreamCollector
netstat -ano | findstr ":9000"
```

### 3.3 Disable the vault and remove stored evidence

```yaml
storage:
  retention:
    alert_evidence_hours: 0     # new alerts will no longer store raw evidence
    vault_key_file: ""
```

Restart, then purge existing sealed records as an Admin via `POST /api/v1/maintenance/purge`, or delete the live database entirely (this removes all alerts, IOCs, cases and evidence):

```bash
rm -f cluestream_live.db cluestream_live.db-wal cluestream_live.db-shm
shred -u cluestream_vault.key 2>/dev/null || rm -f cluestream_vault.key
```

> Deleting the database is irreversible. Export anything you need first.

### 3.4 Revoke a collector token

Rotating invalidates the previous token immediately **after** the collector restarts:

```bash
cluestream collect-token --config config_collect.yaml rotate
cluestream collect-token --config config_collect.yaml status    # metadata only, never the token
```

Update every forwarder with the new token, then restart `live`. Delete `cluestream_collector.token` only when you are permanently disabling the collector.

### 3.5 Return to offline mode

```bash
CLUESTREAM_CONFIG=config_offline.yaml .venv/bin/cluestream analyze <logs> -o reports/
```

In offline mode no network modules are imported or started. Verify with:

```bash
CLUESTREAM_CONFIG=config_offline.yaml .venv/bin/cluestream live
# Expected: "Live mode required ..." or no listener on 9000/5140
```

### 3.6 Full cleanup checklist

- [ ] Stop the process / service
- [ ] Set `collectors.enabled: false` (and `mode.name: offline` if desired)
- [ ] Close firewall rules for `8080`, `8765`, `9000`, `5140`
- [ ] Rotate or delete the collector token
- [ ] Purge or delete the live DB and vault key
- [ ] Verify with `ss -ltnup` / `netstat -ano` that no ports remain open
- [ ] Keep archived original logs at the host (CLUESTREAM does not retain them)

---

## 4. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `Log collectors disabled (collectors.enabled: false)` | You are using `config.yaml`. Set `collectors.enabled: true` or use `config_collect.yaml`. |
| `token_file is required` | Enabled HTTP collector with empty `token_file`. Set a path; it is generated on first start. |
| `directory is required` | File watcher enabled with empty `directory`. Create the folder and set the path. |
| `address already in use` | Port occupied by another process. Find it with `ss -ltnp \| grep 9000` and stop it, or change the port. |
| HTTP `401` | Wrong collector token. Copy the exact contents of `cluestream_collector.token`; use `Authorization: Bearer <token>`. |
| `Permission denied` on token/key | File must be mode `0600` and owned by the service user: `chmod 600 cluestream_collector.token`. |
| Dashboard shows 0 alerts | No events matched a detector, or wrong scan scope. Check the Log Explorer first, then run `cluestream coverage`. |
| Remote forwarder cannot connect | Collector binds `127.0.0.1`. Use a TLS reverse proxy or a firewalled bind address. |
| Raw evidence not stored | `alert_evidence_hours: 0` (default). Set it above 0 and restart. |
| Vault key lost | Sealed evidence cannot be decrypted. Delete the old records and generate a new key. |

---

## 5. Security checklist

- [ ] Loopback bind unless a TLS reverse proxy + firewall allow-list is in place
- [ ] Collector token `0600`, rotated regularly, never logged or shared
- [ ] Dashboard password kept private; MFA enabled for Admin accounts
- [ ] Vault key `0600`, backed up securely if the vault is used
- [ ] `suppression.allow_critical: false`
- [ ] Original logs archived at the source for retroactive hunting
- [ ] Regular `cluestream audit`, `coverage`, and `quality` runs

---

## 6. Command reference

| Task | Command |
|---|---|
| Start live with collection | `CLUESTREAM_CONFIG=config_collect.yaml .venv/bin/cluestream live --no-browser` |
| Start dashboard only | `.venv/bin/cluestream web --no-browser` |
| Show token metadata | `.venv/bin/cluestream collect-token --config config_collect.yaml status` |
| Rotate token | `.venv/bin/cluestream collect-token --config config_collect.yaml rotate` |
| Test collector | `curl -X POST http://127.0.0.1:9000/api/v1/logs -H "Authorization: Bearer $(cat cluestream_collector.token)" -H 'Content-Type: application/json' --data-binary @cluestream/collector-config/sample_forwarded_events.json` |
| Check listeners (Linux) | `ss -ltnup \| grep -E ':(8080\|8765\|9000\|5140)\b'` |
| Check listeners (Windows) | `netstat -ano \| findstr ":9000"` |
| Stop service (Windows) | `nssm stop ClueStreamCollector` |
| Stop service (Linux) | `sudo systemctl stop cluestream-collector` |
| Purge expired evidence | `POST http://127.0.0.1:8080/api/v1/maintenance/purge` (Admin session) |

**Related files:** `COLLECTION.md` (architecture), `DEPLOYMENT.md` (service packaging), `SECURITY.md`, `PILOT.md` (tuning), `packaging/` (nginx/Caddy/systemd/Windows assets), `cluestream/collector-config/` (agent configs).

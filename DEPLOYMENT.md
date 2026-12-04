# CLUESTREAM Deployment Guide

Deployment options for CLUESTREAM v1.0.0 in both offline and live modes.

---

## Table of Contents

1. [Overview](#overview)
2. [Offline Deployment](#offline-deployment)
3. [Live Deployment](#live-deployment)
4. [Docker Deployment](#docker-deployment)
5. [Systemd Service](#systemd-service)
6. [Configuration](#configuration)
7. [Security Checklist](#security-checklist)
8. [Upgrading](#upgrading)

---

## Overview

CLUESTREAM supports two operation modes:

| Mode | Network | Primary Use Case |
|------|---------|------------------|
| **Offline** (default) | No outbound connections; optional loopback dashboard | Air-gapped analysis, DFIR |
| **Live** | Local HTTP REST API + dashboard | Authenticated batch-event analysis and case/evidence workflows |
| **Hybrid** | Shared mode flag; verify individual command behavior | Mixed local workflows |

Offline mode is the default. Live mode is opt-in via `cluestream live` or
`CLUESTREAM_MODE=live`. The live command currently serves the REST API and
dashboard; API analysis is request/batch driven. Built-in streaming source
classes are not started by this command in this release.

---

## Offline Deployment

### Option 1: Development install (recommended for testing)

```bash
bash setup_offline.sh
# Creates .venv, installs offline-only dependencies
.venv/bin/cluestream version
.venv/bin/cluestream analyze /path/to/logs --output json,html,txt -o ./reports
```

### Option 2: Global install with pipx

```bash
bash install-global.sh
# Installs cluestream into an isolated pipx environment
cluestream version
cluestream analyze /path/to/logs --output json,html,txt -o ./reports
```

### Option 3: Source tree runner

```bash
# Run from source without installation
python3 -m cluestream.cli analyze /path/to/logs --output json -o ./reports
# or
./cluestream_runner analyze /path/to/logs --output json -o ./reports
```

### Option 4: Docker (offline image)

```bash
docker build -t cluestream:offline -f Dockerfile.offline .
docker run --rm \
  -v /path/to/logs:/logs:ro \
  -v /path/to/reports:/reports \
  cluestream:offline analyze /logs --output json,html,txt -o /reports
```

The offline image contains **zero network-dependent packages**.

---

## Live Deployment

### Option 1: Live install (REST API, batch analysis, persistent storage and MFA)

```bash
bash setup_live.sh
# Installs the package; live mode has no additional third-party dependencies
.venv/bin/cluestream live --host 127.0.0.1 --port 8080
```

### Option 2: Docker (live image)

```bash
docker build -t cluestream:live -f Dockerfile.live .
docker run --rm -p 127.0.0.1:8080:8080 -p 127.0.0.1:8765:8765 \
  -v /path/to/reports:/reports \
  -v cluestream-state:/app/cluestream_web_state \
  cluestream:live
```

### Option 3: Systemd service (local Linux deployment)

```bash
# Install the isolated CLI and create the dedicated cluestream service account
sudo packaging/install.sh
# Prepare live-mode configuration and writable runtime directories
sudo cp config_live.yaml /etc/cluestream/config_live.yaml
sudo mkdir -p /opt/cluestream/reports /opt/cluestream/cluestream_web_state
sudo chown -R cluestream:cluestream /opt/cluestream/reports /opt/cluestream/cluestream_web_state
# Install the systemd unit
sudo cp packaging/cluestream-live.service /etc/systemd/system/

sudo systemctl daemon-reload
sudo systemctl enable cluestream-live
sudo systemctl start cluestream-live
sudo systemctl status cluestream-live
```

---

## Docker Deployment

### Build images

```bash
# Offline image (zero network deps)
docker build -t cluestream:offline -f Dockerfile.offline .

# Live image (REST API, batch analysis, persistent storage and MFA)
docker build -t cluestream:live -f Dockerfile.live .
```

### Run offline container

```bash
docker run --rm \
  -v $(pwd)/logs:/logs:ro \
  -v $(pwd)/reports:/reports \
  cluestream:offline \
  analyze /logs --output json,html,txt -o /reports
```

### Run live container

```bash
docker run --rm -d \
  --name cluestream-live \
  -p 127.0.0.1:8080:8080 -p 127.0.0.1:8765:8765 \
  -v $(pwd)/reports:/reports \
  -v cluestream-state:/app/cluestream_web_state \
  cluestream:live
```

### Docker Compose example

```yaml
version: '3.8'
services:
  cluestream-live:
    image: cluestream:live
    ports:
      - "127.0.0.1:8080:8080"
      - "127.0.0.1:8765:8765"
    volumes:
      - ./logs:/logs:ro
      - ./reports:/reports
      - cluestream-state:/app/cluestream_web_state
    environment:
      - CLUESTREAM_MODE=live
      - CLUESTREAM_REPORTS_DIR=/reports
    restart: unless-stopped
    security_opt:
      - no-new-privileges:true
volumes:
  cluestream-state:
```

---

## Systemd Service

The `packaging/cluestream-live.service` file provides a hardened systemd
service template for local live-mode use. It binds to loopback and does not
provide TLS itself.

### Install

```bash
sudo packaging/install.sh
sudo cp config_live.yaml /etc/cluestream/config_live.yaml
sudo mkdir -p /opt/cluestream/reports /opt/cluestream/cluestream_web_state
sudo chown -R cluestream:cluestream /opt/cluestream/reports /opt/cluestream/cluestream_web_state
sudo cp packaging/cluestream-live.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cluestream-live
```

### Manage

```bash
sudo systemctl status cluestream-live
sudo systemctl restart cluestream-live
sudo systemctl stop cluestream-live
journalctl -u cluestream-live -f
```

The service runs as a dedicated `cluestream` user with security hardening
(NoNewPrivileges, PrivateTmp, ProtectSystem=strict, etc.).

---

## Configuration

Configuration is loaded from `config.yaml` with CLI override support via
`--set KEY=VALUE`.

### Configuration files

| File | Purpose |
|------|---------|
| `config_offline.yaml` | Offline-only configuration |
| `config_live.yaml` | Live mode configuration |

### Key configuration domains

| Domain | Description |
|--------|-------------|
| `mode` | Operation mode (offline/live/hybrid) + live bind settings |
| `detection` | Heuristic detector thresholds and windows |
| `dedup` / `correlation` | Alert deduplication and incident correlation windows |
| `sigma` | Sigma rule engine settings |
| `processing` | Resource guards (spool, batch, memory, runtime) |
| `report` | Report redaction settings |
| `investigation` | Evidence-aware dedup mode |
| `suppression` | Allowlists for IPs, usernames, hostnames, alert types |
| `triage` | Critical hosts/users for priority assignment |

### Example: Override detection threshold

```bash
cluestream analyze /logs --set detection.ssh_bruteforce.threshold=5
cluestream analyze /logs --set max_events=500000
```

---

## Security Checklist

### Offline mode

- [ ] No outbound network services are used by offline analysis (the optional dashboard binds to loopback)
- [ ] All input files are validated (extension allowlisting, path traversal)
- [ ] SHA-256 evidence manifests are generated for all input files
- [ ] Reports are written to directory with mode 0o700 permissions

### Live mode (additional)

- [ ] Keep API/dashboard on loopback, or place behind a trusted TLS-terminating reverse proxy before remote access
- [ ] CORS origins restricted (`live_cors_origins`)
- [ ] Rate limiting configured (`live_rate_limit_requests`, `live_rate_limit_window`)
- [ ] Strong passwords (min 10 characters) for all user accounts
- [ ] MFA enabled for admin accounts (TOTP)
- [ ] Session timeout 30 minutes (sliding)
- [ ] CSRF tokens validated on all mutating endpoints
- [ ] Security headers present (CSP, HSTS, X-Frame-Options, etc.)
- [ ] Database file permissions 0o600
- [ ] State directory permissions 0o700

---

## Collector Deployment (Phases 1–6)

Live mode can collect logs from Windows and Linux hosts through three sources:

| Source | Config key | Default endpoint |
|---|---|---|
| HTTP forwarders | `collectors.http` | `127.0.0.1:9000/api/v1/logs` |
| Syslog listener | `collectors.syslog` | `udp://127.0.0.1:5140` |
| Drop folder | `collectors.file_watcher` | configured directory |

Start everything with:

```bash
CLUESTREAM_CONFIG=config_collect.yaml .venv/bin/cluestream live --no-browser
```

The token is created `0600` on first start; copy it into every forwarder as a
Bearer token. Rotate it with `cluestream collect-token rotate` and restart the
service. See [`COLLECTION.md`](COLLECTION.md) and
[`cluestream/collector-config/`](cluestream/collector-config/) for Beats,
Logstash, rsyslog and Fluent Bit examples.

For remote hosts, terminate TLS at a reverse proxy
(`packaging/nginx-cluestream.conf` or `packaging/Caddyfile`) and allow-list
forwarder networks. Do not bind `0.0.0.0` without a firewall.

For a measured rollout, start with `config_pilot.yaml`, keep a baseline report,
then run `cluestream tune <report>` and follow [`PILOT.md`](PILOT.md) before
changing any threshold or allowlist.

Service packaging:

- Linux: `packaging/cluestream-collector.service` (systemd)
- Windows: `packaging/run_collector.bat` + `packaging/collector-windows.md` (NSSM)
- Containers: `packaging/docker-compose.collect.yml`

### Retention

By default only alerts, alert-linked IOCs, cases and evidence are stored. To
keep a sealed, expiring copy of the events behind each alert for re-hunting,
set `storage.retention.alert_evidence_hours` and `vault_key_file` in the config.
Normal raw events are never stored (`normal_events_hours` must stay `0`).

---

## Upgrading

### From offline to live

```bash
# Live mode is already included; no additional dependency install is required
# Verify live subcommand is available
.venv/bin/cluestream live --help
```

### From live to offline

```bash
# No live-only third-party dependencies are installed
# Offline mode is the default; no configuration change needed
```

### Version upgrade

```bash
# Re-run setup script (reuses existing .venv)
bash setup_offline.sh
# or
bash setup_live.sh
# Verify
.venv/bin/cluestream version
```

---

## Support

- **Issues**: GitHub issues at ShankarSec/cluestream
- **Documentation**: `README.md`, `API.md`, `SECURITY.md`, `MIGRATION.md`
- **License**: MIT License

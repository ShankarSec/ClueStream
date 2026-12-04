# CLUESTREAM v1.0.0 — Operation and Configuration Notes

This document describes the two supported operating paths in the current release.

## Offline mode

Offline mode is the default. It analyzes supplied files/directories and writes reports locally. It makes no outbound network connections. The optional dashboard binds to loopback by default.

```bash
bash setup_offline.sh
.venv/bin/cluestream analyze samples/auth_sample.log -o ./reports
.venv/bin/cluestream web --no-browser
```

## Live mode

Live mode starts the authenticated REST API and dashboard. The REST API accepts submitted event batches for analysis and provides alert, IOC, case and evidence endpoints. Live records are stored in SQLite by default. Local accounts, role-based access control and TOTP MFA are available through the dashboard.

**Current limitation:** the standalone file-watcher, syslog listener, HTTP collector and streaming detector modules are not orchestrated by the `cluestream live` command. Do not describe this release as a fully integrated continuous log-streaming service.

```bash
bash setup_live.sh
.venv/bin/cluestream live --host 127.0.0.1 --port 8080 --no-browser
```

Default endpoints:

- Dashboard: `http://127.0.0.1:8765`
- REST API: `http://127.0.0.1:8080`

The built-in servers use HTTP, not HTTPS. Keep them on loopback for local use. For remote access, place them behind a trusted TLS-terminating reverse proxy, restrict the upstream to a private interface, and configure firewall/CORS rules. The `--host` and `--port` CLI arguments override the corresponding configuration values.

## Configuration

Set `CLUESTREAM_CONFIG` to the path of a YAML configuration file, or use the default `config.yaml`. The live configuration template is `config_live.yaml`. Important live settings are:

```yaml
mode:
  name: live
  live_bind_host: "127.0.0.1"
  live_bind_port: 8080
  live_cors_origins: []
  live_rate_limit_requests: 100
  live_rate_limit_window: 60
  live_storage_backend: sqlite
  live_storage_path: "./cluestream_live.db"
```

## Compatibility

Existing offline CLI workflows remain available. Live mode is opt-in and does not change the default behavior of `cluestream analyze`.

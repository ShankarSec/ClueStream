# Deployment assets

| File | Purpose |
|---|---|
| `cluestream-collector.service` | systemd unit for `cluestream live` |
| `nginx-cluestream.conf` | TLS reverse proxy for `/logs`, dashboard and API |
| `Caddyfile` | Caddy alternative with automatic certificates |
| `run_collector.bat` | Windows launcher for NSSM |
| `collector-windows.md` | Windows service + Winlogbeat instructions |
| `docker-compose.collect.yml` | Container deployment with nginx proxy |

General guidance lives in [`DEPLOYMENT.md`](../DEPLOYMENT.md) and
[`COLLECTION.md`](../COLLECTION.md). Security notes are in
[`SECURITY.md`](../SECURITY.md).

Before exposing anything beyond localhost: set a firewall allow-list, terminate
TLS at the proxy, rotate the collector token with
`cluestream collect-token rotate`, and confirm the dashboard password is not
reused elsewhere.

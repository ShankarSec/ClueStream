# ClueStream Dual-Mode Module Ownership Map

This document maps every ClueStream module to its availability across
operation modes: OFFLINE, LIVE, HYBRID.

Legend:
- ✅  Available and functional in this mode
- ⚠️  Available but extended/modified for this mode
- ❌  Not available in this mode

| Module | OFFLINE | LIVE | HYBRID | Notes |
|--------|---------|------|--------|-------|
| `cluestream/__init__.py` | ✅ | ✅ | ✅ | Package init |
| `cluestream/mode.py` | ✅ | ✅ | ✅ | **New** — OperationMode enum |
| `cluestream/cli.py` | ✅ | ✅ | ✅ | Extended with `--mode` + `live` subcommand |
| `cluestream/config.py` | ✅ | ✅ | ✅ | Extended with `mode` config domain |
| `cluestream/engine.py` | ✅ | ✅ | ✅ | Mode-aware facade |
| `cluestream/pipeline.py` | ✅ | ⚠️ | ✅ | Extended with `mode` param |
| `cluestream/ingestion.py` | ✅ | ⚠️ | ✅ | Extended with streaming sources |
| `cluestream/models.py` | ✅ | ✅ | ✅ | Shared data models |
| `cluestream/reporter.py` | ✅ | ✅ | ✅ | Shared report generation |
| `cluestream/cache.py` | ✅ | ✅ | ✅ | Shared caching |
| `cluestream/watchlist.py` | ✅ | ✅ | ✅ | Shared IOC watchlist |
| `cluestream/severity.py` | ✅ | ✅ | ✅ | Shared severity calculation |
| `cluestream/mitre.py` | ✅ | ✅ | ✅ | Shared MITRE mapping |
| `cluestream/reporting/` | ✅ | ✅ | ✅ | All 7 formats shared |
| `cluestream/detections/` | ✅ | ✅ | ✅ | All 44+ detectors shared |
| `cluestream/web/server.py` | ✅ | ⚠️ | ✅ | Extended with API endpoints |
| `cluestream/web/static/` | ✅ | ⚠️ | ✅ | Extended with live views |
| `cluestream/web/upload.py` | ✅ | ✅ | ✅ | Shared upload handling |
| `cluestream/api/` | ❌ | ✅ | ✅ | **New** — REST API package |
| `cluestream/api/server.py` | ❌ | ✅ | ✅ | **New** — HTTP API server |
| `cluestream/api/handlers/` | ❌ | ✅ | ✅ | **New** — Request handlers |
| `cluestream/api/middleware/` | ❌ | ✅ | ✅ | **New** — Auth, CORS, rate limit |
| `cluestream/api/models.py` | ❌ | ✅ | ✅ | **New** — API request/response models |
| `cluestream/streaming/` | ❌ | ✅ | ✅ | **New** — Streaming ingestion |
| `cluestream/streaming/manager.py` | ❌ | ✅ | ✅ | **New** — Streaming manager |
| `cluestream/streaming/sources/` | ❌ | ✅ | ✅ | **New** — Ingestion sources |
| `cluestream/streaming/detector.py` | ❌ | ✅ | ✅ | **New** — Streaming detection |
| `cluestream/streaming/buffer.py` | ❌ | ✅ | ✅ | **New** — Thread-safe event buffer |
| `cluestream/storage/` | ❌ | ✅ | ✅ | **New** — Persistent storage |
| `cluestream/storage/backend.py` | ❌ | ✅ | ✅ | **New** — Abstract backend |
| `cluestream/storage/sqlite_backend.py` | ❌ | ✅ | ✅ | **New** — SQLite implementation |
| `cluestream/storage/models.py` | ❌ | ✅ | ✅ | **New** — Storage data models |
| `cluestream/storage/manager.py` | ❌ | ✅ | ✅ | **New** — Storage manager |
| `cluestream/auth/` | ✅ | ⚠️ | ✅ | Extended for multi-user |
| `cluestream/auth/validation.py` | ⚠️ | ✅ | ✅ | **New** — Input validation |
| `cluestream/auth/service.py` | ⚠️ | ✅ | ✅ | **New** — Auth service |
| `cluestream/auth/rbac.py` | ❌ | ✅ | ✅ | **New** — Role-based access control |
| `cluestream/auth/mfa.py` | ❌ | ✅ | ✅ | **New** — TOTP MFA |
| `cluestream/auth/sso.py` | ❌ | ✅ | ✅ | **New** — SSO/OIDC framework |

## Collection wiring (Phase 1–3)

| Component | OFFLINE | LIVE | Notes |
|-----------|---------|------|-------|
| `streaming/sources/http_collector.py` | ❌ | ✅ | Token-authenticated `POST /api/v1/logs`, now started by `cli.py live` when `collectors.http.enabled` |
| `streaming/manager.py` | ❌ | ✅ | Normalizes raw events, periodic flush, alert callback to shared storage |
| `api/handlers/ingest.py` | ❌ | ✅ | Forwarder batch ingest; persists alerts and alert-linked IOCs only |
| `api/handlers/status.py` | ❌ | ✅ | `GET /api/v1/status` (no tokens or raw events returned) |
| `streaming/sources/syslog.py` | ❌ | ✅ | UDP/TCP raw syslog, started by `live` when `collectors.syslog.enabled` |
| `streaming/sources/file_watcher.py` | ❌ | ✅ | Drop-folder polling, started by `live` when `collectors.file_watcher.enabled` |

See [`COLLECTION.md`](../COLLECTION.md) for configuration and forwarder recipes.

## Design Rules

1. **Offline mode compiles to zero network code.** Any module marked ❌ for
   OFFLINE must never be imported when `mode == OperationMode.OFFLINE`.

2. **Shared core:** Detection engine, report formats, evidence models, and
   MITRE mapping are identical in all modes.

3. **Mode isolation:** The `mode` value flows through config so every
   component can adapt its behavior without code forking.

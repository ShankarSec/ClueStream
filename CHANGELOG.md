# Changelog

All notable changes to CLUESTREAM are documented here. This project follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] — 2026-12-04

### Added — analysis core

- Multi-format ingestion: syslog, auth, Windows Security/Sysmon/EVTX, Apache,
  Nginx, IIS, firewall/IDS/DNS, CloudTrail, CSV/JSON/gzip/ZIP/PCAP.
- 44 heuristic detectors and 97 bundled Sigma rules with custom rule support,
  suppression allowlists, deduplication and confidence scoring.
- Correlation, modelled attack chains, triage, MITRE ATT&CK v14.1 mapping,
  risk scoring, IOC extraction, STIX 2.1 export and SHA-256 evidence manifests.

### Added — Phases 1–4, live collection

- Authenticated REST API (`POST /api/v1/analyze`, `POST /api/v1/logs`,
  `/api/v1/alerts`, `/api/v1/iocs`, cases, evidence, health).
- Token-authenticated HTTP log collector for Winlogbeat, Filebeat, rsyslog
  omhttp and Fluent Bit, with rate limiting and a 64 MB body cap.
- UDP/TCP syslog listener and file-watcher drop folder wired into `cluestream live`.
- Shared storage for API and collectors; only alerts, alert-linked IOCs, cases
  and evidence are persisted. Normal raw events are discarded.
- Forwarder recipes in `cluestream/collector-config/`.

### Added — Phases 5–6, retention and operations

- Optional sealed, expiring raw-evidence vault with `0600` key, SHA-256 hash,
  HMAC-SHA256 authentication tag and automatic retention purger.
- Admin-only `POST /api/v1/maintenance/purge` and `/api/v1/retention`,
  `/api/v1/raw-evidence` endpoints.
- Durable SQLite event queue that spills bursts to disk instead of dropping.
- `cluestream collect-token rotate|status` for atomic token rotation.
- TLS reverse-proxy examples, systemd unit, Windows NSSM guide and Docker
  Compose deployment assets in `packaging/`.

### Added — Phase 7, pilot and reporting

- Deterministic `cluestream tune` advisory: threshold review, suppression
  candidates, coverage gaps and next steps.
- `PILOT.md` seven-day rollout workflow with threshold table and guardrails.
- Redesigned local dashboard: nine workspaces, split-screen login with the
  bundled banner, unified filter bars, decluttered trend and ATT&CK charts,
  Log Explorer, Tuning Advisor and Live Monitor.
- `cluestream brief` exporter: human-readable, full-content PDF/DOCX incident
  brief with At a glance, What happened, Key findings, MITRE, IOCs, attack
  chains, next steps and evidence-integrity notes.

### Changed

- Default live bind address is `127.0.0.1`; no fake TLS flags are advertised.
- Documentation reconciled with actual behaviour in README, API, deployment,
  collection, security and release-readiness guides.

### Security

- No telemetry, no automatic updates, no remote enrichment.
- Collector tokens and vault keys are generated locally with `0600` permissions
  and are never printed or stored in the repository.
- Dashboard uses salted PBKDF2-SHA256 credentials, CSRF tokens, RBAC, TOTP MFA
  and 30-minute idle sessions.

[1.0.0]: https://github.com/ShankarSec/ClueStream/releases/tag/v1.0.0

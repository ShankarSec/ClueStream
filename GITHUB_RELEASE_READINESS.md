# CLUESTREAM v1.0.0 — GitHub Release Readiness

**Status:** ready to publish after the cleanup and checks below. All seven roadmap
phases are implemented: offline analysis, live REST API, HTTP/syslog/drop-folder
collection, retention vault, durable queue, token rotation, TLS packaging, pilot
tuning, redesigned dashboard, and PDF/DOCX incident briefs.

## What was corrected for this release

- Reconciled README, API, deployment, migration, collection, pilot and security
  documentation with the code that actually runs.
- Removed misleading `--tls`, `--cert` and `--key` switches. Built-in services use
  HTTP; remote access requires a trusted TLS-terminating reverse proxy.
- Default bind address is `127.0.0.1`; explicit `--host`/`--port` are honoured.
- Removed unused live-only PyOTP/JWT dependencies. TOTP is implemented locally;
  OIDC/SSO remains a documented stub.
- Fixed Docker build paths, systemd unit and CI references.
- Added ignore rules for local databases, credentials, certificates, runtime
  state, generated reports and release artifacts.
- Wired the HTTP collector, syslog listener and file watcher into `cluestream live`.
- Added encrypted expiring evidence vault (`0600` key), Admin purge endpoint and
  automatic retention purger.
- Added a durable SQLite-backed event queue, token rotation CLI and packaging
  assets (nginx/Caddy/systemd/NSSM/Docker Compose).
- Added deterministic tuning advisory (`cluestream tune`), pilot guide, log/tuning
  dashboard workspaces, decluttered charts and a human-readable PDF/DOCX brief
  (`cluestream brief`).
- Redesigned the login page and dashboard with the supplied banner artwork.

## Local verification (final pass)

| Check | Result |
|---|---|
| Full pytest suite | **307 passed, 0 failed** |
| `pyflakes` on changed modules | **clean** |
| Headless-browser rendering of login + nine workspaces | **passed** (no JS errors) |
| PDF brief rendering (`pdftoppm`) and text extraction | **passed**, full content, no clipped cells |
| DOCX brief content inspection | **passed** |
| Authenticated `/api/logs`, `/api/tune`, retention endpoints | **passed** |
| Collector token auth (401 vs 200) and file/symlink guards | **passed** |
| Python compile / CLI version / live help | **passed** |

## Files removed before upload

The following generated or sensitive artifacts are **not part of the source tree**:

- `__pycache__/` directories and `*.pyc` files
- `.pytest_cache/`, `cluestream.egg-info/`
- `cluestream_collector.token` (live secret, regenerated on first start)
- `cluestream_vault.key` (if generated, regenerated when the vault is enabled)
- `cluestream_live.db`, `*.db-wal`, `*.db-shm`
- `cluestream_web_state/` (contains local accounts, MFA secrets and audit log)
- empty `reports/` directory (reports are generated per scan)

`.venv/` is intentionally left on the machine for local use but excluded by
`.gitignore`; do not include it in a manual ZIP.

## Publish assets added

- `docs/screenshots/` with login, Command Overview, Log Explorer, Tuning
  Advisor, Entities & IOCs, the PDF brief and a short `demo.gif`.
- Replaced the outdated pale-blue `DASHBOARD_PREVIEW_SAMPLE.png` with the
  current navy/cyan dashboard screenshot.
- `CHANGELOG.md`, `CONTRIBUTING.md`, `CITATION.cff` and `UPLOADING.md` (full
  step-by-step GitHub push, topics, About text and release instructions).
- README now links all new guides and embeds the current screenshots.

## Remaining limitations to disclose honestly

- This is an investigation aid, **not** a production SIEM or EDR.
- Built-in services are plain HTTP; no native HTTPS. Use the TLS proxy examples.
- No agentless SSH/SMB/WinRM host pull and no distributed multi-node fleet management.
- The optional vault uses a standard-library HMAC-SHA256 counter-mode construction,
  not an audited AEAD cipher; use volume encryption for high-value deployments.
- OIDC/SSO is a stub; Sigma support is a documented subset; no remote enrichment.
- Detections, scores and attack chains are analyst leads, not proof. Absence of an
  alert is not proof an event did not occur.

## Before making the repository public

1. Run `git status --short` and confirm no `.venv`, token, key, DB or report files appear.
2. Confirm the collector token and vault key are absent from history if the repo already exists.
3. Push, then wait for Linux and Windows CI. Resolve any static-check failures.
4. Test Docker images on a Docker-capable machine if you advertise container support.
5. Do not describe v1.0.0 as a production-ready streaming SIEM or as providing native HTTPS.

## Suggested Git commands

New repository:

```bash
git init
git add .
git status --short
git commit -m "Release CLUESTREAM v1.0.0"
git branch -M main
git remote add origin https://github.com/ShankarSec/ClueStream.git
git push -u origin main
```

If the GitHub repository already has commits, clone it first and copy the source
files into that working tree rather than creating a separate history.

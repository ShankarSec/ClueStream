# CLUESTREAM Dashboard — Full UI Replacement

**Release:** v1.0.0
**Scope:** Full replacement of the primary local web dashboard frontend using the supplied `cluestream_dashboard_prototype.html` as the visual and interaction reference.

> **Phase 7 refresh:** the frontend has since been redesigned again with a
> distinct dark-navy/cyan identity, a split-screen login page using the
> official `cluestream/web/static/banner.png`, a nine-workspace navigation
> (added **Log Explorer**, **Tuning Advisor** and **Live Monitor**), unified
> filter bars, and two new authenticated endpoints (`/api/logs`, `/api/tune`).
> See the "Phase 7 interface refresh" section at the end of this document.

## Design direction implemented

The replacement adopts the reference's investigation-workbench structure rather than retaining the earlier fragmented dashboard page model:

- Pale-blue application canvas, white evidence cards, subtle blue borders, and indigo primary actions.
- Fixed compact left navigation with grouped Workspace, Analysis, and Operations sections.
- Sticky topbar with scan selector, global search, server mode indicator, ingestion action, refresh and logout.
- Responsive content grid with compact statistics, charts, evidence tables, and investigation split panes.
- Six primary workspaces with contextual sub-tabs where appropriate.
- Mobile layout with collapsible navigation and horizontally scrollable data tables.

The frontend is self-contained. It does not load Tailwind, Google Fonts, icon libraries, analytics scripts, or any other third-party CDN asset. System fonts and native CSS are used.

## Workspaces

| Workspace | Primary content | Live data source |
|---|---|---|
| Command Overview | Severity counts, open cases, entity counts, parsed events, incident trend, ATT&CK tactic distribution, detection severity, priority queue | `summary`, `charts`, `INCIDENTS`, `TECHNIQUES`, `DETECTIONS`, `RELATIONSHIPS` |
| Investigations | Incident queue, selected case context, affected hosts/users/IPs, technique references, triage status/owner, analyst note, linked evidence | `INCIDENTS`, `incidentsFull`, `EVIDENCE`, `workspace.triage`, `workspace.analyst_notes` |
| Evidence & Integrity | Evidence register, source manifest, classification filter, hash and verification fields | `EVIDENCE`, `sources` |
| Threat Graph & ATT&CK | Entity graph nodes/edges, ATT&CK technique coverage, detection register, attack chains, epistemic timeline | `entityGraph`, `TECHNIQUES`, `DETECTIONS`, `attackChains`, `stories` |
| Entities & IOCs | Tabbed user, host, IP, process and IOC registers | `USERS_DATA`, `HOSTS_DATA`, `IP_DATA`, `PROCESSES_DATA`, `IOC_DATA` |
| Reports, Access & Audit | Saved report downloads, current-scope JSON/CSV export, local user creation, MFA setup/verification, audit history, explicit Admin clear action | `/api/exports`, `/api/download/<name>`, `/api/users`, `/api/mfa/setup`, `/api/mfa/verify`, `/api/audit`, `/api/clear` |

## Backend integration

The new browser application uses the existing authenticated API rather than embedding the static reference's demonstration dataset:

- `GET /api/session`, `POST /api/login`, `POST /api/logout`
- `GET /api/dashboard` and `GET /api/dashboard?scan=<scan-id>`
- `GET /api/search?q=<query>` with optional scan scope
- `POST /api/upload` for in-process ingestion and immutable scan creation
- `POST /api/refresh` and explicit Admin-only `POST /api/clear`
- `GET/POST /api/workspace` for analyst triage and note metadata
- `GET /api/exports` and authenticated `GET /api/download/<relative-path>`
- `GET/POST /api/users` for local account listing and Admin-only account creation
- `GET /api/mfa/setup` and `POST /api/mfa/verify`
- `GET /api/audit`
- `GET /api/live/mode`, `/api/live/status`, and `/api/live/alerts`

The live alert loop uses a cancellable recursive timeout and only starts when the server reports `live` or `hybrid`. The browser cannot pretend to change the server's configured operating mode.

## Data integrity and interpretation

- Incident, evidence, IOC, entity, relationship, and technique content is rendered from the selected report payload.
- No hard-coded sample incident counts or static threat findings are included in the new dashboard code.
- Analyst status, owner and notes are saved in workspace metadata. Original report evidence remains unchanged.
- Linked evidence is matched by direct incident reference and, where the report lacks a direct link, by affected host/user context. This association is a review aid and should be checked by an analyst.
- SHA-256 and report verification values are displayed as reported by the source report; the UI does not claim that a hash is a digital signature or proof of authorship.
- The reference prototype's external Tailwind runtime was not copied; all styling is local CSS to preserve offline rendering.

## Validation performed for this frontend replacement

| Validation | Result |
|---|---|
| `pytest -q tests/` | 223 passed, 0 failed, 0 skipped |
| `node --check cluestream/web/static/dashboard.js` | Passed |
| `python -m compileall -q cluestream tests` | Passed |
| Authenticated upload/API smoke test with `samples/live_all_formats.log` | Passed; 142 parsed events, 14 incidents and 23 evidence records were returned by the dashboard payload |
| Scan-scoped dashboard and scan-aware search | Passed |
| Browser rendering of all six workspaces using the actual sample report payload and an API test harness | Passed; no JavaScript page or console errors; triage save interaction passed |
| Desktop and mobile viewport checks | Passed at 1440px and 390px; no horizontal body overflow at the mobile viewport |
| Browser navigation to the live localhost server | Environment blocked with `net::ERR_BLOCKED_BY_ADMINISTRATOR`; live browser/network console acceptance should be repeated on the target PC |
| Pyflakes | Not run in this environment because the tool is not installed and package installation is unavailable |

## Phase 7 interface refresh

The interface was rebuilt with an original visual language rather than the
pale-blue prototype styling:

| Area | Result |
|---|---|
| Identity | Deep-navy sidebar with cyan signal accent, off-white canvas, white cards, 14px radii, restrained tabular data styling |
| Login | Split screen: branded banner panel + focused sign-in card; no third-party assets |
| Navigation | Nine grouped workspaces: Command Overview; Investigations, **Log Explorer**, Evidence & Integrity; Threat Graph & ATT&CK, Entities & IOCs, **Tuning Advisor**; **Live Monitor**, Reports, Access & Audit |
| Filters | One consistent filter bar per register with free text, dropdowns, facet chips, result counts and clear action |
| Log Explorer | Scan-aware raw evidence lines with severity/event facets, sortable table, click-to-inspect raw text modal, show-more paging |
| Tuning Advisor | Evidence-derived threshold/suppression/coverage advice from `POST`/`GET /api/tune`, labelled OBSERVED / HYPOTHESIS / INFERRED |
| Live Monitor | Operating mode, collector endpoint guidance, live alert stream |
| Decluttered charts | Trend downsampled to 14 buckets with sparse unrotated date marks; category charts render top 6/5 horizontal bars plus "Other", so many ATT&CK tactics never overlap or turn noisy |
| Entity registers | Users, Hosts, IPs, Processes plus Domains & URLs, Hashes, Files & Paths and All IOCs, with a type filter on indicator tabs |
| Banner | `cluestream/web/static/banner.png` — whitespace-cropped from the supplied artwork so the logo, wordmark and tagline stay legible; the untouched original is kept as `banner-full.png`. Rendered on the login page and in the sidebar through the existing path-traversal-safe static handler |

Backend additions: `GET /api/logs?scan=&q=&severity=&limit=&offset=` and
`GET /api/tune?scan=`, both authenticated. The dashboard still uses only the
local authenticated API and renders no fabricated data.

Validation: full pytest suite, headless-browser screenshots of login plus all
nine workspaces with and without a loaded sample report, and authenticated API
checks of the two new endpoints.

## Operational note

The browser-rendering test used the real report payload produced by the bundled sample, while API calls were routed through a controlled test harness. The separate HTTP smoke test exercised the live local server, login, upload, dashboard, scan scoping, search and report endpoints. This is not a penetration test or a certification of production readiness.

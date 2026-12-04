# Contributing to CLUESTREAM

Thanks for helping improve an offline-first investigation tool. Please keep
changes evidence-led, deterministic and reviewable.

## Ground rules

- Use only data you are authorised to analyse. Never commit real logs, reports,
  IOCs, credentials, tokens, keys or customer data.
- Offline mode must stay network-free: never import socket/HTTP modules in code
  paths reachable with `OperationMode.OFFLINE`. New live components belong behind
  `is_live()` checks and lazy imports.
- The dashboard must not load Tailwind, Google Fonts, CDNs or analytics. All CSS
  and JavaScript is local.
- Detections and advisory output must be labelled: OBSERVED, INFERRED,
  HYPOTHESIS or UNKNOWN. Never present a heuristic as proof.

## Development setup

```bash
git clone https://github.com/ShankarSec/ClueStream.git
cd ClueStream
bash setup.sh                 # or setup_live.sh for API/collector development
source .venv/bin/activate
.venv/bin/python -m pytest -q
.venv/bin/cluestream version
```

## Before opening a pull request

```bash
.venv/bin/python -m pytest tests/ -q
.venv/bin/python -m pyflakes cluestream tests
.venv/bin/python -m compileall -q cluestream tests
CLUESTREAM_CONFIG=config_offline.yaml .venv/bin/cluestream analyze samples/auth_sample.log -o /tmp/cluestream-check
```

If you touch the dashboard, also verify the login page and all nine workspaces
render without console errors in a local browser.

## Code style

- Python 3.10+, standard library first; declared dependencies only (PyYAML,
  fpdf2, fonttools, python-docx).
- Keep public functions typed and documented; avoid broad silent exception
  swallowing — bounded defensive handling is acceptable at network/CLI edges.
- Add tests for every new module or behaviour under `tests/`.
- Keep user-facing messages clear and free of stack traces.

## Reporting bugs

Open an issue with: CLUESTREAM version, OS and Python version, exact command,
redacted input description, expected vs actual behaviour, and any `analysis_status`
or error text. **Never paste real tokens, passwords or raw sensitive logs.**

## Security issues

Follow `SECURITY.md`. Report privately rather than opening a public issue for
vulnerabilities.

## Commit and PR conventions

- Small, focused commits with imperative messages (`Add syslog source validation`).
- Reference the issue number in the PR description.
- Update the relevant guide (`README.md`, `live.md`, `COLLECTION.md`, `API.md`,
  `PILOT.md`, `CHANGELOG.md`) when behaviour changes.

By contributing you agree that your work is licensed under the MIT License.

# Installing CLUESTREAM

CLUESTREAM 1.0.0 is a command-line tool and Python library. Python 3.10+ is
required; no browser, database server or network service is needed.

## Local development install

```bash
bash setup.sh                 # creates/upgrade .venv, installs dev+test extras, verifies CLI
.venv/bin/cluestream --help
.venv/bin/cluestream analyze samples/auth_sample.log -o /tmp/cluestream-out
```

`setup.sh` installs the editable package with the `dev` and `test` extras.
Runtime dependencies are PyYAML, fpdf2, fonttools and python-docx.

## Global install

```bash
bash install-global.sh        # isolated pipx-style install and PATH setup
cluestream version
```

Use `cluestream_runner` (or `./run_cluestream.sh`) to run from a source tree
without installation.

## Linux system install (optional)

```bash
sudo packaging/install.sh                 # isolated venv at /opt/cluestream, config in /etc/cluestream
/opt/cluestream/venv/bin/cluestream version
sudo packaging/uninstall.sh [--purge]
```

Overrides `CLUESTREAM_PREFIX` and `CLUESTREAM_ETC` allow non-root test installs;
`NO_USER=1` skips account creation. See [packaging/README.md](packaging/README.md).

## Configuration

`config.yaml` in the working directory (or `$CLUESTREAM_CONFIG`, or
`~/.cluestream/config.yaml`) controls detection thresholds, Sigma rules,
suppression allowlists, triage patterns and processing resource limits.
Any value can be overridden for a run:

```bash
cluestream analyze logs/ --set detection.ssh_bruteforce.threshold=3
```

## Optional web dashboard

No extra dependencies are required. The dashboard UI is already bundled in
`cluestream/web/static/`; start the local server through the main CLI (binds to
127.0.0.1 by default):

```bash
cluestream web                                   # http://127.0.0.1:8765
cluestream web --port 8765                       # explicit default port
cluestream web --host 127.0.0.1 --port 9000      # alternate local port
cluestream web --no-browser                      # console-only (no browser is auto-launched)
```

The module entry point still works if preferred:
`.venv/bin/python -m cluestream.web.app --port 8765`.

At each startup the server generates a new random password with Python's
`secrets` module and prints this block to the console:

```
URL: http://127.0.0.1:8765
Username: admin
Password: <generated value>
```

Sign in with user `admin` and that password. The password is held only in
memory (never written to a file, config, or source code) and changes on every
restart. Sessions expire after 30 minutes of inactivity; the **Logout** button
in the dashboard's top-right corner ends a session immediately. Do not expose
the service to untrusted networks.

## Verification

```bash
cluestream sigma validate cluestream/rules/sigma
cluestream version
```

The automated test tree and developer guides are archived outside this
application tree to keep the installable package clean. Restore them if you
need to run the full 1328-test suite.

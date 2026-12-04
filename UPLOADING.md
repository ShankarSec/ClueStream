# Uploading CLUESTREAM to GitHub — full walkthrough

This file gives the complete, copy-paste process. It assumes your cleaned source
tree is at `~/Music/CLUESTREAM_v1.0.0_DASHBOARD_REBUILT`.

## 0. Before you start

- Have a GitHub account and `git` installed (`git --version`).
- Decide HTTPS or SSH. HTTPS is simplest; you will be asked for a Personal
  Access Token instead of your password.
- Confirm the tree is clean (no token, key, DB, reports, `.venv`):

```bash
cd ~/Music/CLUESTREAM_v1.0.0_DASHBOARD_REBUILT
ls -A
find . -maxdepth 2 \( -name '*.token' -o -name '*.key' -o -name '*.db' -o -name '__pycache__' \) -print
```

The `find` command must print nothing. If it prints a token/key/DB, delete it.

## 1. Create the repository on GitHub (web)

1. Open <https://github.com/new>.
2. Repository name: `ClueStream`
3. Description (paste this):

   ```text
   Dual-mode SOC investigation platform: offline batch analysis + live HTTP/syslog/drop-folder collection. 44 heuristics, 97 Sigma rules, MITRE ATT&CK v14.1, attack-chain correlation, risk scoring, evidence-linked PDF/DOCX briefs and a local dashboard. No cloud, no telemetry.
   ```

4. Visibility: **Public**.
5. **Do not** tick "Add a README", ".gitignore" or a license — your local files
   already include them and initializing would cause conflicts.
6. Click **Create repository**.

## 2. Push the local source

Run from the project directory:

```bash
cd ~/Music/CLUESTREAM_v1.0.0_DASHBOARD_REBUILT

git init
git add .
git status --short          # read this list — .venv, tokens, DBs must NOT appear
git commit -m "Release CLUESTREAM v1.0.0"
git branch -M main
git remote add origin https://github.com/<your-username>/ClueStream.git
git push -u origin main
```

If your GitHub username is `ShankarSec`, the remote is:

```bash
git remote add origin https://github.com/ShankarSec/ClueStream.git
```

**If GitHub asks for credentials:** use a Personal Access Token with `repo`
scope as the password. On Kali you can cache it:

```bash
git config --global credential.helper store
```

## 3. If the repository already exists / you cloned it

Do **not** run `git init` in a clone. Instead:

```bash
git clone https://github.com/<your-username>/ClueStream.git
cd ClueStream
# copy your cleaned source files into this folder, then:
git add .
git status --short
git commit -m "Release CLUESTREAM v1.0.0"
git push origin main
```

If the remote has commits you do not have:

```bash
git pull --rebase origin main
git push origin main
```

## 4. Add topics and repository settings (web)

On the repository page, click the **gear** next to "About" and add these topics:

```text
security soc siem log-analysis incident-response dfir mitre-attack sigma-rules
threat-detection threat-intelligence attack-chain python offline cybersecurity
blue-team forensics log-correlation evidence local-dashboard no-cloud
```

Also in About:
- paste the same description;
- optionally add a website link if you have a demo page;
- tick **Issues**; Discussions is optional.

## 5. Create the v1.0.0 release (web)

1. Click **Releases** → **Create a new release**.
2. Tag: `v1.0.0`; target: `main`.
3. Title: `CLUESTREAM v1.0.0`.
4. Description: paste the "Local verification" and "Remaining limitations to
   disclose honestly" sections from `GITHUB_RELEASE_READINESS.md`.
5. Attach optional source ZIP (do **not** include `.venv`), then publish.

## 6. Verify after upload

```bash
git status --short                 # clean
git remote -v
git log --oneline -3
curl -I https://github.com/<your-username>/ClueStream
```

On the GitHub page confirm: README renders, screenshots load in
`docs/screenshots/`, license is MIT, no token/key/database files appear in the
file list, and CI (if enabled) passes.

## 7. Future updates

```bash
git add <changed-files>
git commit -m "Add <feature or fix>"
git push origin main
```

For a new version: update `VERSION`, `CHANGELOG.md` and `CITATION.cff`, commit,
then create a new tag/release.

## Troubleshooting

| Problem | Fix |
|---|---|
| `remote: Repository not found` | Wrong URL or private repo — check username and visibility. |
| `failed to push some refs` | Remote has commits — run `git pull --rebase origin main` first. |
| Authentication fails | Use a Personal Access Token, not your GitHub password. |
| `fatal: not a git repository` | Run `git init` in the project folder first. |
| Huge upload / timeout | `.venv` must be ignored; never `git add -f .venv`. |
| Secret committed by mistake | Rotate the token/key **before** rewriting history; use `git filter-repo` or BFG, then force-push and tell collaborators. |
| Screenshot missing on GitHub | Use relative paths like `docs/screenshots/02-command-overview.png` and commit the images with `git add docs/screenshots`. |

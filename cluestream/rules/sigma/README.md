# Bundled Sigma rules

* The original ten CLUESTREAM 2.2 rules: `ad_privileged_group_member_added.yml`, `cloud_access_key_created.yml`, `cloud_admin_policy_attached.yml`, `linux_curl_pipe_shell.yml`, `linux_local_user_created.yml`, `web_scanner_user_agent.yml`, `web_sensitive_file_probe.yml`, `windows_certutil_download.yml`, `windows_encoded_powershell.yml`, `windows_event_log_cleared_wevtutil.yml`.
* All other rules (added in 2.3.0) were **written for CLUESTREAM**; they describe publicly documented attacker techniques
  (MITRE ATT&CK) and are not copied from SigmaHQ or any other rule repository. They are distributed under the project's MIT licence.
  Each carries `author: CLUESTREAM project`.
* The bundle contains **97 rules** in total. All 97 have a positive and a negative test case: 87 through
  `tests/sigma_cases.json` (loaded by `tests/test_detection.py`) and the original 10 inline in
  `tests/test_detection.py`. Validate with `cluestream sigma validate cluestream/rules/sigma`.
* Rules are heuristics: read the `falsepositives` field before acting on a hit.

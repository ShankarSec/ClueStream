# Running CLUESTREAM collectors as a Windows service

CLUESTREAM itself is Python and cross-platform. On Windows, run `cluestream live`
under a service manager such as [NSSM](https://nssm.cc/) so it starts at boot.

## Steps

1. Install Python 3.10+ and the project:
   ```bat
   cd C:\cluestream
   python -m venv .venv
   .venv\Scripts\pip install -e .
   ```
2. Copy `config_collect.yaml` and set the collector bind address. Forwarders on
   other machines need either a TLS reverse proxy or `collectors.http.host: "0.0.0.0"`
   plus a Windows Firewall rule limited to your management network.
3. Generate the token once:
   ```bat
   .venv\Scripts\cluestream.exe collect-token --config config_collect.yaml rotate
   ```
4. Install the service (NSSM):
   ```bat
   nssm install ClueStreamCollector "%~dp0run_collector.bat"
   nssm set ClueStreamCollector AppDirectory C:\cluestream
   nssm set ClueStreamCollector Start SERVICE_AUTO_START
   nssm start ClueStreamCollector
   ```
5. Verify: `nssm status ClueStreamCollector` and open the dashboard port.

Use `nssm stop` before rotating a token; `collect-token rotate` requires a
`cluestream live` restart to take effect.

## Windows event collection

Use Winlogbeat plus `cluestream/collector-config/winlogbeat.yml` and
`logstash-http.conf` on a relay. Enable Security, Sysmon, PowerShell and System
channels as shown; the included `rename` processors flatten the fields
CLUESTREAM recognizes.

# Forwarder configuration examples

These files are starting points, not turnkey installers. Adjust paths, event
IDs and hostnames to your environment. All examples send to the CLUESTREAM
HTTP collector at `http://127.0.0.1:9000/api/v1/logs`.

## 1. Prepare CLUESTREAM

```yaml
# config_live.yaml
mode:
  name: live
collectors:
  enabled: true
  http:
    enabled: true
    host: "127.0.0.1"
    port: 9000
    token_file: "./cluestream_collector.token"
```

```bash
CLUESTREAM_CONFIG=config_live.yaml .venv/bin/cluestream live --no-browser
TOKEN=$(cat cluestream_collector.token)
```

## 2. Choose a forwarding path

### Windows — Winlogbeat + Logstash

1. Install Winlogbeat on the Windows host.
2. Copy `winlogbeat.yml` to its config directory; set `output.logstash.hosts`
   to your Logstash relay.
3. Deploy `logstash-http.conf` on the relay, replacing
   `REPLACE_WITH_COLLECTOR_TOKEN` with `$TOKEN`.
4. Start Winlogbeat as a service.

The included `rename` processor flattens `winlog.event_id`,
`winlog.event_data.*`, `source.ip` and `user.name` into the flat fields
CLUESTREAM recognizes. Sysmon events (EventID + Image) are classified as
process creation, network connection, registry/file events, etc.

### Linux — Filebeat + Logstash

1. Copy `filebeat.yml`; enable only the inputs you need (`auth.log`,
   `secure`, `syslog`, `messages`, journald, auditd).
2. Deploy `logstash-http.conf` with the token.
3. Restart Filebeat.

### Linux / network devices — rsyslog omhttp

Copy `rsyslog.conf` to `/etc/rsyslog.d/60-cluestream.conf`, replace the token,
verify `omhttp` is available (`rsyslogd -N1`), then restart rsyslog. UDP/TCP
syslog directly to CLUESTREAM is a **Phase 4** feature and is not wired yet.

### Containers / lightweight hosts — Fluent Bit

Copy `fluent-bit.conf`, replace the token and adjust input paths. Fluent Bit
`http` output uses the `Match *` rule; scope tags carefully in production.

## 3. Verify

```bash
curl -X POST http://127.0.0.1:9000/api/v1/logs \
  -H "Authorization: Bearer $(cat cluestream_collector.token)" \
  -H 'Content-Type: application/json' \
  --data-binary @sample_forwarded_events.json
```

A healthy response looks like:

```json
{"status":"ok","events_ingested":3,"alerts":[],"alert_count":0,
 "alerts_stored":0,"iocs_stored":0}
```

Then inspect `/api/v1/status` and `/api/v1/alerts` on the REST API port (8080)
with a dashboard session token.

## Field mapping notes

CLUESTREAM accepts:

- Flat canonical fields: `timestamp`/`@timestamp`, `source_ip`, `dest_ip`,
  `username`, `hostname`, `port`, `event_type`, `_cs_event_type`, `_cs_service`.
- Sysmon JSON: `EventID` together with `Image` / `CommandLine` / `ParentImage`.
- CloudTrail: `eventName`, `eventSource`, `sourceIPAddress`, `userIdentity`.
- Suricata: `event_type` of `alert`, `dns`, `http`, `flow`, `tls`.
- Raw text lines as JSON strings or inside `message` / `msg`.

Unrecognized objects are still ingested as generic JSON events with all
original fields retained under `extra`; detection coverage may be lower.
Tune this in Phase 7 after measuring with `cluestream coverage`.

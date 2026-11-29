# Application event contract

Klaxond owns a small language-neutral event contract for applications that send
operator notifications through `/webhook/{severity}`. The canonical SDKs live
under `sdk/rust` and `sdk/go`; consumers must pin an exact Klaxond commit or a
module tag and may vendor that pinned source for hermetic container builds.
The language-neutral source is
[`schemas/application-event-v1.schema.json`](schemas/application-event-v1.schema.json).

The stable event fields are `kind`, `severity`, `status`, `title`, `body`,
`occurred_at`, optional `dedup_key`, optional `runbook_url`, and string labels.
The SDK renders these fields into the Alertmanager-compatible envelope already
understood by Klaxond. Transport credentials, retries, persistence, and
application-specific deduplication remain consumer responsibilities.

Do not construct a second ad-hoc Klaxond JSON shape in an application. Extend
this contract with backward-compatible optional fields and update both SDK
implementations plus their contract tests in the same commit.

## Maintenance window labels

A producer listed in `[maintenance].control_sources` (default `["blackstart"]`)
can open and close one in-memory maintenance window by adding labels to an
ordinary event. Labels from any other source are ignored and the event is
treated as usual.

| Label | Values | Meaning |
|---|---|---|
| `klaxond_maintenance` | `open` / `close` | Control verb. |
| `maintenance_id` | `[A-Za-z0-9_.:-]{1,64}` | Window identity. |
| `maintenance_expires_at` | Unix epoch seconds | Requested expiry (`open` only); clamped to now + `max_seconds` + `expiry_grace_seconds`. |
| `klaxond_maintenance_silent` | `true` | Apply a valid `open` without delivering the event; it is ledgered as `suppressed` by `maintenance-control`. |
| `maintenance_bypass` | `true` | Never hold this event. |

- `open` with the id already open refreshes the expiry; a different id
  replaces the window (the old one is dropped without a message). An invalid
  control (missing id, missing, non-integer or past expiry, unknown verb) is
  logged and the event is delivered normally (fail-open).
- While the window is active, an event is held when its source is in
  `hold_sources` (default `grafana`, `uptime-kuma`, `healthchecks`,
  `blackstart`), it is not a control, it has no `maintenance_bypass=true` and it
  matches no `always_deliver` matcher (default: label `component` matching
  `^(security|security-monitoring)$`). A held event is ledgered with channel
  `suppressed` and `suppressed_by` `maintenance-<id>`, and never reaches the
  dedup buffer, deferral, repeat suppression or emergency creation. A held
  recovery still closes an emergency receipt opened before the window.
- `close` for the open id ends the window and is always delivered (a silent
  flag is ignored), with this digest appended to its body:
  `Held during maintenance: N notification(s) (grafana 41, uptime-kuma 3).`
  and `Still firing: <up to 20 titles> (+K more).` or `Still firing: none.`
  Still firing means held items whose latest held status is firing, paired by
  the emergency incident identity.
- A window that passes its expiry without a close is dropped by the
  once-a-minute scheduler, which delivers one `warning`:
  `Maintenance window <id> expired without a close; normal notifications
  resumed.` plus the digest.
- The window is shown under `maintenance` in `GET /api/status`; metrics are
  `klaxond_maintenance_window_active` and
  `klaxond_maintenance_held_total{source}`. The state is not persisted: the
  controller re-sends its silent `open` every 300 s, so a restart re-arms the
  hold within five minutes.

```toml
[maintenance]            # optional; these are the defaults
enabled = true
control_sources = ["blackstart"]
hold_sources = ["grafana", "uptime-kuma", "healthchecks", "blackstart"]
max_seconds = 21600
expiry_grace_seconds = 300

[[maintenance.always_deliver]]
label = "component"
regex = "^(security|security-monitoring)$"
```

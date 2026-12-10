# Klaxond — CHANGELOG

## 0.27.1 — 2026-12-10

- Dependencies: `lettre` 0.11.26 (RUSTSEC-2026-0665..0669).
- Resume guard: criticals are no longer held. During the hold every
  `severity=critical` event is delivered immediately with its normal
  emergency ACK/retry, and the recovery of a critical delivered in the window
  passes too. The exception is `hold_critical_sources` (default
  `healthchecks`, `uptime-kuma`): deadman/probe DOWNs that a freeze makes
  flap stay held, and those still DOWN when the hold ends are re-delivered
  as normal criticals (with emergency receipts) right after the digest. The
  digest itself is warning (or info) and never escalates.

## 0.27.0 — 2026-12-09

- Resume guard (`[resume_guard]`, enabled by default). Klaxond beats every 15 s
  and persists the beat to `resume-heartbeat` next to the dedup config once a
  minute. A wall-clock gap of at least `gap_seconds` (300) between beats, or
  since the persisted beat at start-up, means its host was frozen, suspended or
  offline: Klaxond sends one "Homelab silent for <duration>" summary
  (`emergency=false`; critical from a 30-minute gap), holds events from
  `hold_sources` (`grafana`, `healthchecks`, `uptime-kuma`) for `hold_seconds`
  (600) as `suppressed_by=resume-<id>`, and closes the window with one digest
  of what is still firing and what reported recovery. The ingest path checks
  the heartbeat first, so the first event after a resume is already held. A
  warning/info re-fire of a recovery held in the window is suppressed as
  `resume-continuation` for `continuation_seconds` (7200): Alertmanager
  expires alerts whose `EndsAt` passed during a freeze and re-sends them as
  new. Held recoveries still close emergency receipts. Metrics
  `klaxond_resume_hold_active`, `klaxond_resume_gaps_total`,
  `klaxond_resume_last_gap_seconds`, `klaxond_resume_held_total`.
- `never_suppress` matchers (power/UPS/NUT, Blackstart, storage/ZFS/SMART/disk,
  encryption, security, `maintenance_bypass=true`, `never_suppress=true`) are
  never held by the resume guard and never muted by a `match_all` inhibition
  such as `cluster-wide-restart`.
- Grouping strategy `burst` (noise control): the first event of a quiet period
  is delivered at once, every further event of the source inside `window_s`
  is listed in one follow-up message with `emergency=false`; queued
  recoveries close receipts immediately.
- Dependencies: `serde_json` 1.0.157 (RUSTSEC-2026-0649, -0650, -0659).
- Grafana/Alertmanager rendering: a group labelled `delivery=morning-digest`
  is rendered as one "Morning digest" list; the `Affected:` line of grouped
  alerts lists up to 12 hosts plus a count instead of silently stopping at 5.

## 0.26.0 — 2026-11-30

- Planned maintenance windows (notifications only). A control source
  (`[maintenance].control_sources`, default `blackstart`) opens and closes one
  in-memory window with the labels `klaxond_maintenance=open|close`,
  `maintenance_id`, `maintenance_expires_at`, `klaxond_maintenance_silent` and
  `maintenance_bypass` on an ordinary event. While it is active, events from
  `hold_sources` (default `grafana`, `uptime-kuma`, `healthchecks`,
  `blackstart`) are ledgered as `suppressed` by `maintenance-<id>` instead of
  delivered, so they create no emergency, repeat or dedup batch; bypass-labelled
  events and the `always_deliver` matchers (default `component` matching
  `security|security-monitoring`) always pass. The `close` event is delivered
  with a digest of what was held and what is still firing; a window that
  expires without a close yields one warning with the same digest. Invalid
  controls are ignored and the event is delivered (fail-open). New metrics
  `klaxond_maintenance_window_active` and `klaxond_maintenance_held_total`,
  and `maintenance` in `GET /api/status`. Existing configuration files need no
  change (docs/application-event-contract.md).
- Dependencies: `url` 2.5.9 (RUSTSEC-2026-0592) and `lettre` 0.11.24
  (RUSTSEC-2026-0560..0565). `RUSTSEC-2026-0620` (`curve25519-dalek` 4.1.3
  AVX-512 backend, nightly-only for this version) is accepted with a review
  date: klaxond builds only with the pinned stable toolchain
  (docs/security/rustsec-policy.md).

## 0.25.0 — 2026-11-13

- History schema migrations run through the shared `dual-db` runner 0.2.0
  (vendored in `vendor/dual-db`, fleet audit phase 6; fixes K-13): versioned
  migrations, one transaction each under `BEGIN IMMEDIATE` (SQLite, previously
  not transactional) or `pg_advisory_xact_lock` (same key as before), recorded
  with name and checksum in `klaxond_schema_migrations`. The table is upgraded
  once (nullable `name` and `checksum` columns); the version rows 1 to 8 of
  earlier releases stay as history and row 9 is adopted: migration 9
  (`baseline`) is the previous per-start ensure-schema step for step, runs
  once, changes nothing and stamps the row (proved by SQLite and PostgreSQL
  fixtures generated with 28a0dac). Later starts run no migration; the two
  row backfills (search columns, session family) stay a per-start
  reconciliation, as before, for rows a rolled-back pre-v9 binary may write.
  A database migrated by a newer release or with a changed migration is
  refused. The released checksums are pinned in a test (applied migrations
  are immutable) and `.gitattributes` keeps the migration sources and
  fixtures out of line-ending conversion. `SCHEMA_VERSION` and the
  hand-written column checks are gone; a schema-parity test compares the
  SQLite and PostgreSQL schemas.

## 0.24.1 — 2026-11-10

- Tests: the Firefox e2e project runs with
  `browser.tabs.remote.useCrossOriginOpenerPolicy=false`. With the new
  `Cross-Origin-Opener-Policy: same-origin` header, Playwright's Firefox
  driver lost the load event in about one navigation in five (400-navigation
  A/B: 88 timeouts with COOP, 0 without), so CI failed on random Firefox
  page loads. Production keeps the header; Chromium still exercises it.
- Tests: the first authentication e2e test restores the configuration it
  changes, so Basic auth no longer leaks into later tests on the same server.
- 0.24.0 was tagged but never deployed (its CI failed on the issue above).

## 0.24.0 — 2026-11-10

- Security (outbound SSRF guard): every outbound channel request (ntfy
  publish, Telegram, Grafana dashboard rendering, the status-page channel
  probes and `klaxond doctor --online`) goes through the shared
  `http_hardening::net_guard` `GuardedClient`: the URL is checked before the
  request is built, every DNS answer must consist only of allowed addresses and
  the connection uses exactly the checked addresses, proxies are disabled and
  redirects stay off. Loopback, RFC 1918, CGNAT, link-local, ULA and other
  special-use destinations are refused unless their network is listed in the
  new `KLAXOND_OUTBOUND_ALLOWED_CIDRS` / `[outbound].allowed_cidrs` setting.
  **Upgrade note:** deployments whose ntfy, Grafana render or Telegram API URL
  resolves to a LAN address must list it, otherwise that tier fails (and the
  cascade falls back to the next channel). A refusal is recorded like any
  failed attempt (audit `tier_results`, tier metrics, emergency retries),
  logged at error level and counted in `klaxond_outbound_refused_total{channel}`;
  configured targets that would be refused are reported at startup in the log
  and in `klaxond_outbound_target_refused{target}`. An invalid allowlist stops
  startup. Error messages no longer include request URLs (the Telegram URL
  carries the bot token).
- Security (K-02): every response carries security headers through the shared
  `SecurityHeadersLayer`: an enforced Content-Security-Policy whose
  `script-src` allows `'self'` plus the SHA-256 hashes of the inline scripts
  of `index.html`, `swagger.html` and the passkey and step-up pages (no
  `'unsafe-inline'` or `'unsafe-eval'` for scripts), `frame-ancestors 'none'` and
  `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, a
  deny-by-default `Permissions-Policy`, COOP/CORP `same-origin` (CORP
  `cross-origin` for rendered `/img/` attachments) and HSTS when
  `KLAXOND_PUBLIC_URL` is `https`.
- Security (K-10 follow-up): the raw session secret no longer verifies
  anything. The 0.23.0 transition (`LEGACY_RAW_VERIFY_LABELS`,
  `ServiceKeys::legacy_hex`) kept pre-0.23 acknowledgement links, legacy
  stateless session cookies, account lockouts and in-flight session rotations
  working until they expired; all of them had expired (acknowledgement links
  and emergency links: 1 hour in production, lockouts: 10 minutes, rotated
  sessions: 30 minutes idle). A pre-0.23 stateless cookie now simply means
  "signed out".
- Dependencies: `http-hardening` `v0.2.0`
  (`be757cf18f5986c3066fdb60499f5bfce0c61d8c`) is vendored in
  `vendor/http-hardening` (features `tower`, `reqwest`, `reqwest-serde`),
  pinned in `dependencies/http-hardening.sha` with a tree digest verified by
  the `vendored-deps` ci-local step.

## 0.23.0 — 2026-11-09

- Dependencies: vendored `auth-modules` moves to `v0.2.0`
  (`2a9aec766b0edb4cf0a55f8a4acd246b73b8a078`), pinned in
  `dependencies/auth-modules.sha` with a tree digest verified by the new
  `vendored-deps` ci-local step (`dependencies/vendored.json`). Features
  `client-ip`, `keys` and `secret-files` are enabled; the unused
  `recovery-codes` feature is dropped.
- Security (K-10): the session secret is no longer used directly as the HMAC
  key of five unrelated tokens. Emergency acknowledgements, inhibition
  acknowledgements, session rotation, account rate-limit keys and legacy
  cookies each use their own HKDF sub-key (`auth_modules::keys`). An emergency
  acknowledgement token no longer verifies as an inhibition acknowledgement
  for the alert name `ack`. Links already sent through ntfy keep working until
  they expire (the raw secret still verifies acknowledgement links and legacy
  cookies only, and their payload shapes are checked), lockouts and session
  rotations recorded before the upgrade are still honoured.
  **Breaking:** a configured `AUTH_SESSION_SECRET` / `[auth].session_secret`
  shorter than 32 bytes (or one repeated byte) now stops startup; the
  generated `auth-session.key` is unaffected.
- Security (K-03): `auth-session.key` and `auth-config.json` (OIDC client
  secret, password hash, TOTP secrets, API-key hashes) are written `0600`
  atomically, including configuration restores, and read with symlink, owner
  and permission checks; files left `0644` by earlier releases are tightened
  at startup.
- Security (K-07): OIDC login is bound to the browser with the
  `klaxond_oidc_flow` cookie, pending flows expire after 10 minutes when they
  are consumed, and the callback uses `exchange_callback`, which verifies the
  returned `state` against the browser-bound one in constant time.
- Security: client IP resolution uses the shared `TrustedProxies` resolver
  (`AUTH_TRUSTED_PROXY_CIDRS` unchanged): `X-Real-IP` is no longer trusted and
  a malformed `X-Forwarded-For` hop no longer lets the next hop be trusted.
  Ingest authentication failures now log the resolved client instead of the
  proxy address.
- Magic links are issued with `issue_for_delivery`: the plaintext token can
  only reach the SMTP body, never a response.
- Security (K-07): a callback carrying more than one `klaxond_oidc_flow`
  cookie is rejected instead of trying each value.
- Dependencies: `rusqlite` 0.41.1 bundles SQLite 3.54.1 (`libsqlite3-sys`
  0.39.1), closing RUSTSEC-2026-0459 / CVE-2026-119375.

## 0.22.0

- Security (K-01): `POST /api/auth/magic/request` no longer returns the
  magic link in the JSON response or redirects the browser to the callback.
  The link is delivered only out of band over SMTP to `SMTP_TO`, the answer is
  identical for known and unknown usernames (`202 {sent: true}` or a redirect
  to the login page), and magic links are now opt-in: they require
  `[auth] magic_link_enabled = true`, SMTP, `KLAXOND_PUBLIC_URL` and a local
  account without TOTP. Otherwise the endpoints return 404 and the login page
  hides the form.
- Security (K-01 hardening): magic links now also require SMTP STARTTLS
  (plain SMTP alerts are unchanged), a new request revokes the previous unused
  link, a global cap of 5 issued links per 15 minutes stops further mail while
  keeping the uniform `202`, and the mail includes the requester IP and time.
- Security: `POST /api/auth/step-up/totp/setup/start` and `/setup/confirm` now
  answer `409 Conflict` when the user already has a TOTP authenticator (a
  step-up factor or the basic account's built-in TOTP). Previously a
  password-only attacker could enrol a new authenticator, silently replace the
  owner's factor and pass the TOTP step-up; only the UI hid the button.

## 0.21.4 — 2026-10-24

- Fix LDAP login over `ldaps://`: the build enabled both the ring and
  aws-lc-rs rustls providers, so ldap3 could not pick a process-default
  provider and every LDAP TLS connection panicked in the authentication
  worker. LDAP now uses ring (shared `auth-modules` `ldap-ring` feature),
  which also drops aws-lc-sys and its C/cmake build from the dependency graph.
- Security: update `tokio` to 1.54.1 (RUSTSEC-2026-0386).
- The Rust application-event SDK (`klaxond-protocol`) is now a workspace
  member sharing the daemon lockfile, and a daemon test proves every
  SDK-rendered event is accepted and parsed by `/webhook/{severity}`.
- CI: every check of the Gitea `check` job is now a step of `ci-local.json`,
  run by the workflow through the shared `ci-local` runner (repo-tooling
  0.5.2) and before a push with the same command; the lockfile audit now also
  covers `package-lock.json` with `npm audit`.
- Security: accept RUSTSEC-2026-0387 (`crypto-bigint` 0.5 timing variability)
  as a documented exception: it is reachable only through public-key
  OIDC/WebAuthn verification, klaxond performs no elliptic-curve private-key
  operation and the RSA guard now also blocks EC private-key APIs
  (`docs/security/rustsec-policy.md`).

## 0.21.3 — 2026-10-23

- Security: update `ctutils` to 0.4.5 (RUSTSEC-2026-0385), `rustls-webpki`
  to 0.103.16 (RUSTSEC-2026-0382) and `webpki-roots` to 1.0.11
  (RUSTSEC-2026-0381). Lockfile-only; no behaviour change.

## 0.21.2 — 2026-10-20

- A noise-control rule with the `bypass` action now also exempts matching
  notifications from burst grouping: they are delivered immediately as their
  own notification instead of being folded into the source batch (for example
  one WUD update notice per critical container, with its versions).
- CI and release workflows run on Node 24 LTS (24.21.0) instead of 20.19.0.

## 0.21.1 — 2026-10-06

- Release 0.21.0 again with `.env.example` image tags in sync; the 0.21.0
  tag failed the release contract and published nothing.

## 0.21.0 — 2026-10-06 (not published)

- Add cancellable deferred delivery: a payload with
  `"defer": {"seconds": N, "key": "..."}` is held for up to N seconds (max 600)
  and dropped when a later payload from the same source carries
  `"cancel_defer": "<key>"`. Pending items are in memory only, so a restart
  inside the window drops them.
- Add the project attribution notice and preserve `LICENSE` and `NOTICE` in
  backend/frontend container images and future Compose release bundles.

## 0.20.7 — 2026-09-28

- Unify delivery policy management on `/delivery`: expose the built-in cascade
  path and diagram beside custom cascade/broadcast policies and ordered label
  rules, while retaining `/cascade` as a compatibility alias.
- Reject malformed policy references, channel tiers, timeouts and regular
  expressions consistently in the browser, admin API and startup preflight so
  invalid routing cannot be saved or silently ignored.
- Preserve unsaved edits made during delivery and cascade requests, improve
  focus recovery and validation on paginated rows, and keep expected form
  validation out of operational error logs.
- Split Rust, JavaScript, CSS and test hotspots along domain boundaries, remove
  all LOC baselines and reach zero NASA/JPL-inspired warnings without changing
  public APIs or configuration formats.
- Add deterministic English/Italian translation parity checks and exercise the
  full portable browser suite on Chromium, Firefox, desktop WebKit and a
  WebKit-based iPhone profile.

## 0.20.6 — 2026-09-28

- Clarify Klaxond's public positioning as a self-hosted alert-delivery gateway,
  streamline the sidebar information architecture and make its responsive
  drawer, identity and visual language consistent across viewports.
- Move delivery and log history to bounded server-side pagination, search and
  aggregates so operational pages no longer download the full retained history.
- Turn Flow into an inspectable configuration-derived route map and make noise
  controls and inhibition rules easier to understand, scope, validate and edit.
- Add section navigation, explicit dirty state and race-safe save/discard flows
  to channel routing and authentication without mixing operational actions into
  configuration changes.
- Keep local login methods in a clear single-column layout on desktop and mobile
  so password, passkey and magic-link actions cannot overlap or shrink.
- Update rustls to 0.23.45 to address RUSTSEC-2026-0285 in outbound TLS clients.

## 0.20.5 — 2026-09-09

- Add operator-defined JSON ingest sources with one-time secrets, portable
  configuration and full participation in routing, flow and noise-control
  policies while preserving every built-in source contract.
- Keep every expanded sidebar icon and label on the same left-hand grid across
  all navigation groups; only the intentionally collapsed icon rail is centered.

## 0.20.4 — 2026-09-09

- Build the flow diagram from the active ingest, inhibition, noise-control,
  emergency and delivery-channel configuration, with accessible zoom/pan and
  view controls that no longer trigger false unsaved-change warnings.
- Improve inhibition, delivery, emergency and setup workflows across desktop
  and mobile layouts, including a wider match editor, clearer completion
  states, serialized history size and keyboard-accessible delivery details.
- Persist stable emergency receipt correlation in SQLite and PostgreSQL so an
  active incident can be acknowledged safely from its matching delivery row.
- Verify the operational UI in Chromium, Firefox and WebKit at desktop and
  mobile viewports, including responsive overflow and touch-target checks.

## 0.20.3 — 2026-09-08

- Keep the Healthchecks routing code available only to the one-way incident
  identity derivation and never render it in notification bodies or previews.

## 0.20.2 — 2026-09-08

- Treat Healthchecks `UP`, `OK` and `resolved` callbacks as producer recovery
  control signals even when they arrive through the configured info endpoint.
- Correlate Healthchecks emergency receipts with a one-way digest of the
  immutable check code,
  falling back to the check name, so mutable tags or rendered titles cannot
  leave retries active after recovery; preserve legacy receipt reconciliation.

## 0.20.1 — 2026-09-08

- Add a dedicated authenticated Revaulter approval source with bounded,
  non-secret event rendering and a configurable `Open Revaulter` action.
- Keep protected-key material out of notification fields while preserving a
  distinct source identity for routing and ACK/emergency policy matching.

## 0.20.0 — 2026-09-07

- Replace the single CSV emergency policy with ordered, stable ACK/emergency
  profiles matching severity, source, event and labels, with deterministic
  priority/order precedence and explicit `emergency=true` fallback or
  `emergency=false` bypass behavior.
- Add accessible severity/source chips with validated custom values, per-channel
  fallback switches and thresholds, accurate retry/escalation/expiry timelines,
  routing conflict diagnostics and a structured side-effect-free simulator.
- Persist the winning profile ID, name and complete non-secret lifecycle
  snapshot in schema 7 so active receipts keep their original retry, expiry,
  escalation, lease and recovery semantics across edits and restarts.
- Preserve legacy TOML/environment behavior through an equivalent
  `critical-default` profile, expose UI/environment/mixed ownership, reject
  writes to immutable overrides and add a canonical non-secret policy export.
- Add per-profile selection/active/transition metrics, profile-aware audit
  events, OpenAPI schemas, turnkey Compose defaults, EN/IT copy and responsive
  Chromium/Firefox/WebKit coverage at 320 px and 390 px.

## 0.19.3 — 2026-09-06

- Reconcile active emergency receipts when a matching Alertmanager inhibition
  source arrives, recording an audited `inhibited` terminal state instead of
  fabricating a human acknowledgement; persisted source labels keep the
  behavior correct across restarts and remain backward-compatible.
- Prefer a concrete Grafana `affected_host` label and reject unresolved
  template placeholders when rendering incident hosts.

## 0.19.2 — 2026-09-05

- In mixed Grafana/Alertmanager group updates, render only the alert instances
  matching the webhook's firing or resolved state. Resolved findings can no
  longer reappear as apparently active items while another instance remains
  firing, and affected-host summaries follow the same state boundary.

## 0.19.1 — 2026-09-01

- Replace the duplicated LOC, NASA-warning, and version scripts with the
  commit-pinned, byte-verified shared `repo-tooling` distribution; tag builds
  now bind `vX.Y.Z` to the same reconciled release contract used locally.
- Correlate Grafana/Alertmanager emergencies with the stable webhook group
  identity instead of mutable common labels, so adding an alert instance does
  not create a second receipt and the final recovery closes the original one;
  retain compatibility with receipts created before the upgrade.
- Give the authentication-aware public "Back to app" action exclusive
  ownership of its navigation, preventing the SPA router from racing the full
  redirect and intermittently aborting browser transitions.

## 0.19.0 — 2026-09-01

- Define the primary self-hosted operator persona, core alert-delivery need,
  product non-goals and outcome-based effectiveness criteria for the public
  project.
- Restore the public GHCR and GitHub release path with native amd64/arm64
  builds, immutable commit-manifest promotion, signed attestations, vulnerability
  gates and a self-verifying Compose bundle.
- Make Chromium, Firefox and WebKit part of both continuous-integration browser
  gates, exercise the full passkey lifecycle in all three engines with a
  context-scoped virtual authenticator, and document the final physical Safari
  and iOS release boundary.
- Replace private-incubation installation guidance with a public numbered-image
  path and add release, support, conduct, issue and pull-request guidance for
  external users and contributors.
- Deliver producer recoveries immediately even when burst deduplication is
  enabled, so a concurrent lower-severity event cannot keep an emergency
  receipt active; document the fail-closed 401/404 ingest contract for every
  supported source.

## 0.18.1 — 2026-08-31

- Treat a Grafana or Alertmanager payload with `status=resolved` as the
  `resolved` delivery severity even when it arrives through a critical webhook
  endpoint. Durable emergency receipts now close on producer recovery instead
  of coalescing the recovery as another firing event.

## 0.18.0 — 2026-08-30

- Add a dedicated, authenticated GitHub ingest source at
  `/github/{severity}`, including bounded issue/comment rendering, repository
  and actor labels, stable comment-ID deduplication, OpenAPI coverage and
  browser/runtime configuration.
- Preserve a direct action to the original GitHub reply and identify events
  already queued for local analysis, preventing the phone copy from being
  analyzed a second time.

## 0.17.2 — 2026-08-29

- Make inbound webhook routes fail closed: configuring a per-source secret now
  both enables and authenticates that source, while unset sources reject
  delivery instead of accepting unauthenticated requests.
- Add dedicated authenticated `pve` and `blackstart` source coverage to setup,
  the routing UI and OpenAPI; `/blackstart/{severity}` preserves Blackstart's
  source identity instead of sharing the generic Grafana authentication slot.
  Existing Blackstart clients using `/webhook/{severity}` are recognized by
  their dedicated token during the rolling migration.
- Count only enabled-and-protected sources in production readiness, so unused
  integrations can remain safely disabled without blocking setup.

## 0.17.1 — 2026-08-29

- Make browser logout navigation atomic so background requests that observe the
  invalidated session cannot replace the deliberate signed-out destination.
- Exercise the real UI logout path in the live Authentik canary before proving
  SSO reuse and back-channel logout.

## 0.17.0 — 2026-08-29

- Replace the passive setup checklist with an ordered production-readiness
  workflow, live channel checks, blocking-step count, next actions and a safe
  first-run redirect to `/setup`.
- Add complete UI and API management for durable emergency policy, including
  per-field environment ownership, bounded validation, unsafe-option warnings
  and prospective production preflight before persistence.
- Add credential-redacted SQLite/PostgreSQL history settings to the setup UI;
  backend cutover preserves runtime authentication state and rolls the config
  file back atomically when validation or store activation fails.
- Make every TOML config mutation transactional on disk and in memory, so a
  rejected reload cannot leave the next restart pointed at an invalid config.
- Replace browser-native prompts and confirmations with a bilingual,
  keyboard-operable modal that traps focus, restores focus and exposes inline
  validation without leaking one-time secrets.
- Expand clean-install, Rust, OpenAPI and Playwright coverage for onboarding,
  readiness, emergency policy, storage boundaries and rollback behavior.
- Return the source repository to private incubation and pause GitHub release
  publication while the production build is validated in the maintainer
  deployment.

## 0.16.1 — 2026-08-29

- Make the turnkey release bundle self-verifying after extraction by recording
  archive-relative filenames in `SHA256SUMS`.

## 0.16.0 — 2026-08-29

- Build amd64 and ARM64 images on GitHub's matching native Linux runners, gate
  each platform independently, and assemble the public manifest only after all
  four backend/frontend jobs succeed.
- Run the release vulnerability gate through an immutable Trivy 0.68.2 image
  and scan both the `linux/amd64` and `linux/arm64` variants of every image.
- Start the exact immutable backend manifest against a fresh volume during the
  public release, then require health, doctor and production fail-closed gates.
- Update the vendored OIDC JWT verifier to `jsonwebtoken` 10.4, above the
  fixed 10.3 security floor reported by GitHub, while retaining the reviewed
  public-key-only verification boundary and full logout-token tests.
- Remove deployment-specific integration fallbacks from portable defaults.
  Uptime Kuma, Healthchecks, WUD, PVE, Shelfmark, Prowlarr and Decypharr action
  roots are now explicit `[render.source_urls]` / `KLAXOND_SOURCE_URL_*`
  settings; invalid or credential-bearing URLs fail startup preflight.
- Make Grafana host extraction and the UI flow diagram deployment-neutral;
  action links now derive from runtime configuration rather than maintainer
  domains.
- Make the source checkout and Docker build standalone by vendoring the reviewed
  authentication crate with immutable provenance and Apache-2.0 licensing.
- Add fail-closed emergency startup validation for canonical HTTPS callbacks,
  token-bearing ntfy routes, an independent Telegram/SMTP fallback and a lease
  long enough for the configured sequential delivery budget.
- Add `klaxond doctor` with human and JSON output, offline/online readiness
  checks, persistence validation and safe public-authentication diagnostics.
- Add a loopback-safe turnkey Compose default, versioned public GHCR images for
  amd64/arm64, SBOM and provenance attestations, keyless Cosign signatures,
  critical-vulnerability scanning and exact-digest release promotion.
- Add clean-install validation and public deployment, security and contribution
  documentation for operators outside the original homelab.

## 0.15.1 — 2026-08-29

- Show only the native one-tap acknowledgement on ntfy emergency pushes,
  while preserving the signed web confirmation fallback for Telegram and SMTP.

## 0.15.0 — 2026-08-29

- Add durable emergency receipts for critical incidents: repeat ntfy delivery
  until a signed acknowledgement, source recovery, expiry or the bounded
  attempt cap, with atomic SQLite/PostgreSQL leases across restarts and replicas.
- Add cross-device one-tap ntfy acknowledgement, a confirmation page for
  Telegram/SMTP, stable ntfy sequence IDs, automatic recovery closure and
  idempotent audited admin actions for acknowledge, retry and cancel.
- Escalate unacknowledged emergencies once to Telegram and SMTP at configurable
  attempt thresholds, retain escalation state, and expose emergency health,
  latency, transition and storage metrics.
- Add the Emergencies operations page, OpenAPI contracts, compose/TOML parity,
  environment validation and storage-migration coverage. Portable deployments
  remain opt-in; production can enable the feature declaratively.

## 0.14.40 — 2026-08-19

- Render a Healthchecks notification's observation timestamp separately from
  a producer-supplied real last-ping timestamp, preventing webhook `$NOW`
  values from being mislabeled as the check's latest successful ping.

## 0.14.39 — 2026-08-15

- Separate persistent session lifecycle, logout cleanup and trusted-proxy
  client IP resolution into focused auth modules without changing session,
  rotation or rate-limit policy.
- Group delivery and routing configuration models by domain while preserving
  their public types and serialized configuration format.
- Split deduplication, cascade and delivery admin mutations behind the existing
  handler facade, retaining payload leniency, validation and API behavior.

## 0.14.38 — 2026-08-15

- Split runtime configuration loading into typed render, routing, channel and
  server domains while preserving environment and TOML precedence.
- Isolate the PostgreSQL command worker from its public history facade without
  changing storage, retry or migration behavior.
- Refactor local, Basic and OIDC authentication into typed validation and
  callback boundaries while preserving API responses, step-up flow and session
  persistence semantics.

## 0.14.37 — 2026-08-14

- Complete Uptime Kuma noise control support across backend defaults, stable
  monitor identity keys, selective UI rules and persisted sidecar migration.
- Run the complete Rust, PostgreSQL persistence and Playwright suites in CI,
  make the RSA security guard independent of Git metadata, and align Cargo and
  OCI package metadata with the Apache-2.0 license.
- Preserve the canonical description, source URL and Apache-2.0 license on
  registry images, and verify those OCI labels after every immutable build.

## 0.14.36 — 2026-08-05

- Classify Uptime Kuma status-less `NOTICE` events as warnings instead of
  inheriting the critical DOWN webhook route. Advisory events such as domain
  registration expiry no longer produce false critical notifications.

## 0.14.35 — 2026-08-01

- Route `resolved` notifications to the informational ntfy topic when no
  dedicated recovery topic is configured, while preserving the distinct
  severity in delivery history, audit records and metrics. This prevents a
  successful Kuma recovery from being misclassified as a failed ntfy tier.

## 0.14.34 — 2026-07-31

- Build each release image only once on `main`, publish it under the immutable
  commit SHA, and promote that exact tested image to SemVer tags. Release tags
  now fail closed when their source image was not produced by the main CI run.
- Add npm dependency caching, bounded job timeouts, and cancellation of
  superseded runs on the same ref.

## 0.14.33 — 2026-07-31

- Normalize hyphens to underscores when deriving per-source ingest-secret
  environment keys, so `uptime-kuma` is protected by
  `KLAXOND_INGEST_SECRET_UPTIME_KUMA` instead of falling back to permissive mode.

## 0.14.32 — 2026-07-31

- Register `/uptime-kuma/*` as machine-to-machine ingress so requests bypass
  interactive OIDC and reach the source-specific token verifier.

## 0.14.31 — 2026-07-31

- Add authenticated `/uptime-kuma/<severity>` ingestion with native Kuma status parsing.
- Convert recovery heartbeats to `resolved`, enrich failures with sanitized monitor context,
  and link notifications to both Uptime Kuma and the Power & UPS correlation timeline.

## 0.14.30 — 2026-07-31

- Reso il timeout di ciascun tier Cascade configurabile dalla UI tra 1 e 60
  secondi, con limiti forniti dall'API e validazione backend rigorosa anziché
  correzioni silenziose.
- Aggiunto un warning persistente e una conferma esplicita quando ntfy viene
  impostato sotto i 15 secondi consigliati, incluso un warning strutturato
  nella risposta API per rendere visibile il rischio di consegne duplicate.

## 0.14.29 — 2026-07-31

- Portato il timeout ntfy predefinito da 5 a 15 secondi: il relay iOS via
  `ntfy.sh` può avere già accettato il messaggio mentre la risposta HTTP è
  ancora pendente, e un timeout troppo corto induceva retry e notifiche
  duplicate.
- Aggiunta `klaxond_delivery_tier_attempts_total`, con esito separato per tier
  e componente, e arricchito l'audit delivery con `tier_results`. Il monitoring
  può ora distinguere un tier fallito da una consegna complessivamente fallita
  ed escludere in modo sicuro il proprio meta-alert.

## 0.14.28 — 2026-07-27

- Resa race-safe la rotazione delle sessioni persistenti: richieste browser
  concorrenti riusano lo stesso successore entro una grace window breve senza
  indebolire logout, revoca di famiglia o scadenze.
- Le notifiche Grafana raggruppate conservano ora fino a 12 riepiloghi
  per-istanza, così alert come Trivy elencano servizi, host, immagini e
  vulnerabilità interessati invece di perdere le annotazioni non comuni.

## 0.14.27 — 2026-07-20

- Spostate le sessioni browser su record opachi persistenti in SQLite o
  PostgreSQL, con idle timeout, durata assoluta, rotazione atomica, limite per
  utente e revoca dell'intera famiglia al logout.
- Aggiunto OIDC Back-Channel Logout replay-safe con revoca per issuer, subject e
  session ID; discovery e refresh provider ora usano il client asincrono
  preparato di `auth-modules`.
- Persistiti lockout e rate state account con chiavi HMAC; i limiti burst per IP
  restano intenzionalmente in memoria.
- Resa atomica la migrazione dello stato auth tra backend history e protetto il
  cambio backend runtime con rollback della configurazione in caso di errore.
- Resa esplicita la trust boundary dei reverse proxy: il default accetta solo
  loopback e `AUTH_TRUSTED_PROXY_CIDRS` consente override deploy-time senza
  sovrascrivere i valori persistiti.

## 0.14.26 — 2026-07-06

- Rimossa la costante runtime hardcoded della versione: login page, status,
  metriche e meta UI ora derivano sempre da `CARGO_PKG_VERSION`.

## 0.14.25 — 2026-07-06

- Documentato il rischio transitive `rsa`/`RUSTSEC-2023-0071` con threat model
  esplicito per OIDC/WebAuthn public-key verification.
- Aggiunto un guard CI che blocca dipendenze dirette `rsa` e API RSA
  private-key/decrypt/signing nel codice Rust di produzione.
- Ottimizzato il frontend con debounce condiviso per le ricerche, TTL cache per
  GET ripetute, coalescing delle richieste identiche, abort delle richieste
  superate e invalidazione cache dopo mutation riuscite.

## 0.14.24 — 2026-07-05

- Aggiunto storico delivery persistente con SQLite di default sotto `/data` e
  backend PostgreSQL opzionale per installazioni multi-backend.
- Aggiunta migrazione CLI `klaxond history-migrate` tra SQLite e PostgreSQL.
- Documentati storage history, variabili compose/TOML, OpenAPI paginata per
  `/api/deliveries` e profilo compose PostgreSQL opzionale.
- Aggiunti esempi repo-local per scrape Prometheus e VictoriaMetrics/vmagent,
  accanto alla dashboard Grafana importabile.

## 0.14.23 — 2026-07-05

- Aggiunto `docker-compose.split.yml` con profili separati per backend,
  frontend e db/state, pensato per deploy multi-host.
- Aggiunta l'immagine `klaxond-frontend` basata su nginx, con proxy verso il
  backend per API, auth, webhook inclusi PVE, immagini renderizzate, metriche,
  OpenAPI e Swagger mantenendo auth e CSRF same-origin.
- Il frontend split preserva host/porta/protocollo inoltrati dai reverse proxy
  e mantiene relativi i redirect legacy `/ui/*`.
- Documentato che Klaxond non usa un DB SQL: il tier db/state e' il bundle
  file-backed sotto `/data`, montabile come volume esterno condiviso.
- Aggiunti test di regressione per copertura env compose split e template nginx.

## 0.14.22 — 2026-07-05

- Aggiunta una matrice testata che garantisce che ogni env applicativa esposta
  dal compose abbia un equivalente TOML o JSON; `KLAXOND_CONFIG` resta l'unica
  variabile bootstrap-only per scegliere il file TOML stesso.
- Aggiunti equivalenti TOML per `PORT`, i path runtime (`[paths]`) e
  `AUTH_SESSION_SECRET` (`[auth].session_secret`, esportabile anche in
  `auth-config.json`).

## 0.14.21 — 2026-07-05

- Allineata la parita' tra compose/TOML/sidecar e UI: i campi runtime
  Telegram, SMTP, render Grafana, URL pubblico e TTL ack sono ora impostabili
  sia da config deploy-time sia dalla UI, con precedenza alle env di compose.
- Estesi `docker-compose.yml`, `.env.example`, README e test per coprire tutte
  le env runtime e i file esportabili dalla UI.

## 0.14.20 — 2026-07-05

- I link legal nella pagina di login ora passano `from=login`, cosi' le pagine
  `/legal/*` possono distinguere il flusso pubblico di login.
- Il selettore lingua sulle pagine `/legal/*` compare solo quando la pagina e'
  stata aperta dalla login; negli altri casi resta valida la lingua gia' scelta
  nell'app.

## 0.14.19 — 2026-07-05

- Sulle pagine pubbliche `/legal/*`, la CTA in alto mostra `Back to app` /
  `Torna all'app` quando la sessione corrente e' gia' valida; resta `Sign in` /
  `Accedi` solo quando serve autenticarsi.

## 0.14.18 — 2026-07-05

- Resi pubblici solo i redirect legacy `/ui/<pagina>` e `/ui/index.html`, in
  modo che i vecchi bookmark vengano canonicalizzati a `/status`,
  `/deliveries`, `/authentication`, ecc. prima dell'eventuale login.

## 0.14.17 — 2026-07-05

- Spostate le pagine pubbliche Privacy, Accessibility, Terms, Cookies e Legal
  notice sotto `/legal/*`, eliminando l'uso user-facing di `/ui/*` per le
  pagine legali.
- Spostate le pagine admin dalla namespace `/ui/*` a route root-level come
  `/status`, `/deliveries`, `/logs` e `/authentication`; `/ui/*` resta solo
  come compatibilita' legacy per bookmark esistenti e asset statici.
- Mantenuti i vecchi path `/ui/privacy`, `/ui/accessibility`, `/ui/terms`,
  `/ui/cookies` e `/ui/legal` solo come redirect legacy verso i nuovi URL.

## 0.14.16 — 2026-07-04

- Allineata la Swagger UI alla convenzione degli altri progetti: route pubbliche
  `/api/docs`, `/api/swagger` e `/api/swagger-ui`.
- Mantenuto `/swagger` come alias legacy deprecato per evitare rotture sui link
  già distribuiti.

## 0.14.15 — 2026-07-04

- Aggiunta Swagger UI self-hosted a `/swagger` e `/api/docs`, servita con asset
  locali `swagger-ui-dist` senza dipendere da CDN esterni.
- Documentate le route Swagger nel contratto OpenAPI e nel README.

## 0.14.14 — 2026-07-03

- Allineata la versione `info.version` dell'OpenAPI alla versione applicativa.
- Aggiunti test anti-drift per verificare che tutte le operation runtime siano
  documentate in OpenAPI e che ogni operation abbia metadati minimi.

## 0.14.13 — 2026-07-03

- Fixata la build Docker della release copiando `docs/openapi.yaml` nello
  stage Rust: il backend embedda il contratto OpenAPI con `include_str!`.

## 0.14.12 — 2026-07-03

- Centralizzata la registry degli endpoint backend per scope, route pubbliche,
  CSRF, reauth/sudo e audit action, rimuovendo duplicazioni da auth e handler.
- Aggiunti test anti-drift tra registry endpoint e OpenAPI per CSRF e
  `ReauthRequired`, includendo il contratto CSRF-exempt di `/api/client-log`.
- Estratta la paginazione delle tabelle finite in `static/table-pager.js`,
  mantenendo le API globali usate dalla UI e dai test E2E.
- Allineata OpenAPI per gli endpoint preview/simulator/test che non richiedono
  CSRF perché non persistono modifiche.

## 0.14.11 — 2026-07-02

- Fixato il refresh diretto di `/ui/flow`: la route iniziale viene attivata
  dopo l'inizializzazione completa del bundle frontend, evitando errori TDZ.
- I toast di errore frontend autenticati vengono inviati a `/api/client-log`
  e compaiono nella pagina Logs come eventi `klaxond::frontend`.
- Il pulsante Sign in delle pagine legali pubbliche prova prima la sessione
  locale esistente e, se serve login, usa il flusso SSO diretto con
  `start=1&return_to=/ui/status`.

## 0.14.10 — 2026-07-02

- Rifinita graficamente la schermata login/signed-out pubblica con logo,
  badge versione, copy piu' leggibile e footer con autore linkato.
- Centralizzati versione, nome autore e URL GitHub in costanti Rust esposte
  al frontend tramite meta pubblico.
- Aggiunta una barra pubblica con selettore lingua IT/EN sulle pagine legali.
- Rafforzata la copertura E2E sui link pubblici privacy/accessibilita'/termini/
  cookie/note legali e sugli asset pubblici mentre l'auth e' attiva.

## 0.14.9 — 2026-07-02

- Rimossi i riferimenti al dominio privato dalle pagine legali, rendendo i
  testi adatti a una distribuzione OSS/self-hosted.
- Aggiunto hyperlink a `https://github.com/luigibarretta` sul nome Luigi
  Barretta nel footer e nelle note legali.
- Aggiunta una schermata login/signed-out locale con link alle pagine legali,
  evitando il rientro SSO automatico immediato dopo logout.
- Documentati nel README i path pubblici privacy/accessibilita'/termini/cookie
  e note legali per le installazioni self-hosted.

## 0.14.8 — 2026-07-02

- Rese pubbliche le pagine footer privacy/accessibilita'/termini/cookie/note
  legali e gli asset statici UI necessari, mantenendo protette le route admin.
- Evitato che le pagine legali pubbliche avviino fetch admin automatiche e
  rimbalzino alla login quando l'autenticazione e' attiva.

## 0.14.7 — 2026-07-02

- Estesa la suite con copertura WebAuthn/passkey, lifecycle API key/PAT,
  restore config negativo, paginazione tabelle admin, persistenza POST/GET
  admin, pagine legali footer e parity parser per
  Beszel/Authentik/PVE/Shelfmark/Decypharr.
- Aggiornato `last_used_at` dei token API/PAT quando un bearer token valido
  viene usato con scope sufficiente, con persistenza debounced per ridurre
  scritture ripetute in caso di polling.
- Rafforzato il restore dei full bundle: file sidecar extra/non supportati ora
  vengono rifiutati invece di essere ignorati silenziosamente.
- Aggiunte pagine footer per privacy/GDPR, accessibilita' WCAG, termini, cookie
  e note legali/contatti, con routing path-based e contenuti IT/EN.

## 0.14.6 — 2026-07-02

- Aggiunto un easter egg nel footer: dopo 7 click sulla versione compare un
  pannello nascosto.
- Il contenuto dell'easter egg dipende solo dalla major version, quindi resta
  stabile tra release minor e patch.

## 0.14.5 — 2026-07-02

- Separata la UI Auth per API Keys e PAT: il tipo del token ora e' scelto da
  segmenti dedicati e la tabella mostra solo il tipo selezionato.
- Mantenuto lo stesso backend token/scopes/revoche, evitando migrazioni dati.

## 0.14.4 — 2026-07-01

- Corretta la gestione delle sessioni UI scadute: le fetch admin ora ricevono
  un 401 machine-readable e il frontend reindirizza alla login una sola volta.
- Evitata la cascata di toast `Failed to fetch` prodotta dai poller quando la
  sessione OIDC scade mentre la pagina resta aperta.

## 0.14.3 — 2026-07-01

- Centralizzata la gestione dei feedback UI con helper condivisi per status
  inline e toast di successo/errore.
- Resi uniformi i toast sulle azioni server-side di salvataggio, cancellazione,
  revoca, registrazione passkey, restore config e aggiornamenti routing/cascade.
- Aggiunto test E2E per verificare che i salvataggi riusciti mostrino sia status
  inline sia toast.

## 0.14.2 — 2026-07-01

- Migrata la UI da hash routing (`/ui/index.html#deliveries`) a path routing
  canonico (`/ui/deliveries`, `/ui/logs`, `/ui/auth`, ecc.).
- Aggiunto fallback server-side per servire l'app su ogni tab path e
  normalizzazione client-side dei vecchi bookmark con `#`.
- Aggiornati link interni, passkey redirect e test E2E per non usare piu' URL
  con frammenti hash.

## 0.14.1 — 2026-07-01

- Rifinita la sidebar: brand con logo, nome nascosto in collapsed e icone per
  ogni voce menu, che restano l'unico elemento visibile della voce collassata.
- Spostati i controlli lingua/tema sotto alla navigazione, sopra alla card
  utente, con lingua IT/EN e tema system/light/dark come tab button.
- Resa la card utente collassata solo-avatar e corretta la vista mobile
  collassata per mantenere logo e hamburger pienamente visibili.
- Conservati badge conteggio e dot dirty come overlay in sidebar collassata,
  con aria-label dinamici che includono conteggi e modifiche non salvate.

## 0.14.0 — 2026-07-01

- Sostituita la top navigation con una sidebar responsive e collassabile,
  con card utente/avatar in fondo e preferenze lingua/tema integrate.
- Aggiunti API key/PAT granulari con scope per endpoint admin, token mostrato
  una sola volta, revoca e autenticazione Bearer con enforcement server-side.
- Aggiunto supporto WebAuthn/passkey: configurazione RP/origin, registrazione
  passkey da utente autenticato, pagina login passkey pubblica e session cookie
  emesso solo dopo verifica WebAuthn.
- Rafforzata la configurazione Auth con guard anti-lockout server-side per
  Basic, OIDC e trusted-proxy.
- Estesa la paginazione client-side a tutte le tabelle admin che possono
  crescere, incluse delivery, inhibition, schedules, cascade, token e passkey.

## 0.13.5 — 2026-07-01

- Estesa la paginazione client-side alle tabelle UI che possono crescere:
  consegne recenti, regole/soppressioni/ack/schedulazioni, render mapping e
  policy/rules delivery.
- Aggiunto un pager riusabile con page size, range corrente e controlli
  prima/precedente/successiva/ultima.
- I controlli di paginazione non marcano piu' i tab come dirty e le righe
  nascoste restano nel DOM per salvataggi, validazioni ed export.

## 0.13.4 — 2026-07-01

- Aggiunta paginazione reale a `/api/logs` con `limit` + `offset` e metadata
  coerenti per evitare liste log troppo lunghe in UI.
- La pagina Logs ora ha page size, controlli prima/precedente/successiva/ultima
  e range visibile dei risultati.
- Aggiunto widget Status "Log buffer" con righe trattenute, WARN/ERROR nel
  buffer corrente e link diretto ai log.

## 0.13.3 — 2026-06-30

- Aggiunto export completo impostazioni (`/api/config/export`) in formato JSON:
  include `klaxond.toml`, sidecar effettivi `render-config.json`,
  `ntfy-topics.json`, `dedup-config.json`, `auth-config.json` e snapshot
  runtime derivato da env/stack, inclusi i segreti.
- Il restore config accetta anche il bundle JSON completo e ripristina TOML +
  sidecar in modo atomico sotto config lock.
- Aggiunto pulsante UI "Export completo" e copertura e2e del round-trip
  export/restore bundle.

## 0.13.2 — 2026-06-30

- Serializzate le write admin di configurazione con lock in-process e lock file
  cross-process, evitando lost update tra salvataggi concorrenti di TOML/JSON
  runtime.
- Reso il restore TOML coerente con i sidecar JSON di render, dedup, auth e
  ntfy quando il TOML ripristinato contiene quelle sezioni.
- Resi univoci i temp file delle write atomiche e i nomi degli auto-backup anche
  con piu' salvataggi nello stesso secondo.
- Aggiunta base Telegram configurabile per test/parita' (`TELEGRAM_API_BASE`),
  mantenendo il default `https://api.telegram.org` in produzione.
- Aggiunti test con servizi fake locali per ntfy, Telegram, render Grafana e
  SMTP, così le integrazioni delivery vengono verificate senza dipendere da
  endpoint esterni reali.

## 0.13.1 — 2026-06-30

- Rafforzata la redazione dei log esposti da `/api/logs` per coprire anche
  variabili stile `*_TOKEN`, `*_SECRET`, `*_PASSWORD` e simili.
- Resa la ricerca log case-insensitive anche per testo Unicode/non ASCII.
- Evitati panic a catena da lock poisonati nei principali stati runtime
  condivisi (config, metriche, inhibition/ack/schedule, immagini renderizzate).
- Aggiunto test e2e che verifica che `/api/logs` richieda auth admin quando
  l'autenticazione e' attiva.

## 0.13.0 — 2026-06-30

- Aggiunta pagina UI Logs con ricerca keyword, filtro livello, limite risultati
  e auto-refresh, alimentata da un ring buffer in-process agganciato a
  `tracing` via endpoint admin `/api/logs`; token, secret e URL sensibili
  vengono redatti prima di essere esposti.
- Uniformata la gestione errori frontend: le failure dei loader, dei salvataggi
  e delle azioni utente mostrano sempre un toast, mantenendo il messaggio inline
  vicino al form quando presente.

## 0.12.1 — 2026-06-30

- Corretto il callback OIDC del backend Rust: `jsonwebtoken` ora viene
  compilato con provider crypto RustCrypto, evitando panic durante la verifica
  dell'`id_token` e il conseguente loop di redirect dopo login Authentik.
- Reso piu' robusto il flusso auth contro cookie sessione duplicati e
  `return_to` non sicuri o puntati a `/auth/*`, prevenendo ulteriori loop.
- Logout rafforzato: cancella varianti plausibili del cookie sessione per
  Path/Domain, evitando sessioni sticky quando il browser ha cookie duplicati.

## 0.12.0 — 2026-06-29

- Aggiunta UI bilingue inglese/italiano con preferenza persistita nel browser
  (`klaxond.lang`) e fallback alla lingua del browser.
- Aggiunto selettore tema `system` / `light` / `dark` con preferenza persistita
  (`klaxond.themeMode`) e migrazione dal vecchio toggle binario.
- Coperti i nuovi controlli con test E2E Playwright per lingua, persistenza e
  theme mode.

## 0.11.2 — 2026-06-29

- Corretto il probe `/api/status` per SMTP: ora risolve hostname DNS come
  `smtp.gmail.com` invece di accettare solo indirizzi IP numerici. Questo
  elimina il falso `SMTP down` nella UI quando il server SMTP e' raggiungibile.

## 0.11.1 — 2026-06-29

- Corretto l'healthcheck Docker del container Rust: usa `127.0.0.1` invece di
  `localhost`, evitando il probe IPv6 `::1` di BusyBox `wget` mentre klaxond
  ascolta su IPv4.
- Ridotto il grafo di compilazione Rust: feature-minimal per `axum`, `tokio` e
  `chrono`; rimosse dipendenze inutili come `axum-macros`, `multer`,
  `parking_lot`, `oldtime` e `wasm-bindgen`.
- Ottimizzato il Docker build con cache BuildKit per registry/git/target e
  contesto piu' piccolo tramite `.dockerignore`.

## 0.11.0 — 2026-06-29

- Backend portato da Python a Rust mantenendo il contratto HTTP/API esistente:
  webhook, UI admin API, auth Basic/OIDC/trusted-proxy, dedup persistente,
  inhibition/ack/schedule, metriche Prometheus, delivery ntfy/Telegram/SMTP,
  render immagini Grafana e static UI.
- Runtime Docker convertito a multi-stage Rust build con immagine finale Alpine
  e binario `/usr/local/bin/klaxond`; Python non è più usato nel container.
- Aggiunti test di parità Rust (`cargo test`) e smoke E2E Playwright
  (`npm run test:e2e`) con server isolato e `/data` temporanea.

## 0.10.2 — 2026-06-15

- Override immagine per-componente: nuova sezione toml `[render.component_image]`
  (`component = "dashboard_uid:panel_id"`) che decide QUALE pannello rendere per
  l'immagine dell'alert, indipendentemente dalla dashboard del bottone. Default:
  `host = "infra-cluster-overview:10"` → l'immagine degli alert host mostra il
  pannello risorse (load1/RAM%/disk per host) invece del pannello logs Loki a cui
  punta il bottone. Senza override, resta l'auto-detect del primo pannello.

## 0.10.1 — 2026-06-15

- Render dashboard images con **d-solo** (singolo pannello) invece della
  dashboard intera: evita il modale d'annuncio "Grafana Assistant" di Grafana
  13 che copriva il render full-dashboard (l'app-shell carica il popup a ogni
  sessione headless), ed è più leggibile in una push mobile. Il pannello è
  auto-rilevato via API Grafana (primo pannello non-row/text, cached per uid);
  fallback alla dashboard intera se il lookup fallisce.

## 0.10.0 — 2026-06-15

- **Immagini dashboard negli alert**: quando il `component` dell'alert è mappato
  in `[render.component_dashboards]`, klaxond rende quella dashboard a PNG via
  l'API `/render` di Grafana (richiede il sidecar `grafana-image-renderer`),
  la ospita su `/img/<token>.png` (path auth-free, token random) e la allega
  alla push ntfy con l'header `Attach`. Render best-effort: se fallisce, la push
  parte comunque (testo + bottoni). Nuove env: `GRAFANA_RENDER_BASE` (URL
  interno Grafana, distinto da `GRAFANA_BASE` pubblico usato per il bottone),
  `GRAFANA_RENDER_TOKEN` (service-account), `RENDER_IMAGE_TTL` (default 900s).
  Il render usa `var-instance` dall'etichetta `instance` dell'alert.

## 0.9.34 — 2026-06-10

- Nuova sorgente `/pve/<severity>`: webhook del notification-system di
  Proxmox VE (body JSON via helper `{{ json … }}`). Parser dedicato, dedup
  per `type` (es. N errori vzdump → 1 gruppo), labels per inhibition
  (host=node, alertname=pve-<type>), cascade sempre on.

## 0.9.33 — 2026-06-07

**Full rename `klaxon` → `klaxond` (product name + runtime identifiers).** Display name unified to "Klaxond" everywhere, plus the load-bearing identifiers:

- Config file `/data/klaxon.toml` → `/data/klaxond.toml`; env var `KLAXON_CONFIG` → `KLAXOND_CONFIG`, `KLAXON_DEFAULT`/`KLAXON_BACKUP_DIR`/`KLAXON_BACKUP_KEEP` likewise.
- Session cookie `klaxon_session` → `klaxond_session` (existing sessions are invalidated → silent re-login via the 0.9.32 self-healing OIDC callback).
- Backup files `klaxon-*.toml` → `klaxond-*.toml`.
- **Migration**: live `/data/klaxon.toml` + backups renamed on deploy. If you run this elsewhere, `mv /data/klaxon.toml /data/klaxond.toml` (and `backups/klaxon-*.toml`) before starting 0.9.33, else the daemon bootstraps a fresh empty config.
- Fixed `alert-klaxond-down.yml`: recovery action referenced container `klaxon` (never existed; it's `klaxond`) → `docker start/restart/logs` now target `klaxond`.

## 0.9.32 — 2026-06-07

**OIDC callback self-healing.** A long-idle browser tab would land on `/auth/callback` and get a 400 "invalid or expired state" ("sessione scaduta"), dead-ending the user; reloading the root URL then worked. Cause: the session cookie (8h) expires while the tab is idle, and/or a klaxond restart (deploy / WUD auto-update) drops the in-memory `_OIDC_STATE_STORE` (10-min TTL) — so the returning `state` is unknown at callback time.

- `oidc_callback`: unknown/expired `state` now 302-redirects to `/` instead of returning 400. This restarts the Authorization Code flow; with the upstream Authentik SSO session still alive the user is re-logged-in silently. No session is issued on this path, so there is no CSRF exposure in the redirect.
- Missing `code`/`state` params still return 400 (malformed request ≠ expired flow).

## 0.9.24 — 2026-06-03

**Decypharr endpoint.** Add `/decypharr/` to ingest sources. Decypharr (cy01/blackhole, the qBit-emulation bridge to Real-Debrid) emits per-torrent webhooks (`download_start`, `download_complete`, `download_fail`) via Callback URL configured in Settings → Notifications. Klaxond parses these and routes via standard cascade.

- `parse_decypharr_payload`: maps `status` ("success"/"failure"/"error") → severity (info/warning/critical), formats title with event verb + torrent name, body from payload `message` field (Decypharr pre-formats).
- Dedup key: `decypharr:<event>:<hash>` — same torrent retry-burst dedupes; different events for same hash get through.
- Frontend: new sample button in Preview tab, DCY node in Mermaid flow, dedup card with help text.
- Dispatch: `/decypharr/<severity>` POST endpoint, body status overrides URL path severity (same pattern as Shelfmark Apprise `type` field).

## 0.9.6 — 2026-06-01

**Source-agnostic inhibition.** Previously only Grafana/Alertmanager alerts
were subject to inhibition rules; Beszel/HC/WUD/Authentik always notified
regardless of cluster state. As of 0.9.6:

- New `_normalize_labels(source, payload)` projects every webhook to a
  canonical `{host, service, job, alertname, status}` dict.
- `apply_inhibition(source, labels)` runs against ALL five sources.
- Source-alert ARMING (the `inhibition_source` label set on Grafana rules)
  still comes only from Grafana — but EVERY source is now subject to
  existing suppressions.
- New `applies_to = ["grafana", "beszel", …]` field on rules to scope
  suppression. Omitted → applies to all sources.

Default rules updated:
- `node-down` (host offline) → suppresses any alert with matching `host`
  label across ALL sources (Beszel CPU alerts from the offline box are
  now correctly muted, ditto WUD container updates).
- `cluster-wide-restart` → suppresses EVERYTHING from EVERY source.
- `traefik-down` / `authentik-down` → scoped to `applies_to=["grafana"]`
  (blackbox job labels are a Grafana-only concept).

UI:
- Inhibitions tab shows new "Applies to" column.
- Flow Mermaid now routes ALL emitters through INH (no more
  "(grafana only)" caveat).

Live-tested in-prod 2026-06-01: node-down host=svr-01 successfully
suppressed Beszel system=svr-01 while letting svr-02 through;
applies_to=[grafana] correctly scoped traefik-down away from Beszel.

## 0.5.6 — 2026-05-27

### Fixed

- **Telegram: switched from Markdown to HTML parse_mode**. Markdown
  parser rejected messages whose body contained stray underscores
  (e.g. "remote_cache", a normal identifier in alerts) — Telegram
  interpreted them as unclosed italic markers and returned 400 Bad
  Request. HTML mode only requires escaping <, >, & in text — much
  safer for free-form alert bodies. Title is now <b>...</b>,
  severity is <code>...</code>.


## 0.5.5 — 2026-05-27

### Fixed

- **Telegram tier: all action URLs now as inline_keyboard buttons**.
  Previously, only the first action URL was appended as a markdown
  link at the tail of the message text — runbook and dashboard URLs
  beyond the first were dropped silently. Now klaxond posts one
  Telegram inline_keyboard button per action (capped at 5 for safety),
  matching what ntfy already showed. So a critical alert on Telegram
  now has tappable "📖 Runbook" / "📊 Dashboard" / "View rule"
  buttons under the message.

  SMTP tier was already including all actions as text lines
  ("label: url") so no change there.


## 0.5.4 — 2026-05-27

### Added

- **Fallback runbook URLs per source** ([render.fallback_runbooks] in
  klaxon.toml). Sources without a per-alert annotation channel (Beszel,
  Healthchecks) now also get a "📖 Runbook" button — the URL is taken
  from the toml config for the source. Grafana alerts continue to use
  the per-rule annotation.runbook_url (which wins over any fallback).

  Healthchecks supports per-payload override too: include
  "runbook_url" in the JSON body and it overrides the toml fallback
  for that specific check.

  Example klaxon.toml:
    [render.fallback_runbooks]
    beszel       = "https://docs.example.com/runbooks/beszel.md"
    healthchecks = "https://docs.example.com/runbooks/hc-deadman.md"

  When empty (the default), no button is shown for that source.


## 0.5.3 — 2026-05-27

### Added

- **Runbook action button** on Grafana-origin notifications. If the
  alert rule sets `annotations.runbook_url`, klaxond prepends a
  "📖 Runbook" button to the ntfy actions array, before the
  existing component-dashboard button. Tapping the push opens the
  runbook directly. ntfy supports up to 3 action buttons; runbook
  + dashboard + rule URL fit comfortably.

  Convention: link to a markdown file in your docs repo (e.g.
  Gitea or Forgejo with mermaid rendering), or to a wiki page —
  whatever your team uses. klaxond does not parse the runbook;
  it just forwards the URL to ntfy.

  No-op for Beszel and Healthchecks endpoints since those sources
  don't have an annotation system. (HC checks already get a
  "Open in HC" button via the "url" body field.)


## 0.5.2 — 2026-05-27

### Fixed

- **Emoji conflict on RESOLVED**. When an alert resolved, the tag list
  still contained the severity literal (`warning`/`critical`), which ntfy
  auto-rendered as the matching Unicode emoji on the phone. Result:
  title showed ✅ (resolved) while tags showed ⚠️ — visually contradictory.
  All three parsers (Grafana, Beszel, Healthchecks) now drop the severity
  literal from the tag list when status is resolved, keeping only the
  resolved checkmark + component tag.

### Added

- **Structured audit log per delivery** (`audit_log_delivery()`). klaxond
  emits one JSON line per delivery attempt with stable schema (audit,
  source, severity, alertname, component, host, tiers_attempted, ok,
  channel, duration_ms, timestamp). Promtail scrapes klaxond stdout to
  Loki; the new Alert health dashboard plus future ad-hoc "who got what
  when" queries consume this stream.


## 0.5.1 — 2026-05-27

### Fixed

- **Emoji consistency across renderers**. Three small drifts that
  added up to confusing UX:
  1. `severity_tag_prefix` from `klaxon.toml` was loaded but never
     applied at runtime — both Grafana and Beszel renderers used a
     hardcoded dict inline. Setting the TOML field had no effect.
  2. `severity_emoji.resolved` was loaded into ICONS but bypassed —
     the literal "✅" was hardcoded in all three parsers.
  3. The new /healthchecks parser used "⚠️" as fallback emoji while
     /webhook and /beszel used "ℹ️".

  All three parsers (Grafana, Beszel, Healthchecks) now read from
  the same ICONS and TAG_PREFIXES globals, so a single edit to
  klaxon.toml under [render.severity_emoji] / [render.severity_tag_prefix]
  flips the rendering for every source.

- **TAG_PREFIXES global** added next to ICONS/PRIORITIES.
  Defaults: info=information_source, warning=warning,
  critical=rotating_light, resolved=white_check_mark — all
  TOML-overridable.


## 0.5.0 — 2026-05-27

### Added

- **`/healthchecks/<sev>` endpoint** for Healthchecks self-hosted webhook
  channels. Accepts the JSON body
  `{check, status, code, last_ping, tags, url}` (HC's substitution
  placeholders) and renders an alert with the same shape as
  `/webhook/` and `/beszel/`. `status: up|ok|resolved` flips the
  rendering to "✅ HC UP" with low priority; anything else (`down`,
  `fail`) renders as "🚨 HC DOWN" with the severity priority from the
  URL path. Cascade is always-on for this source (HC's native
  webhook retry is single-channel).

- **HA-ready** documentation in README.md: how to deploy klaxon
  behind a load balancer with shared `/data` storage, what state is
  file-backed vs in-memory, and the self-monitoring pattern that
  works whether you run one instance or many. No code changes
  needed — both config files are already atomically written and
  read on every relevant request, so NFS/Ceph just works.


## 0.2.0 — 2026-05-26

### Changed
- **Renamed binary/image/repo from `klaxon` to `klaxond`** (Unix daemon
  convention). Product display name remains "Klaxon". docker-compose.yml,
  container name, image labels and source file headers updated.

### Added
- Gitea Actions workflow `.gitea/workflows/build.yml` for multi-arch
  Docker image build (`linux/amd64` + `linux/arm64`) on `v*` tag push.
  Image pushed to `git.luigibarretta.com/luigibarretta/klaxond:<tag>`
  and `:latest`.

## 0.1.0 — 2026-05-26

First versioned release.

### Features

- HTTP webhook bridge: `/webhook/<sev>` (Grafana Alertmanager-shape JSON) +
  `/beszel/<sev>` (Beszel-shape JSON) on port 8181.
- ntfy push rendering: severity emoji in title (RFC 2047 base64-encoded),
  priority + tag mapping per severity, up to 2 action buttons via
  `component` label.
- Cascade fallback (ntfy → Telegram → SMTP) with per-tier timeouts.
  Always on for `/beszel/*`; gated for `/webhook/*` (default off, since
  Grafana has its own retries).
- In-memory inhibition rules as safety net for direct posts
  (Alertmanager owns the canonical layer).
- TOML bootstrap (`klaxon.toml`) for cascade tiers, render config,
  inhibition rules. Bootstrapped on first run from bundled default.
- Admin UI (vanilla HTML+JS, no framework) at `/ui/` with 6 tabs:
  Status, Inhibitions, Recent deliveries, Render config CRUD, Render
  preview, Send test.
- JSON API endpoints for the UI: `/api/status`, `/api/inhibitions`,
  `/api/deliveries`, `/api/render-config` (GET+POST),
  `/api/render-preview`, `/api/test/<sev>`, `/api/cascade/toggle`.
- Compose-bootstrappable Docker image:
  `docker compose up -d` is enough — no Ansible required.

### Stack

- Python 3.13 stdlib only (no third-party deps).
- Image: `python:3.13-alpine` base, ~50 MB total.
- Persistent state: `/data` (klaxon.toml + render-config.json).

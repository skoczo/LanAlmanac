# LanAlmanac / GreatNetworkManager — Architecture, Security & Reliability Audit

- **Scope:** `gnm-app` (Quarkus 3.38 / Java 21, ~18.5k LOC main, 132 classes, 70 test classes), `frontend` (React 19 + Vite, ~11k LOC), `gnm-pkg-worker` (Go 1.23, ~5.3k LOC, 13 test files), Flyway V1–V31, Docker/Compose, CI.
- **Method:** static reading of the code, config, migrations and CI, plus targeted `grep` scans. **Phase 1 is read-only. No source was modified and no tests or builds were run.**
- **Evidence labels:** **[V]** verified by reading the code. **[P]** taken from `plans/hardening-plan.md` or `.agents/*` and not re-verified line by line. **[?]** suspected and needs confirming (the first step of the matching roadmap item is a failing test).
- **Limits:**
  - Test health was not measured. `gnm-app/build/test-results` holds only one stale XML file, and `ignoreFailures = true` (see 6.1), so a green Gradle run proves nothing.
  - I did not exercise the app at runtime.
  - I read the 40 or so files that matter most closely. Smaller files (probes, DTOs, most `pkgmgmt` services, most frontend pages) were skimmed or sampled.
- **Rubric:** the severity labels P0/P1/P2 are defined in §7.

---

## 1. Executive Summary

### 1.1 Health assessment

| Dimension | Grade | One-line verdict |
|:---|:---:|:---|
| Architecture | **B-** | The modular monolith + stateless Go worker is sound, and the `pkgmgmt` module with its contract-first worker is the best part. The core (`resource` / `fingerprint` / `discovery`) mixes transport, domain, persistence and process control. |
| Code quality | **C+** | Mixed. `pkgmgmt` and the Go worker are disciplined. Resources use `Map<String,Object>` payloads, fully qualified names (536 inline `java.util.`/`java.time.` uses), 13 `LaunchMode.TEST` branches inside production code, and 108 `catch (Exception)` blocks. |
| Test coverage | **C** | Broad file coverage, but authorization is only tested as "admin works", the quality gate is disabled, and critical paths (restore, startup cleanup, scheduler overlap) have no failure-mode tests. |
| Security | **D** | Several unauthenticated or under-authorised endpoints are live today. One of them (settings → OIDC issuer) chains into full auth bypass. See P0-1 to P0-5. |
| Observability | **D+** | There is plain-text logging and a `device_status_history` table. There is no health check, metrics, tracing, request IDs or audit trail. `/api/health` is whitelisted as public but has no implementation. |
| Resilience | **C-** | Timeouts exist on most I/O. There are no retries, backoff or circuit breakers. Work is silently dropped under load (`DiscardPolicy`, `queue.offer`). Failed jobs can leave state stuck. Backup and restore can fail silently. |

**Status of the existing hardening plan.** Only 1.1 and 1.2 (tickets and the update SSE) and 9.3 are done. Stage 1.3–1.8 and Stage 2 are not, even though `UpdateResource`, `PatchJobResource` and `AuthTicketResource` already use the new mechanism. Most of the P0 items below are therefore not new discoveries. They are the unfinished plan, now confirmed against the code, with some additions the plan does not list.

### 1.2 Top 5 risks

1. **Authorization is largely absent (P0-1).** `/api/*` only requires "authenticated". `UserResource`, `CredentialResource`, `SettingsResource`, `ScannerResource` and `DiscoveryResource` have no role check. **A `gnm-viewer` can create an admin user, reset the admin's password, reveal every stored credential and rewrite global settings.**
2. **Auth-bypass chain through settings (P0-2).** `DynamicOidcTenantResolver` reads `oidc.authority.url` from the database on every request with no validation. Any user who can `PUT /api/settings/oidc.authority.url` can point the app at an issuer they control and mint admin tokens.
3. **Unauthenticated high-value endpoints (P0-3).** `/api/vault/*` (init, unseal, lock), `/ws/terminal/*` (SSH shell into devices, no ticket check), `/ws/events` (device and threat feed) and `/api/auth/change-password` are public. Login and change-password have no throttling, and change-password decodes the JWT without verifying the signature.
4. **Data-destroying and silent-failure behaviours (P0-6, P0-7).** On every start `FingerprintEngine` deletes any device whose IPs fall outside `gnm.subnet`, cascading to credentials and history, so a config typo wipes the inventory. Backup writes a dummy dump if `pg_dump` is missing and reports success. Restore ignores `psql` failures, swaps the JWT and vault keys under a running app, and calls `System.exit(0)`.
5. **No audit trail and no observability (P1-1, P1-5, P1-6).** Credential reveals, SSH sessions, device edits, user changes, settings changes and threat resolutions record neither who nor what changed. There are no metrics or health probes. The one decent audit record is `patch_job.triggered_by`.

---

## 2. Architectural & Scalability Assessment

### 2.1 Coupling & cohesion

| Layer | Observation | Evidence |
|:---|:---|:---|
| Resource → domain | REST classes contain business logic and talk directly to Panache static finders (`PhysicalDevice.findById`, `Credential.find(...)`). No service layer exists for devices, credentials, settings or users. | [V] `DeviceResource` (473 lines), `CredentialResource`, `UserResource` |
| Entities as API | `PhysicalDevice`, `NetworkService`, `ThreatEvent` and `GlobalSetting` are returned and/or accepted directly. This violates invariant #4. It also leaks internal fields and makes `@Transactional` + `Hibernate.initialize` hacks necessary on GET endpoints. | [V] `DeviceResource.getAllDevices`, `addService`, `SettingsResource.updateSetting`, `ThreatResource` |
| Mass assignment | `POST /devices/{id}/services` persists the deserialized `NetworkService`. A caller can set `sshHostKey` and `sshHostKeyTrusted=true` on creation, which defeats TOFU (invariant #8). | [V] `DeviceResource.addService` (l.115–134), `NetworkService` fields l.46–50 |
| Controller does infrastructure | `DeviceResource.discoverDevice` shells out to `ping` and opens raw sockets inside the resource. `BackupResource` spawns threads. `TerminalWebSocket` (452 lines) mixes WS protocol, JPA transaction, TOFU logic, SSH client lifecycle and threat creation. | [V] |
| Test code in production | 13 `LaunchMode.TEST` branches change production behaviour. Examples: the terminal rewrites `192.168.*` to `172.17.0.1`, discovery is disabled, restore skips `System.exit`. | [V] `TerminalWebSocket` l.269–278, `DiscoveryScheduler`, `BackupService` l.348 |
| Module boundaries | Packages are layered by technology (`resource`, `service`, `model`), not by capability. `pkgmgmt` is the exception. Nothing enforces boundaries (no ArchUnit). `DeviceLivenessManager` depends on `resource.EventWebSocket` (domain → transport). | [V] `DeviceLivenessManager` imports |
| God classes | `FingerprintEngine` (472), `DeviceIdentityManager` (546), `TerminalWebSocket` (452), `BackupService` (541), `DevicePackageResource` (568), `VulnerabilityAssessmentService` (705), `DeviceDetail.tsx` (1884), `OsProfilesSettingsTab.tsx` (1437). | [V] sizes |

**Positives.** `PasswordService` (Argon2id m=65536, t=3, p=1), the worker contract (`contracts/pkg-worker-v1.openapi.yaml` + HMAC signing with replay window + `CredentialResolver` + `DeviceLockManager`), `AuthTicketService` (single-use, atomic `remove`), the `pkgmgmt` DTOs, and the discipline of never using `sh -c` all follow good patterns that the rest of the code should copy.

### 2.2 Extensibility

| Extension point | Current state | Verdict |
|:---|:---|:---|
| Fingerprint probes | `NetworkProbe` interface with priority and timeout, CDI-discovered (`Instance<NetworkProbe>`). | **Good.** New probes need no core changes. |
| Discovery modules | `DiscoveryModuleManager` with module IDs (`ICMP_SWEEPER_ID`, `ACTIVE_ARP_ID`). `DiscoveryScheduler` hard-codes which module maps to which job. | Partial. A new discovery protocol requires editing the scheduler. |
| Management protocols | SSH only, via two separate code paths: `TerminalWebSocket` (Apache SSHD) and the Go worker (`x/crypto/ssh`). Credential type `SSH_KEY` is not implemented in the terminal: it only prints "Trying password authentication fallback" and uses the key text as a password. | **Weak.** There is no `ManagementAdapter` abstraction, so SNMP, HTTP APIs or RDP would be new silos. |
| Vulnerability sources | `VulnerabilityProvider` interface (OSV + local DB). | Good. |
| OS profiles | Data-driven, validated (`ProfileValidator`). | Good. |
| Device types / enums | Java enums (`DeviceType`, `ManagementState`, …) with `valueOf(..)` scattered through resources. | Acceptable. Parsing is not centralised, so invalid input leads to 500 or silently ignored values. |
| Notification / event sinks | WebSocket only (`EventWebSocket` observes CDI events). No pluggable sinks (webhook, email, syslog). | Missing. A cheap win for a homelab (ntfy, Discord, MQTT). |

### 2.3 Concurrency & state management

| # | Finding | Evidence |
|:---|:---|:---|
| C1 | `FingerprintEngine` uses `ThreadPoolExecutor(20, queue 1000, DiscardPolicy)`, a `ScheduledThreadPool` and a `new Thread` poller. These break invariant #2. `DiscardPolicy` silently drops accepted sightings when the pool is saturated. The upstream `NetworkSightingQueue.offer` also drops silently when full. **There is no counter or log for either drop.** | [V] l.81–90; `NetworkSightingQueue` l.19–30 |
| C2 | More `new Thread` uses: `BackgroundScannerService`, `DiscoveryScheduler`, `PassivePacketListener`. Four probes hold `static Executors.newCachedThreadPool()` instances that are never shut down. | [V] grep |
| C3 | `BackgroundScannerService.scanDevice` sets `portScanState = SCAN_IN_PROGRESS`, then runs the scan with no `try/finally`. An exception, or a restart mid-scan, leaves the device stuck, because only `PENDING` devices are re-enqueued. V20 (`reset_offline_scan_state`) is evidence this has bitten before. | [V] l.112–158 |
| C4 | `enqueueDevice` does `contains` + `offer` non-atomically. `activeScans` is populated only after the DB transaction, so duplicate scans of one device are possible. | [V] l.61–65, 142 |
| C5 | `@Scheduled` jobs in `DiscoveryScheduler` (and probably others) use the default `concurrentExecution=PROCEED`. With a 30–60s interval, a slow ARP or ICMP sweep overlaps itself. | [V] l.65, 89 [?] actual overlap |
| C6 | Unbounded in-memory maps with no eviction seen: `lastDbUpdateTimes` (key = ip\|mac\|source), `lastScanTimes`, `DeviceLivenessManager.lastSeenMap` and `lastActiveCheckMap`. This is slow growth on a /24 but unbounded on noisy or spoofed networks. | [V] `FingerprintEngine` l.30, 52, 146, 231 |
| C7 | `flushAndClear()` polls with `Thread.sleep(10)` and then takes and releases a lock around an empty body. The "wait for in-progress processing" comment is not backed by code. It is test scaffolding in production. | [V] l.180–197 |
| C8 | Hand-rolled request-context activation in worker threads (`Arc.container().requestContext().activate()`) is repeated in several places. | [V] |
| C9 | Everything is single-instance: in-memory tickets, terminal sessions, EventWebSocket connection set, scan queues, debounce maps. This is fine for a homelab but should be stated as an explicit limit. Redis is configured (`quarkus.redis.hosts`) and in compose, but I found no use of it in the code I read [?]. If it is unused, remove it. |
| C10 | Event fan-out: `EventWebSocket` iterates connections and calls `sendTextAndAwait` for each, serially, from the event thread. One slow client blocks all broadcasts. The same event is handled by both `@Observes` and `@ObservesAsync` methods, so it can be sent twice. | [V] l.34–52 |
| C11 | `Terminal` sessions: `PipedInputStream/PipedOutputStream` with virtual threads (writer thread death → "Write end dead"). Output chunks are decoded with `new String(b, off, len, UTF_8)` per chunk, so multi-byte characters split across chunks are corrupted. No cap on session count. | [V] `TerminalWebSocket` l.308–344 |

**Scalability limits (honest view).** For a few hundred devices on one LAN, the design is adequate. The first walls are:
- list endpoints with `join fetch` of three collections and no pagination (`getAllDevices`, Cartesian product);
- unindexed lookups (plan 9.4);
- in-memory state;
- the single-threaded WebSocket broadcast;
- the telemetry removal, which leaves the "time-series" claim in the architecture doc unsupported. `V31` drops the telemetry table, yet README and rules still advertise TimescaleDB hypertables.

---

## 3. Code Quality, Maintainability & Best Practices

### 3.1 SOLID / DRY / KISS

- **SRP:** violated in the god classes listed in 2.1. `FingerprintEngine` does queueing, debouncing, subnet cleanup, probe orchestration, DNS resolution, persistence and event publishing.
- **OCP / DIP:** mostly absent outside probes and `pkgmgmt`. There are no interfaces for the clock (`Instant.now()` appears throughout), process execution (`ProcessBuilder` is called in 6 places), filesystem (`keys/` paths are string literals in `VaultEngine`, `KeyGeneratorService` and `BackupService`), or SSH (`SshClient.setUpDefaultClient()` in the resource). This is the main blocker for deterministic tests.
- **DRY:**
  - Error bodies are hand-written JSON strings (`"{\"error\":\"...\"}"`) in `LocalAuthResource` and `UserResource`, and `Map.of("error", ...)` elsewhere, with plain-text bodies in `DeviceResource`. There is no `ExceptionMapper` or common error schema.
  - The `ENABLE_ACTIVE_SCANNING` + module-enabled check is duplicated in two scheduler methods.
  - The "string → enum or 400" parsing is repeated.
  - Password-length and role validation are copied across three resources.
- **KISS / idioms:**
  - Public mutable fields everywhere (Panache style is acceptable for entities but not for request and response classes).
  - `CredentialResource` reads `Map<String,Object>` and casts `(String)`, `CredentialType.valueOf`, `Integer.parseInt`. Any malformed JSON type yields `ClassCastException`, `IllegalArgumentException` or `NumberFormatException`, which surface as 500s.
  - `-Xlint:all` is on but unchecked or deprecation warnings are not fatal.
  - Fully qualified names inline suggest AI-assisted edits without import cleanup, and spotless runs only `removeUnusedImports` (plan 8.2).
  - Two competing frameworks for transaction handling in one class (`@Transactional` and `QuarkusTransaction`).
- **Hard-coded configuration:** probe timeouts of 150–500 ms (`NetbiosProbe`, `HttpTitleProbe`, `TlsCertProbe`, `MdnsProbe`, `UpnpSsdpProbe`, `UpnpUsnProbe`), `TOP_PORTS`, the 20 ms port delay, the 5-minute scan throttle, the 10 s debounce, the 24 h JWT lifetime, the 60 s re-check delay in `PatchJobService`, the SNMP timeout of 1500 ms, the pool size of 20, queue size 1000, and a `0.75` default that exists in both properties and code. `gnm.listen.interface=eth0` and `gnm.subnet=192.168.1.0/24` are defaults that silently scan the wrong network on other setups.
- **Dead or misleading code:** `MockDataLoader` (no-op that logs success) [P], leftover `Jndi*` probes plus `quarkus.naming.enable-jndi=true`, `generate_probes.py`, `dhcp_backup.txt`, `jacoco*.log`, `gnm.log*` at the repo root, and `bin/` and `build/` directories.

### 3.2 Dependency health

| Item | Observation | Action |
|:---|:---|:---|
| Quarkus | `plugins { id("io.quarkus") version "3.38.0" }` vs BOM `3.38.1`. Mismatch. | Align. |
| `quarkus-oidc` + `quarkus-smallrye-jwt` + `quarkus-security-jpa` | Three auth stacks. `security-jpa` appears unused (login is custom) [?]. | Remove unused. |
| `mavenLocal()` in `repositories` | Non-reproducible builds and a supply-chain smell. | Remove. |
| `pcap4j 1.8.2` | Last release is 2019. Native libpcap dependency. | Isolate behind an interface and track upstream. |
| `bcprov-jdk18on 1.78.1` | Used only for Argon2. Heavy (about 8 MB) but acceptable. | Fine; keep patched. |
| `sshd-core 2.13.1`, `snmp4j 3.7.7` | Reasonable. | Add Dependabot. |
| `testcontainers 1.20.1` | Old (2.x is current). | Update. |
| `timescale/timescaledb:latest-pg16`, `redis:7-alpine`, `ubuntu:latest` | Floating tags (plan 6.3). | Pin by digest. |
| Frontend | `xterm` and `xterm-addon-*` (deprecated names, replaced by `@xterm/*`); `reactflow` v11 (now `@xyflow/react`); `recharts` 2.x; `dagre` unmaintained. No Vitest, no Prettier. | Schedule upgrades. |
| Secrets in tree | `gnm-app/src/main/resources/privateKey.pem` is **tracked in git** and gets packaged into the jar. The runtime key is `keys/privateKey.pem`, generated by `KeyGeneratorService`, so the committed key looks unused but is still a leaked private key. Treat it as compromised. `.env.example` is tracked (fine if it holds only placeholders). | Remove from tree and history; confirm nothing trusts it. |
| CI | No dependency scanning, secret scanning, container scanning or CodeQL (plan 7.4). No Dependabot. | Add. |

---

## 4. Resilience, Error Handling & Input Validation

### 4.1 Fault tolerance

| Area | Finding | Evidence |
|:---|:---|:---|
| Timeouts | Present on `HttpClient` (OSV, vuln DB, worker), probes, SSH verify. Absent on: `ping` (`p.waitFor()` without timeout in `discoverDevice`), `pg_dump`/`psql` (`readAllBytes` + `waitFor` with no timeout), `PatchJobResource` poll loops. | [V] |
| Retries / backoff | **None** in the Java core. `WorkerContractDtos` carries `retryableExitCodes`/`backoffSeconds`, but only the worker-side patcher uses them. OSV and local-vuln sync have timeouts and no retry, no jitter, no rate limiting, and no stale-while-error. | [V] grep |
| Circuit breaking | None. `quarkus-smallrye-fault-tolerance` is not a dependency. A dead `pkg-worker` is retried at full rate by every scheduled job and request. | [V] |
| Cancellation | Virtual threads are started detached (`Thread.startVirtualThread`) with no `StructuredTaskScope`, so no parent cancellation or shutdown awareness. The invariants require `StructuredTaskScope`, but it is not used anywhere. | [V] |
| Partial failure | `scanDevice` leaves stuck state (C3). `discoverDevice` returns 202 "Discovery initiated" and any failure is only visible at DEBUG level. Startup subnet cleanup runs in one transaction with a `catch (Exception)` that logs and continues. | [V] |
| Silent failure | Backup: if `pg_dump` is missing (`IOException`), the code writes `-- pg_dump not available` and **returns a "successful" encrypted backup**. Restore: if `psql` is missing it only logs a warning and then logs "Backup restored successfully", then exits. `-a` data-only dump is restored with plain `psql -f` (no `--single-transaction`, no `ON_ERROR_STOP=1`) into a non-empty database. | [V] `BackupService` l.367–407 |
| Restore safety | Overwrites `keys/` (JWT keys **and** the vault master key) before the DB step. If the DB step then fails, the system is left with new keys and old data, and **every stored credential is undecryptable**. No pre-restore snapshot, no integrity check, `System.exit(0)` relies on an external restart policy. | [V] l.325–355 |
| Startup data loss | `FingerprintEngine.start` deletes devices whose IPs are all outside `gnm.subnet`. Changing or mistyping the subnet, or reading the default `192.168.1.0/24` on another network, silently deletes devices, credentials, history and services (cascade). | [V] l.93–108 |
| Read-with-write | `GET /api/threats` mutates rows (links threats to devices and **auto-resolves "Rogue Device" threats while reading**). A dashboard refresh changes security state. | [V] `ThreatResource` l.30–61 |
| Idempotency | `deleteCredential` and `deleteService` return 204 even when the target does not exist. `addDeviceManually` creates duplicates for the same IP with no uniqueness check. | [V] |
| Graceful degradation | Vault sealed → credential endpoints return 403 (good). Worker down → unclear UX [?]. DB down → no readiness signal and no UI banner. | |

### 4.2 Defensive programming and input validation

| Endpoint / path | Problem | Impact |
|:---|:---|:---|
| `POST /api/devices/discover` | `ipAddress` is unvalidated and passed to `ping` as the last argument and to `Socket.connect`. A value starting with `-` becomes a `ping` option (argument injection; no shell, so the impact is limited to ping flags). Any host, not just the configured subnet, gets ICMP and TCP probes on 22, 80, 443, 137 and 445. `payload == null` → NPE → 500. | The server becomes an internal port prober for any authenticated user (SSRF-style). |
| `POST /api/devices/manual`, `PUT /api/devices/{id}` | No validation of IP, MAC, name length, `osFamily`, `locationNote`. Invalid `deviceType` is silently ignored on update and silently set to `UNKNOWN` on create. | Corrupt inventory; stored XSS vector if the UI ever renders HTML. |
| `PUT /api/settings/{key}` | Any key, any value, no schema, no DTO. Creates arbitrary keys. Unvalidated `gnm.subnet`-like settings feed straight into scanning. | Config corruption. See P0-2. |
| `Credential*` | `Map<String,Object>` payloads, unchecked casts, `valueOf` and `parseInt` exceptions → 500. No length limits on label, username or secret. Port range not checked (0–65535). Secret held as `String` (violates invariant #10). | 500s, memory residue of secrets. |
| `UserResource` | Username is not normalised (case, whitespace, length, character set). Password policy is just `length >= 8` (no max, which is a hash-DoS vector for Argon2). `updateUser` NPE if body is null. An admin can disable or demote themselves, and the "last admin" guard exists only on delete. No `tokenVersion`, so disabling a user does not revoke 24 h JWTs. | Lock-out and stale access. |
| `Login` | No throttling or lockout. User-not-found returns fast and wrong-password runs Argon2 (timing enumeration). Token has no `jti` or `aud` and a fixed 24 h life. | Brute force, enumeration. |
| `change-password` | The JWT payload is base64-decoded **without signature verification**. The attacker needs the current password, but the endpoint is unauthenticated, unthrottled and becomes a password-guessing oracle against any username. | See P0-3. |
| `BackupResource` | Password in the **query string** for download (ends up in access logs and browser history). Restore has no size limit and no content validation. `unzip` — I did not see zip-slip protection in the portion I read [?] (see P1-8). Error responses return `e.getMessage()`. | Secret leakage, resource exhaustion. |
| `TerminalWebSocket` | `sessionId` attach checks only `deviceId`, not the owner or the credential. The error path sends `"SSH Error: " + e.getMessage()` to the client. No cap on input size. | Cross-user session hijack, information leak. |
| `application.properties` | CORS allows `http://localhost:*` origins in all profiles. Default `admin/admin`, `gnmpassword`, and the pkg-worker secret `dev-only-local-pkg-worker-secret-32b!` are in the committed config and as fallbacks in `docker-compose.prod.yml`. Nothing fails fast when defaults are used in `prod`. | Default-credential deployments. |

---

## 5. Observability, Network Visibility & Auditability

### 5.1 Network state visibility

**Exists:**
- `PhysicalDevice.status`
- `device_status_history` (V22: status, IP, timestamp; indexed)
- fingerprint vectors and a correlation-event table (V17)
- `threat_event` with notes
- a diagnostics endpoint (JVM memory, GC, thread counts, queue stats)
- scan progress
- topology links

**Gaps:**

| Gap | Detail |
|:---|:---|
| No health or readiness | There is no `quarkus-smallrye-health`. `/api/health` is whitelisted but unimplemented. The Dockerfile has no `HEALTHCHECK`. Nobody can tell whether pcap capture, the DB, Redis or the worker is up. |
| No *system* status model | Failure of passive capture (no `NET_RAW`, wrong interface) is only a log line. The UI cannot show "Passive listener: DOWN since …". Same for the worker and the OSV sync. |
| No dropped-work accounting | C1/C2 drops are invisible. |
| No uptime/availability analytics | History is a row per change. There is no derived "uptime %", flap detection or MTBF. |
| No retention | `device_status_history`, `patch_job_log`, sightings and correlation events have no retention policy. They grow forever. |
| No per-operation diagnostics | When a sweep, scan, probe or update fails, the reason is not stored. `discoverDevice` logs at DEBUG. The UI cannot show "last scan failed because …". |
| Time-series removed | Telemetry was removed (V31), which was a reasonable simplification. Docs and rules still describe TimescaleDB hypertables. |

### 5.2 Action audit trail

Only `patch_job` records the *who* (`triggered_by`), the target device, parameters (`requested_packages`), status, error code and summary, and per-line logs. That is the pattern to generalise. Everything else lacks any record of who did what:

| Action | Actor recorded? | Before/after? | Result recorded? |
|:---|:---:|:---:|:---:|
| Login success/failure, password change, lockout | No | n/a | No |
| User create/update/delete/reset-password/role change | No | No | No |
| Settings change (including OIDC and scan config) | No | No | No |
| Credential create/update/**reveal**/delete | No | No | No |
| Vault init/unseal/lock (and the failed attempts) | No | n/a | No |
| Terminal session open/close/command stream | No (only IP and device in logs) | n/a | Partial (logs) |
| Device edit/state/labels/delete/trust-ssh-key | No | No | No |
| Threat resolve/unresolve/note, bulk "resolve all" | No | No | No |
| Backup export / **restore** | No | n/a | Logs only |
| Manual discover/scan/toggle discovery module | No | n/a | No |
| Patch/update jobs | **Yes** | partial | **Yes** |

Required: an append-only `audit_event` table (`id, at, actor, actor_roles, source_ip, request_id, action, target_type, target_id, outcome, error_code, details JSONB (redacted before/after)`), written from a single `AuditService` through a CDI interceptor or JAX-RS filter, with an API and UI to browse it. Secrets must be redacted by construction (allow-list serialisation).

### 5.3 Telemetry

- **Logging:** plain text to console and `../gnm.log`. No JSON format, no MDC (`requestId`, `actor`, `deviceId`). String-concatenated log messages are common (`LOG.info("..." + x)`). **Positive:** no direct secret logging was found by the grep I ran. There is no automated guard to keep it that way.
- **Metrics:** none (no Micrometer or Prometheus). Candidate series: sighting queue depth and drops, probe duration and failures per probe, scan duration, devices online/offline, worker call latency and errors, vault sealed gauge, login failures, WS connections, scheduler run duration and overlaps.
- **Tracing:** none. OpenTelemetry would be low value for a monolith beyond the worker hop, but the worker contract should carry a correlation ID header.
- **Frontend:** no error reporting and no error boundary (plan 10.1).

---

## 6. Testing & Verification Gaps

### 6.1 Current state

- **Backend:** 70 test classes. Resource tests, discovery, fingerprint, `pkgmgmt` (strongest), vault, backup and ticket tests all exist. E2E uses Testcontainers (`AbstractE2ETest`, tag `e2e`, excluded by default). Jacoco is present, with SonarCloud badges in the README.
- **Quality gate is disabled:** `gnm-app/build.gradle.kts:77` has `ignoreFailures = true`, and CI has `continue-on-error: true` on tests. **Red tests cannot block anything.**
- **Frontend:** 3 Playwright specs (device status, manual operations, package management). No unit/component tests (no Vitest/RTL), no a11y checks.
- **Go worker:** 13 test files (auth HMAC, ssh client with a test SSH server, parsers, handlers). This is the best-tested component.
- **Test harness smell:** production code branches on `LaunchMode.TEST` (13 places), so tests exercise behaviour that production does not run.

### 6.2 Specific gaps

| Gap | Why it matters |
|:---|:---|
| **No authorization matrix test.** Resource tests use `@TestSecurity(roles="gnm-admin")`. `gnm-viewer`/`gnm-operator` appear only in 8 files, and none for `User`, `Credential`, `Settings`, `Vault`, `Scanner`, `Discovery`. | The P0-1 hole is exactly what such a test would have caught. |
| No negative test for unauthenticated WebSocket access (`/ws/terminal`, `/ws/events`) or the public paths list. | P0-3. |
| No test for `FingerprintEngine` startup cleanup safety (subnet change). | P0-6. |
| Backup: no test that a missing `pg_dump`/`psql` fails loudly; no test for a restore that fails midway (keys rolled back?); no zip-slip test; no oversized upload test. | P0-7. |
| `BackgroundScannerService`: no test that an exception in `scanPorts` restores state; none for duplicate enqueue. | C3/C4. |
| Scheduler overlap, queue overflow and drop accounting. | C1/C5. |
| Vault: no test of zeroization, concurrent init/unseal, file permissions, corrupted vault file, or wrong-password throttling. | Invariants #9–#11. |
| `Credential`/`User` input fuzzing (wrong JSON types, huge strings, null body). | 500s. |
| Property-based tests for `SubnetFilter`, `SimilarityEngine`, `PackageVersionComparator`, `CvssCalculator` (plan 8.5). | Pure logic, cheap to harden. |
| Contract tests: the OpenAPI spec for the worker is not enforced on the Java side against a generated stub (partly in `PkgWorkerContractTest`). The frontend has no typed client (plan 12.2). | Silent contract drift. |
| Clock-dependent logic (`Instant.now()`) is untestable without `Thread.sleep`. | Flaky tests, weak edge cases. |

### 6.3 Untestable paths (missing seams)

`ProcessBuilder` calls (ping, arping, ip route, pg_dump, psql), `SshClient` creation in the resource, the `keys/` directory (static relative paths), `System.exit`, `Instant.now()`, `new Thread`, static executors in probes, and `LaunchMode.TEST` branches. Each needs an interface (`ProcessRunner`, `SshConnector`, `KeyStore`/`VaultStorage`, `Clock`, `ApplicationRestarter`) injected through CDI.

---

## 7. Prioritised Remediation Roadmap

**Rubric:**
- **P0:** exploitable security holes, data destruction or silent data loss, major blockers to safe testing.
- **P1:** refactors needed for testability, resilience patterns, audit logging.
- **P2:** scalability, observability polish, cleanups.

Every item is delivered with the Phase-2 TDD cycle (failing test first, then minimal code, then refactor). The plan's own rule of one step per change set also applies: do not mix a refactor with a security fix.

> **Sequencing rule:** do **P0-0 (turn the quality gate on) first**, so every later test can fail the build.

### P0 — Critical

#### P0-0 Enforce the test gate
- **Files:** `gnm-app/build.gradle.kts` (l.77), `.github/workflows/build-and-push.yml`.
- **Problem:** `ignoreFailures = true` and `continue-on-error: true`. A green build proves nothing.
- **Solution:** Run the suite once and record the baseline. Tag known-broken tests `@Disabled("issue #…")`. Set `ignoreFailures=false`. Remove `continue-on-error` from the test step (keep it only for Sonar). Fix the `3.38.0` vs `3.38.1` Quarkus mismatch and remove `mavenLocal()`.
- **Acceptance:** A deliberately failing test fails `./gradlew :gnm-app:test` and the CI job. `@Disabled` tests are listed with a reason.

#### P0-1 Authorization on every resource
- **Files:** `resource/{UserResource,CredentialResource,SettingsResource,ScannerResource,DiscoveryResource,VersionResource,LocalAuthResource}`, new `auth/Permissions.java`, new `AuthorizationMatrixTest`. Also fix the `DeviceResource` class-level `gnm-admin` so it matches the plan's matrix (operators can mutate, admins only for delete), or consciously document that it does not.
- **Problem:** `/api/*` only requires authentication. Viewers can create admins, reveal secrets, change settings, trigger scans.
- **Solution:** Add explicit `@RolesAllowed` per class or method according to the matrix in `plans/hardening-plan.md` Stage 2. Default-deny at the HTTP layer too (`quarkus.http.auth.permission.api` stays `authenticated` and role checks sit on the methods). Add an ArchUnit rule: every public resource class or method carries an explicit security annotation, and `@PermitAll` is allow-listed.
- **Acceptance:** A parameterised test iterates every JAX-RS endpoint × {anonymous, viewer, operator, admin} against the expected matrix. Viewer gets 403 on all mutations and on `/credentials/*`, `/users/*`, `/settings` (except `/public/oidc`). The test fails if a new endpoint lacks an entry.

#### P0-2 Close the OIDC-issuer takeover
- **Files:** `auth/DynamicOidcTenantResolver.java`, `resource/SettingsResource.java`, new `SettingsService` + `UpdateSettingRequest` DTO.
- **Problem:** An unvalidated, DB-controlled issuer URL is trusted on every request, and the setting can be written by a non-admin. The resolver also runs a DB transaction on every HTTP request.
- **Solution:**
  - `PUT /settings/{key}` becomes admin-only, with an allow-list of keys and per-key validators.
  - For `oidc.authority.url`, require `https`, resolve the host and reject loopback, link-local and private ranges unless an explicit `gnm.oidc.allow-private-issuer` flag is set (homelab IdPs such as Authentik are often on a private IP, so make this opt-in and visible).
  - Cache the OIDC config in memory, invalidated by `SettingChangedEvent`.
  - Require a non-empty audience check.
- **Acceptance:** Tests show: viewer PUT → 403; malformed or loopback issuer → 400; a token from a mock issuer is rejected unless the admin configured it; the resolver performs no DB access per request (query-count assertion).

#### P0-3 Authenticate the public surfaces
- **Files:** `application.properties` (l.38), `resource/{VaultResource,TerminalWebSocket,EventWebSocket,LocalAuthResource}`, new `auth/LoginThrottle`, frontend `Terminal.tsx`, `Layout.tsx`, `auth-context.tsx`.
- **Problem:** `/api/vault/*`, `/ws/terminal/*`, `/ws/events` and `/api/auth/change-password` are unauthenticated. Vault password can come from server config as a fallback. There is no throttling. `extractUsernameFromToken` does not verify the signature.
- **Solution:**
  - Vault: `@RolesAllowed("gnm-admin")`, drop the `gnm.vault.password` fallback, add attempt throttling (3 per 5 min), return identical errors.
  - WebSockets: ticket handshake via the existing `AuthTicketService` (`ws-terminal` bound to deviceId, `ws-events`). Close before any DB or vault access when the ticket is missing or invalid. Bind a terminal session to the ticket's username so that `sessionId` attach is owner-only.
  - `change-password`: authenticated, using the injected `JsonWebToken`/`SecurityIdentity`. Delete the manual decoder.
  - `LoginThrottle` per user and per IP, with a constant-time dummy Argon2 verify for unknown users. Add `jti`, `aud`, configurable TTL and `tokenVersion` (revocation on password change, disable or role change).
  - Remove all public paths except `/api/auth/login`, `/api/version`, `/api/health` (liveness only), `/api/settings/public/oidc`.
- **Acceptance:** Anonymous calls to every removed path return 401 (HTTP) or an immediate close (WS) with no DB writes (`NetworkService` not created). The 6th failed login returns 429. A token with a tampered payload cannot change a password. Timing for unknown vs wrong-password users is within the same order of magnitude. A second user cannot attach to another user's terminal session.

#### P0-4 Mass assignment and entity leakage
- **Files:** `DeviceResource` (`addService`, `updateService`, `getAllDevices`, others), `SettingsResource`, `ThreatResource`, `NetworkService`, new request/response DTOs.
- **Problem:** Entities are accepted as request bodies. `sshHostKeyTrusted` can be set on create, which defeats TOFU (invariant #8). Plan items 3.1–3.5 are open.
- **Solution:** Introduce `ServiceCreateRequest`/`ServiceUpdateRequest` that exclude `sshHostKey*`, `credential` becomes a `credentialId`. Response DTOs for devices, services, threats and settings. Typed request classes with Bean Validation for the other `Map<String,String>` bodies.
- **Acceptance:** A regression test that POST and PUT with `sshHostKeyTrusted:true` leave it `false`. A reflection or ArchUnit test: no `@Path` method parameter or return type is a `@Entity`. JSON snapshot tests for DTOs show no `encryptedPayload`, no keys.

#### P0-5 Secrets, defaults and the committed private key
- **Files:** `gnm-app/src/main/resources/privateKey.pem`, `application.properties` (l.8–9, 54, 74), `docker-compose*.yml`, `UserBootstrap`, `Dockerfile`.
- **Problem:** A private key is tracked in git and packaged in the jar. Default `admin/admin`, DB password, and the worker secret exist as fallbacks. The prod image runs as root with `/app/keys` mode 777.
- **Solution:**
  - Delete the PEM and purge it from history. Treat it as compromised and rotate if anything ever trusted it.
  - In the `prod` profile, refuse to start when any default secret is in use (a `StartupValidator` that returns a structured, secret-free error).
  - Generate a random one-time admin password at first boot and print it once, or require it from an env var. Remove `admin/admin`.
  - Dockerfile: non-root user, `chmod 700` on keys, `HEALTHCHECK`.
  - Compose: no published DB/Redis ports in prod, pin images by digest.
- **Acceptance:** A prod-profile startup test fails with a clear message when defaults are present. `git ls-files | grep -E '\.pem$'` is empty. The container runs as UID ≠ 0 (checked in CI with `docker run … id -u`).

#### P0-6 Never delete inventory implicitly
- **Files:** `fingerprint/FingerprintEngine.java` (start, l.93–108), `SubnetFilter`, settings.
- **Problem:** The startup "cleanup" hard-deletes devices outside `gnm.subnet`, with cascades to credentials.
- **Solution:** Remove the automatic delete. Replace it with an **opt-in, dry-run-first** admin action: list the candidates (`GET /api/devices/out-of-scope`), require explicit confirmation and an audit entry (P1-1). Optionally soft-mark devices `OUT_OF_SCOPE` and hide them. Validate `gnm.subnet` at startup (parse errors fail fast).
- **Acceptance:** Test: start the engine with a device outside the subnet and assert that nothing is deleted and a warning with the count is logged. Test that the dry-run list matches expectation and that deletion needs an explicit call.

#### P0-7 Make backup/restore safe and honest
- **Files:** `service/BackupService.java`, `resource/BackupResource.java`, `BackupSettingsTab.tsx`; extract `ProcessRunner`, `ApplicationRestarter`, `VaultStorage`.
- **Problem:** Silent dummy dumps, missing-tool = success, no `ON_ERROR_STOP`/transaction, keys replaced before the DB step, password in the query string, no limits, `System.exit(0)`, no pre-restore snapshot.
- **Solution:**
  - Missing `pg_dump`/`psql` or a non-zero exit code throws a typed exception → 5xx with a stable error code. No dummy output.
  - Restore sequence: validate decrypt (GCM tag and a manifest with version and checksums) → stage everything in a temp dir with safe unzip (zip-slip and size/ratio limits) → take an automatic pre-restore snapshot → run `psql --single-transaction -v ON_ERROR_STOP=1` → only then swap keys, atomically (write temp + `ATOMIC_MOVE`) → trigger restart via `ApplicationRestarter` (Quarkus shutdown event, not `System.exit`). On any failure, roll back keys and DB state.
  - Password in a POST body and as `char[]`. Add upload and timeout limits. Use a `PGPASSFILE`, not `PGPASSWORD`. Never return `e.getMessage()` to clients.
  - Backups should embed a "schema/Flyway version" and refuse an incompatible restore.
- **Acceptance:** Tests with a fake `ProcessRunner`: missing tool → failure and no file; psql error → keys untouched and DB unchanged; wrong password → no side effects; zip-slip archive rejected; a round-trip restore of a real dump (Testcontainers) preserves credentials decryptable with the restored vault key.

#### P0-8 Worker transport security (Option 2: auto self-signed TLS 1.3 + secret-signed pinning) and HTTPS on LAN
- **Files:** `pkgmgmt/client/PkgWorkerClient.java`, `pkgmgmt/client/PkgWorkerHmacSigner.java`, `gnm-pkg-worker/cmd/worker/main.go`, `gnm-pkg-worker/internal/auth/hmac.go`, `gnm-pkg-worker/internal/httpapi/server.go`, `application.properties`, `docker-compose*.yml`, `Dockerfile`, cert provisioning.
- **Problem:** Verified in `PkgWorkerClient.java` (l.83–114), `PkgWorkerHmacSigner.java`, `hmac.go` (l.55–107), and `main.go` (l.36–41): core ↔ worker communicates over **plain HTTP** with **one-way HMAC** (`gnm-pkg-worker` authenticates `gnm-app`, but `gnm-app` does not verify the worker's identity). Decrypted SSH passwords/keys are sent over HTTP in `AuthConfig`. Also, `hmac.go` validates only a ±30s timestamp window with no single-use nonce (replayable within 30s), and `PkgWorkerClient.java:87` embeds the hardcoded fallback secret `"dev-only-local-pkg-worker-secret-32b!"`. Browser ↔ `gnm-app` is also plain HTTP.
- **Solution (Zero-CA, Docker & k8s compatible):**
  - **1. Core ↔ Worker Auto TLS 1.3 + Secret-Signed Cert Verification:** `gnm-pkg-worker` auto-generates an ephemeral/persisted self-signed TLS 1.3 certificate on startup (no manual CA required; works across k8s pods/replicas). Before sending any credential-bearing request, `PkgWorkerClient` challenges `GET /v1/health` with `X-GNM-Challenge`, inspects the exact peer leaf certificate from the TLS `SSLSession`, and verifies `X-GNM-Cert-Proof = HMAC-SHA256(secret, cert_sha256_fp + "\n" + challenge)` (plus supports standard CA-trusted TLS via config for future k8s `cert-manager`/Ingress).
  - **2. Anti-replay HMAC (`X-GNM-Nonce`):** keep HMAC-SHA256 signing, remove the hardcoded fallback secret, and add a per-request `X-GNM-Nonce` tracked in a bounded 30s replay cache in Go `hmac.go`.
  - **3. Core ↔ Browser HTTPS:** enable Quarkus HTTPS on LAN (auto-generated self-signed cert in `keys/` if none supplied, or user-provided cert), plus `X-Forwarded-*` reverse-proxy/Ingress support.
- **Acceptance:** A plain HTTP worker, or a TLS worker failing `X-GNM-Cert-Proof`, is rejected by `PkgWorkerClient` before sending any request body (no credentials leave `gnm-app`). Replaying a valid signed request with the same `X-GNM-Nonce` within 30s returns `401`. Browser traffic supports HTTPS + proxy headers.

### P1 — High

#### P1-1 Audit trail
- **Files:** new `audit/{AuditEvent,AuditService,Audited,AuditInterceptor}`, Flyway `V32__audit_event.sql`, new `AuditResource` (admin, paged, filterable), a frontend "Audit log" page.
- **Problem:** See 5.2. No who/what/when for almost all actions.
- **Solution:** Append-only table with the schema in 5.2. A `@Audited(action=…, target=…)` CDI interceptor for services, and a JAX-RS filter that captures actor, IP, request ID, outcome. Before/after diff through allow-listed DTO snapshots (never entities, never secrets). Include login events, vault events, credential reveal, terminal open/close, restore, settings and user changes. Retention setting, plus export.
- **Acceptance:** For each action in the table in 5.2, a test asserts exactly one audit row with correct actor, target, outcome (success, denied, error) and that no secret value appears in `details`. Direct SQL `UPDATE` or `DELETE` on the table is blocked by a DB rule or trigger.

#### P1-2 Seams for deterministic tests
- **Files:** new ports `ProcessRunner`, `SshConnector`, `Clock` (use `java.time.Clock` bean), `VaultStorage`, `ApplicationRestarter`; refactor callers (`IcmpSweeper`, `ArpScanner`, `DeviceResource.discoverDevice`, `BackupService`, `TerminalWebSocket`, `VaultEngine`, `KeyGeneratorService`, probes).
- **Problem:** See 6.3. Thirteen `LaunchMode.TEST` branches.
- **Solution:** Extract the interfaces, provide production adapters, and replace `LaunchMode.TEST` branches with CDI `@Alternative` test beans or config properties (`gnm.discovery.enabled`, `gnm.ssh.host-override`).
- **Acceptance:** `grep -r "LaunchMode.TEST" gnm-app/src/main` returns nothing. `ArchUnit` forbids `ProcessBuilder`, `Instant.now()`, `System.exit` outside adapters.

#### P1-3 Vault hardening
- **Files:** `VaultEngine`, `VaultResource`, new `VaultAuditLog` use (P1-1).
- **Problem:** `String` passcode; `kekBytes`/`masterKeyBytes` not zeroed; no synchronisation on init/unseal/lock (a race on first init can overwrite the vault file); non-atomic write; no file permissions; no auto-lock; stored `SecretKey` lifetime is unbounded; `unsealVault` accepts any file length.
- **Solution:** `char[]`/`byte[]` APIs with `Arrays.fill`/`Destroyable`. `ReentrantLock` around state transitions. Write to a temp file with `0600` permissions and `ATOMIC_MOVE`; keys dir `0700`. Auto-lock after N idle minutes (`gnm.vault.auto-lock-minutes`) and on `ShutdownEvent`. Validate the file format with a version byte. Keep Argon2 at or above `m=65536,t=3,p=1` (currently p=4, which is acceptable).
- **Acceptance:** Tests: after `lockVault()` any `encrypt`/`decrypt` throws and the key bytes captured via a test hook are zeroed; concurrent `initializeVault` calls produce exactly one success; the file has `0600`; a truncated or corrupted file yields a clean error and no partial state; the auto-lock timer fires with an injected `Clock`.

#### P1-4 Resilience framework for outbound calls
- **Files:** `PkgWorkerClient`, `OsvApiVulnerabilityProvider`, `LocalVulnerabilityDatabaseService`, `VulnerabilitySyncService`, `PatchJobService`; add `quarkus-smallrye-fault-tolerance` (needs a plan entry, invariant #15).
- **Problem:** No retry/backoff/circuit breaker; a dead worker or OSV outage causes repeated full-timeout failures.
- **Solution:** Retry with exponential backoff + jitter on idempotent calls only (never on `HOST_KEY_MISMATCH`, never on non-idempotent patch execution). Circuit breaker around the worker and around OSV. Bulkhead for concurrent worker calls. Surface breaker state in health and the UI.
- **Acceptance:** Tests with a fake server: 2 transient failures then success → 1 logical success; 5 consecutive failures → breaker opens, subsequent calls fail fast; half-open recovery; non-idempotent calls are not retried.

#### P1-5 Health, readiness and metrics
- **Files:** `build.gradle.kts` (add `quarkus-smallrye-health`, `quarkus-micrometer-registry-prometheus`), new `health/*Check`, metrics in `FingerprintEngine`, `NetworkSightingQueue`, scanners, `PkgWorkerClient`, `VaultEngine`; Dockerfile `HEALTHCHECK`; compose healthchecks.
- **Problem:** No liveness/readiness; no metrics; `/api/health` whitelisted but nonexistent.
- **Solution:** Liveness; readiness checks for DB/Flyway, vault (informational), worker, passive listener, scheduler lag. Counters: `sightings_offered/dropped`, `fingerprint_pool_rejected`, `probe_duration{probe}`, `scan_failed`, `worker_calls{outcome}`. Expose `/q/health` and `/q/metrics` on the management interface, authenticated or on a separate port.
- **Acceptance:** Readiness flips to DOWN when the DB is down (Testcontainers) and when the worker is unreachable. A test overfills the queue and asserts the drop counter. Metrics endpoint is not publicly reachable without credentials.

#### P1-6 Structured logs and correlation
- **Files:** `application.properties` (`quarkus-logging-json`), a `RequestIdFilter`, MDC (`requestId`, `actor`, `deviceId`, `jobId`), a log-redaction test.
- **Problem:** Plain text, string concatenation, no correlation. No guard against secret logging.
- **Solution:** JSON logs in prod, MDC set by the filter and propagated to virtual threads, parameterised log calls, and an `X-Request-Id` header (also passed to the worker). A test that boots the app, performs login, vault unseal, credential create/reveal and terminal open, then greps the captured log for the known secrets.
- **Acceptance:** Every request log line carries `requestId`. The leak test fails if any seeded secret appears in output.

#### P1-7 Concurrency hygiene (invariant #2)
- **Files:** `FingerprintEngine`, `BackgroundScannerService`, `DiscoveryScheduler`, `PassivePacketListener`, `*Probe` (static pools), `DeviceLivenessManager`, `IcmpSweeper`.
- **Problem:** `new Thread`, `ThreadPoolExecutor` with `DiscardPolicy`, cached pools, `scanDevice` stuck state, overlapping schedulers, unbounded maps, hand-rolled context activation.
- **Solution:** Virtual-thread executor plus a `Semaphore` for back-pressure with an explicit reject policy that **counts and logs** drops. `StructuredTaskScope` for per-device probe fan-out with deadlines. `try/finally` that resets `portScanState`, plus a startup reconciliation of stale `SCAN_IN_PROGRESS`. `@Scheduled(concurrentExecution = SKIP)`. Replace the hand-rolled maps with a bounded cache (Caffeine or a small LRU with TTL). Drop the static pools (use the shared virtual executor).
- **Acceptance:** `grep` for the forbidden constructs returns nothing in `src/main`. Tests: scan failure → state `PENDING`/`FAILED` with a reason; overload test shows the drop counter and no unbounded growth; a slow scheduler tick does not overlap.

#### P1-8 Input validation layer
- **Files:** all request bodies; new `validation/` package; `ExceptionMapper`s (`ConstraintViolation`, `JsonProcessing`, `IllegalArgument` → RFC 7807 `application/problem+json`).
- **Problem:** `Map<String,Object>` payloads, inconsistent error shapes, unvalidated IP/MAC/enum/length, hash-DoS on long passwords.
- **Solution:** Typed request records with Bean Validation (`quarkus-hibernate-validator`; plan entry needed). Central validators for IP (and in-scope IP), MAC, hostnames, enums (400 with the allowed values). A max password length of 128 bytes. A global exception mapper hides stack traces and `e.getMessage()` of internal exceptions. Fix `discover` to reject non-IP strings and out-of-subnet targets, and run `ping` with `--` and a timeout. Add safe unzip in restore.
- **Acceptance:** Fuzz/table tests on each endpoint (wrong types, null, huge, unicode, `-f`, `../`) return 4xx with the problem schema, never 500, and never echo secrets.

#### P1-9 Make reads read-only
- **Files:** `ThreatResource.getThreats`, `DeviceResource.getAllDevices`.
- **Problem:** `GET /api/threats` mutates and auto-resolves threats. `getAllDevices` is `@Transactional` with a triple `join fetch` plus manual initialisation.
- **Solution:** Move the "link threat to device / auto-resolve rogue" logic to the write path (`FingerprintEngine` merge or a domain event), with an audit entry. GETs become `@Transactional(SUPPORTS)` read-only DTO projections with pagination (`?page&size`, max 200).
- **Acceptance:** A test asserts `GET /api/threats` twice does not change row `updated`/`resolved` state. Devices list query count is constant for N devices.

#### P1-10 Frontend auth and robustness
- **Files:** `lib/auth/auth-context.tsx` (5 `document.cookie` writes), `BackupSettingsTab.tsx`, `Terminal.tsx` (OSC 52), `App.tsx` (error boundary), `eslint.config.js`.
- **Problem:** The JS-set `jwt` cookie and `localStorage` token (XSS exposure, and the backend still accepts `smallrye.jwt.token.cookie=jwt`), no error boundary, `no-explicit-any` is only a warning, no unit tests.
- **Solution:** Remove the cookie path and `smallrye.jwt.token.cookie`; keep the token in memory and `sessionStorage`; add CSP, `X-Content-Type-Options`, `Referrer-Policy`, `frame-ancestors 'none'`; disable OSC 52 in xterm; add route-level error boundaries; Vitest + RTL for the auth context and the terminal ticket flow; `no-explicit-any: error`. Break `DeviceDetail.tsx` (1884 lines) into tab modules.
- **Acceptance:** No `jwt` cookie in the browser. The Playwright suite passes, plus a new test where a viewer sees no mutation controls and the API rejects forced calls.

### P2 — Medium

| ID | Item | Files | Solution | Acceptance |
|:---|:---|:---|:---|:---|
| P2-1 | Pagination and indexes | `DeviceResource`, new `V33__indexes.sql` | Plan 9.1/9.2/9.4: indexes on `credential(physical_device_id)`, `network_identity(mac_address)`, `threat_event(resolved, detected_at)`, `network_service(physical_device_id)`. | `EXPLAIN` shows index use in a Testcontainers test. List is paginated. |
| P2-2 | Data retention | `device_status_history`, `patch_job_log`, sightings, correlation events | Configurable retention plus scheduled purge (batched deletes). | Test with an injected clock purges only rows older than the retention. |
| P2-3 | Pluggable notifications | new `notify/NotificationSink` (webhook, ntfy, MQTT) | Strategy/adapter driven by CDI events (`ThreatEvent`, `DeviceEvent`). Rate-limited, with retries (P1-4). | Contract tests with fake sinks; a failing sink never blocks discovery. |
| P2-4 | Management adapter abstraction | `TerminalWebSocket`, `pkgmgmt` | `ManagementAdapter` (SSH now; room for SNMP, HTTP). Real `SSH_KEY` auth (currently falls back to password) using the same adapter for terminal and worker. | Terminal connects with an Ed25519 key against a test SSH server. |
| P2-5 | Split god classes | `FingerprintEngine`, `DeviceIdentityManager`, `TerminalWebSocket`, `BackupService`, `DevicePackageResource`, `VulnerabilityAssessmentService` | Extract by responsibility behind interfaces. Move away from the technology-layered packages toward capability packages (`inventory`, `discovery`, `access`, `audit`, `backup`, `pkgmgmt`). ArchUnit enforces dependencies. | Each class < ~300 lines. ArchUnit boundary tests pass. No behaviour change (characterisation tests first). |
| P2-6 | Static analysis & formatting | `build.gradle.kts`, `.github` | PMD/Checkstyle active ruleset, Spotless `googleJavaFormat`, Prettier, `jsx-a11y`, PIT on `VaultEngine`/`PasswordService`, jqwik on `SubnetFilter`/`SimilarityEngine`. | CI fails on violations. PIT threshold met. |
| P2-7 | Supply-chain CI | `.github/workflows/*` | gitleaks, Trivy (image), `npm audit`, CodeQL, Dependabot/Renovate for Gradle, npm, Go and Docker. Pin image digests. | Scheduled workflow green. A planted secret is detected. |
| P2-8 | Typed API client | `contracts/`, `frontend/src/lib/api` | OpenAPI for the whole backend (`quarkus-smallrye-openapi`) plus a generated TypeScript client and Zod runtime validation. | `tsc` fails on contract drift. |
| P2-9 | Docs and repo hygiene | `docs/architecture.md`, README, repo root | Update docs to match reality (no telemetry hypertable, Redis status). Remove `MockDataLoader`, `Jndi*` probes, `dhcp_backup.txt`, root logs and `generate_probes.py` (or move them to `.agent_scripts`/ignore). Move defaults like `eth0` and the subnet to a first-run setup wizard. Add `config/*.example`. | `git ls-files` has no logs or backups. Docs reviewed. |
| P2-10 | Redis decision | `application.properties`, compose | If unused, remove it; if intended for pub/sub or HA, wire it. | One fewer moving part, or a test that exercises it. |
| P2-11 | Network health analytics | new `analytics/` | Uptime %, flap detection, "last seen" SLO and a system-status panel (capture up/down, worker, sync age) built on the P1-5 signals. | UI shows capture status and flapping devices. |

### Proposed Phase-2 order (each step is independently shippable)

```
P0-0 gate → P0-1 authz matrix → P0-2 OIDC/settings → P0-3 public surfaces + throttle
        → P0-4 DTOs/mass-assign → P0-5 secrets/defaults → P0-6 no implicit deletes → P0-7 backup/restore
        → P1-2 seams → P1-1 audit → P1-3 vault → P1-8 validation → P1-9 read-only GETs
        → P1-7 concurrency → P1-4 resilience → P1-5 health/metrics → P1-6 logs → P1-10 frontend
        → P2-*
```

**Rationale.** The seams (P1-2) come before audit and vault, so that those changes are testable without live hardware. Validation (P1-8) comes before concurrency changes, so the new typed requests exist when the resources are rewritten.

**Effort.** I did not time-box anything. Count by risk: P0-1, P0-3, P0-7, P1-1, P1-7 and P2-5 are the large ones (5+ files or an API contract change). The rest are small or medium.

---

## 8. Open questions (answered and locked in §13–§14)

1. **Deployment exposure.** Is the app reachable only from your LAN, or also through a reverse proxy or the internet? That decides how urgent P0-3 and P0-5 are in practice. They are important either way, since any device on your LAN can reach it today.
2. **Roles.** Should `gnm-operator` be able to edit devices and use the terminal (the plan's matrix says yes, the code says admin only)?
3. **Subnet clean-up (P0-6).** Do you rely on the automatic removal of out-of-subnet devices? If yes, I will keep it as an explicit, audited action.
4. **New dependencies (invariant #15).** Phase 2 would need entries in the plan for `quarkus-smallrye-health`, Micrometer/Prometheus, SmallRye Fault Tolerance, Hibernate Validator, `quarkus-logging-json`, ArchUnit, jqwik and PIT. OK to add them?
5. **Redis.** Is it intentionally unused today?
6. **Existing data.** For P0-5, do you want me to rotate or regenerate the admin and JWT keys on your home-lab instance, or only change the defaults for new installs? Rotating the JWT keys logs everyone out. Rotating the vault master key means re-encrypting every credential.


---

# Addendum (rev. 2) — Retention, Performance, Scalability, Access Scoping, Decisions

> **Why this addendum exists.** The first revision treated retention in one table (§5.1) and one backlog row (P2-2), and performance/scalability only in passing (§2.3). That was too thin. This addendum is a second read-only pass over the schema, the ingest hot path, the bulk paths, and the build/runtime config.
>
> **Still true:** nothing was executed. **Every number here that is not a line count or a file size is an assumption or a proposed target, not a measurement.** Section 11 explains how to get real numbers.

## 9. Data Retention & Data Growth

### 9.1 Current state (verified)

| Data | Table(s) | Written by | Retention today |
|:---|:---|:---|:---|
| Device status transitions | `device_status_history` | `DeviceStatusHistoryRecorder` on every status change | **Per-device row cap** (`maxRecordsPerDevice`). Pruned *synchronously inside the event handler*: it loads **all** rows of the device, then deletes the surplus **one entity at a time** on every change. No age limit. |
| Fingerprint correlation / merge evidence | `fingerprint_correlation_event` | `DeviceIdentityManager` (merges, MAC upgrades) | **None.** |
| Fingerprint vectors | `fingerprint_vector` (+ `_ssh_keys`) | `DeviceIdentityManager` | Not an append log (one vector per device is read with `firstResult()`), but there is no pruning if more rows exist [?]. |
| Threats | `threat_event` | `DeviceIdentityManager`, `FingerprintEngine`, `TerminalWebSocket` | **None.** Resolved threats stay forever. `GET /api/threats` returns *all* of them. |
| Patch job logs | `patch_job_log` | `PatchJobLogBroker` | **30 days, hard-coded** (`PatchJobService.purgeExpiredJobLogs`). Scheduled with `@Scheduled(every="24h")` and no `identity`/`SKIP`. In Quarkus, `every` counts from application start, so **an app restarted more often than daily may never purge** [?]. Per-job cap is 50 000 lines / 10 MiB. |
| Patch jobs | `patch_job` | `PatchJobService` | **None.** |
| Package inventory scans | `device_package_scan` | `InventoryService` | **None.** One row per scan, forever. |
| Installed packages (current state) | `device_package` | `InventoryService` | Replaced per scan (upsert/delete, one entity at a time). Bounded by devices × packages. |
| Device vulnerabilities | `device_vulnerability` | `VulnerabilityAssessmentService` | Resolved rows kept (`resolved_at`); no purge. |
| Global advisory cache | `vulnerability_advisory`, `vulnerability_affected_package` | `LocalVulnerabilityDatabaseService`, OSV sync | Replaced per ecosystem on sync. **Likely the largest tables in the DB; size unknown until measured.** |
| Raw sightings | `network_sighting` | **Nothing.** No `persist()` call on a sighting exists anywhere. The entity and table appear **dead** (V1 leftover) [V]. | n/a. Drop it. |
| Telemetry | `telemetry` | removed (V31) | n/a (the `TELEMETRY_RETENTION_DAYS` setting was deleted with it). |
| Application log | `../gnm.log` | Quarkus file handler | Default size rotation (6 files visible). Not configured explicitly; not shipped anywhere. |
| **Backups** | n/a | Manual download only | **There is no scheduled backup at all** [V: only `/api/backup/download` and `/restore` exist]. For a lab you already depend on, this is the most important gap in this section. |
| **Audit trail** | none yet | (P1-1) | To be designed: see 9.2. |

### 9.2 Proposed retention policy (all values configurable in Settings; defaults are proposals)

| Data | Default | Mechanism |
|:---|:---|:---|
| `device_status_history` | 365 d **and** ≤ 5 000 rows/device | Nightly **batched** purge (`DELETE … WHERE id IN (SELECT … LIMIT 5000)` loop). Remove per-event pruning. Before purging, **roll up** into `device_uptime_daily(device_id, day, online_seconds, transitions)` so long-term uptime survives the raw rows. |
| `fingerprint_correlation_event` | 365 d | Nightly purge. |
| `threat_event` | resolved: 180 d; unresolved: keep, but alert when count > 1 000 | Nightly purge + paging on the list endpoint. |
| `audit_event` (P1-1) | 2 y, separate setting, **never purged by the same job as operational data** | Append-only. Purge only by an explicit, itself-audited job. Offer export-before-purge. |
| `patch_job` / `patch_job_log` | jobs 365 d / logs 30 d (now configurable) | One job, `identity` set, `SKIP`, **also runs once shortly after startup**. |
| `device_package_scan` | last 20 per device **or** 90 d | Nightly purge. |
| `device_vulnerability` (resolved) | 180 d | Nightly purge. |
| Advisory cache | Only ecosystems actually in use by inventoried devices | Add an "enabled ecosystems" setting. Prune advisories with no affected package for an enabled ecosystem. Report cache size in the UI. |
| `network_sighting` | n/a | Drop entity + table (new Flyway migration). |
| Logs | explicit size/age rotation, JSON format | Config only. |
| **Backups (new)** | Keep 7 daily + 4 weekly + 6 monthly | Scheduled encrypted backups to a configured directory (needs the vault password handling designed first, see §14 Q3). Include a *restore verification* job that decrypts and checks the manifest. |

**Implementation rules** (to make retention safe):
1. One `RetentionService` + a `RetentionPolicy` interface per table. No ad-hoc `delete` calls scattered over services.
2. Batched deletes (≤ 5 000 rows per transaction, short sleeps) so purges never hold long locks.
3. Every purge writes an audit row (rows deleted, cutoff, duration) and exports Micrometer counters.
4. Gauges for `pg_total_relation_size` per table so growth is visible *before* it hurts.
5. Dry-run mode that reports what would be deleted.

**Growth model (assumptions, to be replaced by measurement).** The point is the shape, not the numbers:
- Status history ≈ devices × transitions/day × retention. With 200 devices × 10 transitions/day × 365 d ≈ 730 k rows (low hundreds of MB with indexes). A flapping Wi-Fi device can be 100× worse, which is why the age cap, the per-device cap and the uptime roll-up all matter.
- `device_package` ≈ devices × packages per device. With 200 devices × 1 500 ≈ 300 k rows plus 3 secondary indexes (`purl`, `ecosystem/source_name`, device).
- The advisory cache is independent of your devices and driven by which OSV ecosystems you sync. **I have not measured it** and I will not guess.

**Timescale.** After V31 nothing uses hypertables. Two ways to get retention for the append-only tables:
(a) plain PostgreSQL + the purge job above (portable, simple); (b) hypertables with native retention and compression policies. My recommendation is (a) first, and revisit (b) only if the measurements in §11 show purge cost or table size is a problem. See ADR-2.

## 10. Performance & Scalability Findings

### 10.1 Verified hot-path findings

| ID | Finding | Evidence | Effect |
|:---|:---|:---|:---|
| **PF1** | **One global lock serialises all device-identity writes.** `FingerprintEngine.processSighting` takes `identityManager.lock()` (a `ReentrantLock`) around `saveSightingInTransaction` (a `REQUIRES_NEW` transaction). The 20-thread pool therefore degrades to one DB writer. | [V] `DeviceIdentityManager` l.33–35, `FingerprintEngine` l.~298–302 | Throughput is capped at 1 ÷ (transaction time). Under a burst the pool queue (1 000) fills and `DiscardPolicy` drops work silently (C1). |
| **PF2** | **Similarity matching is O(all devices) per unmatched sighting, inside that lock.** Step "3b" loads *every* `FingerprintVector` with `join fetch` of its device and all identities, then loops over them in Java. | [V] `DeviceIdentityManager` l.165–200 | Cost grows linearly with inventory *and* with the number of sightings that don't match on IP+MAC. Randomised-MAC phones are exactly this case. |
| **PF3** | `mergeDuplicateDevices` calls `NetworkIdentity.listAll()` and scans it. | [V] l.414 | Another full-table read per merge. |
| **PF4** | **Status history pruning does a full read + per-entity delete on every status change**, synchronously inside the async event observer. | [V] `DeviceStatusHistoryRecorder` | Write amplification and lock time proportional to history length. |
| **PF5** | **No JDBC batching, no pool tuning.** `application.properties` sets none of `hibernate.jdbc.batch_size`, `order_inserts`, `fetch_size`, or the Agroal pool size/timeouts. `InventoryService` persists/deletes `DevicePackage` entities one at a time (≈1 500 statements per device scan). | [V] properties; `InventoryService` l.252–263 | Slow inventory runs, many round trips, long transactions. Default pool is 20, shared by REST, 20 fingerprint threads, schedulers, and WebSocket handlers. |
| **PF6** | `GET /api/devices` has no pagination, uses a triple `join fetch` (a Cartesian product of identities × fingerprints × services) and then serialises entities including EAGER collections. `GET /api/threats` is also unbounded and mutates (P1-9). | [V] | Response size and DB work grow with the *product* of collection sizes, not just device count. |
| **PF7** | Fleet-wide vulnerability assessment loads all fleet packages into memory and loops in Java. | [V] `VulnerabilityAssessmentService` l.430–545 | Memory and CPU grow with devices × packages. Fine at 10 devices; unknown at 500. |
| **PF8** | `EventWebSocket` broadcasts serially with `sendTextAndAwait`; each event is also received through both `@Observes` and `@ObservesAsync` methods. | [V] | One slow browser tab stalls every broadcast. Possible duplicate events. |
| **PF9** | Every `ping`/`arping` is a forked process (`IcmpSweeper`); sweeps run per host. Topology SNMP polling is sequential over managed devices every 5 min. | [V] | Fine for a /24. Does not scale to large or many subnets. |
| **PF10** | **No JVM sizing flags anywhere** (`Xmx`, `MaxRAMPercentage`, GC choice). The Dockerfile is `java -jar quarkus-run.jar`. | [V] grep | The JVM takes ¼ of container memory as heap by default; no explicit memory contract. |
| **PF11** | Frontend: **0 `React.lazy` usages**, so the entire app ships as one eager payload: largest chunks `index` ≈ 821 kB + `ui` ≈ 589 kB (+ vendor/auth) uncompressed. No `refetchInterval` (updates are WebSocket-driven, which is good), but the WS feed is currently unauthenticated and unfiltered (P0-3). | [V] `dist/assets`, grep | Slow first load on weak devices. Fix with route-level code-splitting (xterm, reactflow and recharts only when their routes open). |
| **PF12** | Single capture interface (`gnm.listen.interface`), one passive listener. | [V] | Cannot see other VLANs without a second sensor. |
| **PF13** | No global concurrency limit on calls to the package worker (only a per-device lock). An inventory schedule over many devices can start many SSH sessions at once. | [V] `DeviceLockManager`, no semaphore in `PkgWorkerClient` | Bursty load on the worker and the target hosts. |

### 10.2 Scalability: honest sizing

I would describe the system today as:

| Tier | Devices | Verdict | What breaks first |
|:---|:---:|:---|:---|
| Home lab | ≤ ~100 | **Fine** | Nothing visible. |
| Large home / small office | ~100–500 | **Probably fine, unproven** | PF2 (similarity scan inside the global lock) under sighting bursts; PF6 list payloads; PF7 vulnerability assessment memory; silent drops (C1). |
| Multi-VLAN / small business | 500–5 000 | **Needs the work below** | PF1+PF2 become the hard ceiling; single capture interface; unbounded tables. |
| Beyond | > 5 000 or multi-site | **Out of scope** for this architecture | Would need an architecture change (ADR-1: sensor/worker split, clustered scheduling). |

**Vertical first, horizontal only if you need it.** The core is single-instance by design: in-memory tickets, terminal sessions, scan queues, and WebSocket subscribers; `@Scheduled` jobs would run on every replica. I do *not* recommend making the core stateless or clustered for a LAN tool. The cheaper scalability lever is **offloading packet capture and active scanning into stateless sensors** (ADR-1, optional).

### 10.3 Remediation items added (continue the numbering of §7)

| ID | Pri | Item | Target | Solution | Acceptance |
|:---|:---:|:---|:---|:---|:---|
| **P1-11** | P1 | Replace the global identity lock | `FingerprintEngine`, `DeviceIdentityManager`, `SimilarityEngine` | Per-key (MAC/IP) striped locks, or a single writer on a virtual thread that drains the queue in batches. Keep `NetworkSightingQueue` as the sole entry point (invariant #25). Back-pressure with counted drops instead of `DiscardPolicy`. | Load test (§11): sustained sightings/s at least 5× the baseline; no drops below the target rate; two sightings for the same device never create duplicates (property/concurrency test). |
| **P1-12** | P1 | In-memory fingerprint index | `DeviceIdentityManager` step 3b | Maintain an index (by MAC OUI / DHCP-55 hash / hostname) updated on write, so candidates are narrowed before similarity scoring. Fall back to the full scan only when the index is empty. | Match results identical to the old algorithm on a recorded corpus (characterisation test); the per-sighting DB reads drop to O(1) (query-count assertion). |
| **P1-13** | P1 | Retention framework + GUI settings | new `retention/*`, Flyway `V3x`, `SettingsResource`, Settings UI | §9.2, with every retention window (status history days/cap, correlation events, resolved threats, scans, resolved vulns, patch jobs/logs, audit log) configurable in the Settings GUI. | A test per policy using an injected `Clock`: rows older than the cutoff deleted in batches, newer ones kept, audit row written, `device_uptime_daily` roll-up correct; UI reads/updates settings with validation. |
| **P1-14** | P1 | Scheduled, verified backups | `BackupService`, scheduler | §9.2, depends on P0-7. | Test with a fake clock: a backup is produced, rotated per the GFS rule, and the verification job detects a corrupted file. |
| **P1-15** | P1 | JDBC batching + pool tuning | `application.properties`, `InventoryService`, `DeviceStatusHistoryRecorder` | `hibernate.jdbc.batch_size=50`, `order_inserts/updates`, explicit Agroal min/max/acquisition timeout, bulk upsert (`INSERT … ON CONFLICT`) for packages. | Hibernate-statistics assertion: inventory of 1 500 packages issues ≤ N batched statements; pool-wait metric stays near 0 in the load test. |
| **P1-16** | P1 | Bound the list endpoints | `DeviceResource`, `ThreatResource`, vulnerability list endpoints | Pagination + sorting + filters, projection DTOs, no collection join-fetch. | Query count constant in N; response < agreed size at the target inventory. |
| **P2-12** | P2 | Frontend code-splitting & budget | `App.tsx`, `vite.config.ts` | `React.lazy` per route; bundle-size check in CI. | Initial JS ≤ the agreed budget (proposal: 300 kB gz). |
| **P2-13** | P2 | JVM/container resource contract | `Dockerfile`, compose | `-XX:MaxRAMPercentage`, container `mem_limit`, and `-XX:+ExitOnOutOfMemoryError`. | Documented footprint at 100/500 devices from the soak test. |
| **P2-14** | P2 | Global worker concurrency limiter | `PkgWorkerClient` | Bounded semaphore (configurable) + fair queueing. | Test: N+1 concurrent inventories never exceed the cap. |
| **P2-15** | P2 | Fix broadcast | `EventWebSocket` | Single-publisher design; per-connection bounded queue; drop-oldest for slow clients (counted); single observer method. | Test with a stalled client: other clients still receive within the target latency. |
| **P2-16** | P2 | Sensor split (optional, ADR-1) | new `gnm-sensor` | See ADR-1. | See ADR-1. |

## 11. How to Measure Performance (proposal)

**Principle:** measure first, and optimise only what the numbers justify. Nothing below exists in the repo today (I searched for any benchmark, load-test, or JMH setup: **none**).

### 11.1 Instrumentation (prerequisite; P1-5 in §7)

Micrometer + Prometheus endpoint, with at least:

| Area | Metrics |
|:---|:---|
| Ingest | `gnm_sightings_offered_total`, `gnm_sightings_dropped_total{reason}`, `gnm_sighting_queue_depth`, `gnm_sighting_latency_seconds` (offer → committed; histogram), `gnm_identity_lock_wait_seconds` |
| Probes/scans | `gnm_probe_duration_seconds{probe}`, `gnm_probe_failures_total{probe}`, `gnm_scan_duration_seconds`, `gnm_scans_failed_total` |
| DB | Agroal pool: active/idle/wait-time; `pg_stat_statements` top queries; table sizes (`pg_total_relation_size`); Hibernate statistics (query count per request) in test/dev profile |
| HTTP | Quarkus HTTP server metrics (latency histograms by route, 4xx/5xx) |
| Worker | `gnm_worker_call_seconds{op,outcome}`, breaker state |
| JVM | Heap, GC pause, threads (virtual-thread pinning events via JFR), file descriptors |
| Retention | Rows purged, purge duration, table sizes |

### 11.2 Benchmarks and tests

| Layer | Tool | What it answers |
|:---|:---|:---|
| Microbench | **JMH** on `SimilarityEngine`, `PackageVersionComparator`, `CvssCalculator`, `SubnetFilter` | Cost of the pure hot functions; guards regressions. |
| Ingest | A test-profile **sighting generator** that injects synthetic sightings through `NetworkSightingQueue.offer` (rate, device-count, MAC-randomisation ratio configurable); optionally pcap replay with `tcpreplay` into the existing `docker-sim-env`. | Max sustained sightings/s, end-to-end latency percentiles, drop point, lock wait. |
| API | **k6** scripts against a seeded DB (generator creates N devices × M packages × K vulnerabilities) for the main screens: devices list, device detail, vulnerabilities, threats, dashboard. | p50/p95/p99, payload size, DB query count per request. |
| DB | `EXPLAIN (ANALYZE, BUFFERS)` assertions in Testcontainers tests for the 10 hottest queries; `auto_explain` in the soak env | Missing indexes and plan regressions (P2-1). |
| Bulk | Timed inventory of a 1 500-package device; full vulnerability sync of the enabled ecosystems | Duration and memory peak of the two heaviest jobs. |
| Soak | 24–72 h run with 200-device synthetic load plus flapping devices | Heap trend, thread/FD leaks, table growth per day (feeds the retention defaults), purge cost. |
| Startup/footprint | Cold start time and RSS at 0 / 100 / 500 devices | Whether it fits your smallest target machine. |
| Frontend | Lighthouse CI + bundle-size budget; Playwright trace for the key interactions | First load and interaction latency. |

### 11.3 Proposed budgets (targets for ~200 devices & lean memory, *not* measurements)

| Metric | Target at 200 devices (lean footprint) |
|:---|:---|
| Sighting end-to-end latency | p95 < 1 s at 100 sightings/s sustained, 0 silent drops (drops counted and < 0.1 %) |
| `GET /api/devices` (page of 50) | p95 < 100 ms, ≤ 5 SQL statements |
| Device detail | p95 < 150 ms |
| Inventory of one device (1 500 packages) | < 20 s end to end, ≤ 100 SQL round trips for persistence |
| Vulnerability reassessment (fleet) | < 30 s, heap increase < 100 MB (streamed/batched rather than loading entire fleet in memory) |
| Steady-state heap | ≤ 256–384 MB at 200 devices (`-XX:MaxRAMPercentage` + explicit memory limits); idle CPU < 3 % |
| DB growth | < 25 MB/day at steady-state (tuned from soak test) |
| First load of the SPA | ≤ 300 kB gzip initial JS |

### 11.4 Regression guard in CI

- A light version of the ingest and API tests runs on every PR against a small dataset and **fails on query-count growth** (N+1 detection) and on JMH regression beyond a tolerance.
- The soak and k6 runs are scheduled (nightly or manual) and publish a trend, not a pass/fail.

## 12. Per-Device / Per-Group Access Control (new requirement)

**Requirement (from you):** *"Depend on role. Should be possibility to give user access to device or group of devices."*

### 12.1 Proposed model

Two orthogonal dimensions, combined with an AND:

1. **What you may do** = *role* (global capability set): `gnm-viewer`, `gnm-operator`, `gnm-admin` (as now), refined into explicit permissions: `device.view`, `device.edit`, `device.terminal`, `credential.use`, `credential.reveal`, `package.inventory`, `package.patch`, `threat.resolve`, plus global-only ones (`user.*`, `settings.*`, `vault.*`, `backup.*`, `audit.read`).
2. **Which devices** = *scope*, from grants:

```
device_group(id, name, description)
device_group_member(group_id, device_id)
access_grant(id, subject_type {USER|OIDC_GROUP}, subject_id,
             scope_type {ALL|GROUP|DEVICE}, scope_id,
             permissions SET, created_by, created_at, expires_at NULL)
```

`effective(user, device, permission)` = role grants `permission` **and** some grant with that permission covers the device. Admins implicitly have scope ALL. Default is **deny**. Optional `expires_at` supports temporary access.

### 12.2 Where it must be enforced (this is why it is an architectural change)

A single `AccessPolicy` service with two operations, `can(subject, permission, deviceId)` and `visibleDeviceIds(subject, permission)`, used by:

- device/service/credential/package/vulnerability/patch endpoints (list endpoints filter **in SQL**, not after fetching);
- the terminal WebSocket and update/patch SSE streams (checked at handshake from the ticket's subject);
- `/ws/events` (events are filtered per connection, otherwise the feed leaks devices the user cannot see);
- fleet-level pages (dashboard counts, vulnerability totals, threats list, topology, scanner progress), which must aggregate **only** over visible devices;
- audit entries: record the scope decision (granted by which grant).

Non-device resources (users, settings, vault, backup, diagnostics, audit) stay global and admin-only.

### 12.3 Options considered

| Option | Verdict |
|:---|:---|
| **A. Explicit groups + grants (above)** | **Recommended.** Small, testable, UI-friendly. |
| B. Reuse the existing free-text `labels` as groups | Cheap, but labels are editable by operators, so an operator could grant themselves access by relabelling. Rejected unless label editing becomes admin-only. |
| C. External policy engine (OpenFGA, Casbin, OPA) | Powerful but a heavy new moving part for a LAN tool. Not recommended now. The `AccessPolicy` seam keeps this possible later. |

### 12.4 Dependencies and order

It builds on P0-1 (role matrix), P0-4 (DTOs and a service layer), and P1-2 (seams). Introducing it *before* those would repeat the current problem (policy scattered across resources). So: **fix coarse RBAC now (P0-1) → service layer + DTOs → `AccessPolicy` + grants (new item P1-17) → UI for groups and grants.**

| ID | Pri | Item | Acceptance |
|:---|:---:|:---|:---|
| **P1-17** | P1 | `AccessPolicy`, groups, grants, admin UI, OIDC group mapping | The authorization matrix test (P0-1) gains a **scope dimension**: for every device-bound endpoint × {no grant, grant on another device, grant on a group containing the device, grant with the wrong permission, expired grant} the result is as specified. A list endpoint never returns an invisible device (property test). `/ws/events` never sends an invisible device. |

## 13. Your Answers, Applied (Rounds 1 & 2)

| # | Your answer | Effect on the plan |
|:---|:---|:---|
| R1-1 | LAN only | P0-3/P0-5/P0-8 remain P0: anything on your LAN (e.g. compromised IoT) can reach the app today. CORS tightening and public-internet proxy items are P2. |
| R1-2 | Roles + access to device/group | §12 and **P1-17** (`AccessPolicy`, `device_group`, `access_grant`). |
| R1-3 | Out-of-subnet auto-delete is **not** needed | P0-6: **remove** the startup deletion completely; keep only an optional read-only out-of-scope report. |
| R1-4 | New dependencies approved; arch/language changes require approval | Dependencies approved; ADRs listed in §15. |
| R2-1 | Separate `device.terminal` and `credential.reveal` permissions | Locked in §12.1 and P1-17: `device.view`, `device.edit`, `device.terminal`, `credential.use`, `credential.reveal`, `package.inventory`, `package.patch`, `threat.resolve`. |
| R2-2 | Secure component communication; prevent rogue workers stealing creds | Added **P0-8**: **mTLS** between `gnm-app` and `gnm-pkg-worker` (worker cannot impersonate, core cannot be impersonated) + **HTTPS** for Browser ↔ `gnm-app`, plus removal of hardcoded worker secret fallback in `PkgWorkerClient.java:87`. |
| R2-3 | Separate backup passphrase/key (option b) | Locked in **P1-14**: scheduled backups encrypt with a dedicated backup key/passphrase so the vault stays sealed/separate. |
| R2-4 | Retention defaults OK, must be configurable from GUI | Locked in **P1-13**: Settings UI exposes all retention periods and the uptime roll-up toggle. |
| R2-5 | ~200 devices, avoid wasting memory / fix suboptimal code | Updated §11.3 budgets to ~200 devices with ≤ 256–384 MB steady-state heap; elevated **PF2** (O(N) fingerprint scan), **PF5** (batching), **PF7** (fleet vuln memory), **PF10** (JVM flags), **PF11** (frontend lazy-loading) as core memory/efficiency fixes. |
| R2-6 | Remove Redis if not needed | **ADR-3 accepted**: remove Redis from `application.properties`, compose files, and README. |

## 14. Status of Decisions

All open design questions from Rounds 1 & 2 are now resolved. Before writing code in Phase 2, please confirm the remaining Architecture Decision Records in §15 (specifically **ADR-4** session cookies vs in-memory tokens, and **ADR-0/2/9**).

## 15. Architecture / Language Decision Records

| ADR | Question | Status / Recommendation | Justification and trade-offs |
|:---|:---|:---|:---|
| **ADR-0** | **Keep Java 21 / Quarkus for the core?** | **Proposed: Keep.** | Problems found are design issues (global lock, missing authz, no retention), not language issues; rewriting would discard 70 test classes. Native/JVM memory tuning (PF10) easily fits ~200 devices in 256–384 MB heap. |
| **ADR-1** | **Move passive capture and active scanning into a stateless Go "sensor"?** | **Deferred to P2-16.** | Not needed for ~200 devices on one segment; decide after §11 measurements if VLAN/privilege separation is desired. |
| **ADR-2** | **TimescaleDB vs plain PostgreSQL.** | **Proposed: Keep pinned `timescale/timescaledb` for in-place live upgrades; plain PostgreSQL only via dump/restore or fresh installs.** | Nothing uses hypertables after V31, *but* live DBs already have `CREATE EXTENSION timescaledb` in catalog (`V1__init_schema.sql:2`). Changing only the container image breaks on missing `.so`; see §17.2. |
| **ADR-3** | **Redis.** | **Accepted: Remove.** | Zero Java usages; removes a container and attack surface. |
| **ADR-4** | **Session model for the SPA.** | **Proposed: HttpOnly `SameSite=Strict` session cookie (with CSRF) or short-lived in-memory token + refresh.** | Stops storing JWTs in `localStorage` and JS-readable cookies (XSS exposure). Needs your sign-off since it changes the login/refresh flow. |
| **ADR-5** | **Fingerprint matching: in-memory candidate index + single-writer/striped pipeline.** | **Proposed: Adopt (P1-11/12).** | Eliminates PF1/PF2 O(N) scan and global lock contention while preserving exact matching behaviour (verified by characterisation test). |
| **ADR-6** | **Package layout:** layered → capability packages, enforced by ArchUnit. | **Proposed: Adopt gradually (P2-5).** | Isolates access scoping, audit, and retention behind clear module boundaries. |
| **ADR-7** | **Access model:** explicit `device_group` + `access_grant` (§12). | **Accepted (P1-17).** | Supports per-device/per-group grants with separate `terminal` and `credential.reveal` permissions. |
| **ADR-8** | **API contract:** OpenAPI for the whole backend + generated TS client + Zod. | **Proposed: Adopt (P2-8).** | Prevents silent drift once DTOs replace entities. |
| **ADR-9** | **Core ↔ Worker transport security:** mTLS + HMAC + LAN HTTPS. | **Accepted via #2 (P0-8).** | Prevents rogue worker impersonation (credential theft) and plaintext LAN credential/token sniffing. |

## 16. Updated Phase-2 Order

```
P0-0 gate
 → P0-1 role matrix → P0-2 OIDC/settings → P0-3 public surfaces + throttle → P0-4 DTOs/mass-assign
 → P0-5 secrets/defaults → P0-6 (remove auto-delete) → P0-7 backup/restore safety → P0-8 mTLS + HTTPS
 → P1-2 seams → P1-5 metrics/health (so later work is measurable) → §11 baseline run  ← FIRST NUMBERS
 → P1-1 audit → P1-3 vault → P1-8 validation → P1-9/16 read-only + paged lists → P1-15 batching/pool
 → P1-11/12 ingest pipeline + memory-lean assessment (PF7) → P1-13 GUI-configurable retention → P1-14 scheduled backups
 → P1-17 access scoping (groups/grants/UI) → P1-18 live migration pack → P1-19 installer + GUI settings → P1-4 resilience → P1-6 logs → P1-10 frontend/session (ADR-4)
 → P2-* (incl. ADR-3 Redis removal & ADR-1/2 decisions)
```

**Why the baseline sits early.** Metrics (P1-5) and the baseline run (§11) come right after the seams so that the ingest rewrite (P1-11/12), batching (P1-15) and the retention cost are decided by numbers, with a before/after comparison, rather than by my reading of the code.

---

## 17. Live-Instance Migration Path

> **Goal:** Upgrade your existing home-lab deployment (`docker-compose.prod.yml` or bare-metal) to the hardened architecture **without losing stored credentials, device history, or access, and with a clean rollback**.

### 17.1 Verified Migration Hazards

| # | Hazard | Why it breaks an unattended upgrade | How Phase 2 prevents / handles it |
|:---|:---|:---|:---|
| **M1** | **`/app/keys` missing volume & root → non-root UID** | `docker-compose.prod.yml` has **no volume on `/app/keys`** (only DB and Redis volumes). Recreating the container loses `.vault_master`, rendering every encrypted DB `credential` undecryptable. Even if mounted, `Dockerfile` runs as `root` (`chmod 777`); switching to non-root + `0700`/`0600` (P0-5, P1-3) causes `PermissionDenied` on existing root-owned files. | Add an explicit `lanalmanac_keys:/app/keys` volume in `docker-compose.prod.yml`; document extracting `/app/keys` from the currently running container *before* down/recreate; ship a startup ownership/permission check & upgrade script (`chown` to app UID, `0700`/`0600`). |
| **M2** | **Core ↔ Worker mTLS lockstep (P0-8)** | Current core ↔ worker uses plain HTTP + one-way HMAC (`PkgWorkerClient.java`, `main.go`). Old plain-HTTP worker and new mTLS-enforcing core cannot talk. | Upgrade `lanalmanac-app` and `pkg-worker` **together**, sharing a bootstrapped internal CA + per-service TLS certs volume (`lanalmanac_certs`). |
| **M3** | **Fail-fast default secrets & Postgres password (P0-5)** | `docker-compose.prod.yml` falls back to `lanalmanacpassword`, `admin`, `dev-only-local-pkg-worker-secret-32b!`. Once `prod` refuses defaults, startup fails without `.env` overrides—and changing `POSTGRES_PASSWORD` in `.env` does **not** update the password inside an existing `lanalmanac_pg_data` volume. | Provide a pre-flight check + upgrade command (`ALTER USER ... WITH PASSWORD ...` in Postgres) before switching `.env`. Existing `gnm_user` rows are preserved by `UserBootstrap`. |
| **M4** | **TimescaleDB catalog in live DB (`V1__init_schema.sql:2`)** | `V1` ran `CREATE EXTENSION IF NOT EXISTS timescaledb CASCADE`. Swapping the container image directly to stock `postgres:16` on an existing `lanalmanac_pg_data` volume breaks because the DB catalog references `timescaledb.so`. Editing `V1` breaks Flyway checksums. | **In-place default:** keep `timescale/timescaledb` pinned by version/digest (`pg16`) for existing volumes. **Optional clean move to `postgres:16`:** provide a dump/restore procedure (`pg_dump` without extension → fresh `postgres:16` volume). |
| **M5** | **Browser HTTPS, active sessions, & LAN OIDC** | Switching to HTTPS (P0-8) changes the URL (`http://` → `https://`) and presents a self-signed/local-CA cert. `ADR-4` + `tokenVersion` + JWT key rotation invalidates current browser sessions once. Private/HTTP LAN OIDC issuers are blocked by P0-2 SSRF validation unless explicitly opted in. | Document importing the local CA cert (or reverse-proxy `X-Forwarded-*` setup); provide `gnm.oidc.allow-private-issuer` flag for LAN IdPs; single re-login expected. |
| **M6** | **Existing non-admin users under `AccessPolicy` (P1-17)** | Once per-device/per-group grants take effect, existing `gnm-viewer` / `gnm-operator` accounts have no `access_grant` rows and would suddenly see 0 devices. Admins implicitly keep `ALL`. | Default new system to deny-by-default; migration SQL/UI banner prompts admin to assign groups (or optional one-time migration toggle to grant `ALL` to pre-existing non-admin users—decide before P1-17). |
| **M7** | **Legacy `.gnmbak`, Redis removal, & retention** | Adding manifest/Flyway version headers in P0-7 changes the `.gnmbak` format. Dropping Redis leaves an orphan volume (`lanalmanac_redis_data`). First retention run could purge old status/threat rows before you expect. | P0-7 supports reading legacy v1 `.gnmbak` (with explicit warning) *or* requires taking a fresh backup post-upgrade; compute `device_uptime_daily` roll-up **before** pruning `device_status_history`; remove `redis` container cleanly. |

### 17.2 Step-by-Step Upgrade Runbook (Zero Data Loss)

**Phase A — Pre-Upgrade Snapshot (while old stack is still running)**
1. **Export keys from the running container** (critical if `/app/keys` is not yet a named volume):
   `docker cp lanalmanac_app:/app/keys ./backup_keys_pre_upgrade`
   Verify `.vault_master`, `privateKey.pem`, and `publicKey.pem` are present inside `./backup_keys_pre_upgrade`.
2. **Take a raw PostgreSQL dump** (not only `.gnmbak`, so rollback doesn't depend on app versions):
   `docker exec lanalmanac_postgres pg_dump -U <POSTGRES_USER> -Fc <POSTGRES_DB> > pre_upgrade.dump`
3. Record current image digests/tags (`docker inspect` on `lanalmanac_app` and `lanalmanac_pkg_worker`) for rollback.
4. *(Optional)* Rotate DB password while Postgres is still up:
   `docker exec lanalmanac_postgres psql -U <POSTGRES_USER> -d <POSTGRES_DB> -c "ALTER USER <POSTGRES_USER> WITH PASSWORD '<NEW_STRONG_PASSWORD>';"`

**Phase B — Configuration & Volume Preparation**
1. Stop app & worker (keep `db` or stop all cleanly): `docker compose -f docker-compose.prod.yml stop lanalmanac-app pkg-worker redis`.
2. Populate `.env` with non-default secrets (`POSTGRES_PASSWORD`, `GNM_PKG_WORKER_AUTH_SECRET` ≥ 32 random bytes, `GNM_VAULT_PASSWORD` if auto-unsealing, plus new `GNM_BACKUP_KEY` for P1-14).
3. Populate the persistent `lanalmanac_keys` volume from `./backup_keys_pre_upgrade`, setting ownership to the new non-root container UID (`10001:10001`), directory `0700`, files `0600`.
4. Generate (or let the new init helper generate) the internal mTLS CA + core/worker certificates in the shared `lanalmanac_certs` volume, and the LAN HTTPS cert (or configure reverse-proxy TLS termination).
5. *(Optional — only if moving off TimescaleDB to stock `postgres:16`)*: create a fresh `postgres:16` volume, run `DROP EXTENSION IF EXISTS timescaledb` / restore table data into the new schema rather than pointing stock `postgres:16` at the old `lanalmanac_pg_data` volume.

**Phase C — Upgrade & Verification**
1. Pull & start updated `db` (pinned `timescale/timescaledb` tag/digest), `pkg-worker`, and `lanalmanac-app` together (`docker compose -f docker-compose.prod.yml up -d --remove-orphans`, removing `redis`).
2. Watch Flyway migrations (`V32+`) and readiness probe (`/q/health/ready` → `UP`, checking DB + mTLS worker + passive capture).
3. Open `https://<host>:8787`, log in as admin (old JWT sessions are invalidated), unseal the vault if not using env auto-unseal, and verify:
   - An existing SSH credential can be revealed (confirms `.vault_master` survived intact).
   - A package inventory or update check succeeds (confirms mTLS core ↔ worker).
   - Any pre-existing `gnm-viewer` / `gnm-operator` accounts are assigned to device groups (`P1-17`).
   - Retention settings in the Settings GUI match your preference (`P1-13`).
4. Take a fresh post-upgrade backup (`POST /api/backup/download`) and verify it (`P0-7`/`P1-14`).

### 17.3 Rollback Plan
- **If failure occurs before Flyway `V32+` runs** (e.g., cert/config startup error): fix `.env`/certs or revert `docker-compose.prod.yml` to the recorded previous image digests and restart.
- **If failure occurs after Flyway `V32+` has modified the schema**:
  1. Stop `lanalmanac-app` and `pkg-worker`.
  2. Restore `pre_upgrade.dump` with `pg_restore --clean --if-exists` into the DB volume.
  3. Restore `./backup_keys_pre_upgrade` if key files were touched.
  4. Start the previous image tags.

### 17.4 Migration Deliverable Added to Phase 2

| ID | Pri | Item | Target | Solution | Acceptance |
|:---|:---:|:---|:---|:---|:---|
| **P1-18** | P1 | Live-instance migration pack | `docker-compose.prod.yml`, `Dockerfile`, `BackupService`, `docs/UPGRADING.md`, `scripts/migrate-live.sh` | Add persistent `keys` & `certs` volumes, mTLS cert bootstrapper, pre-flight secret/permission check, legacy v1 `.gnmbak` compatibility (or explicit version error), and an automated upgrade/rollback test in Testcontainers. | Testcontainers upgrade test: boot current schema + seeded device + encrypted credential + old `.gnmbak`, run migration steps, boot new app + mTLS worker, and assert the stored credential still decrypts and Flyway migrations succeed cleanly. |

---

## 18. Easy Installation & GUI-First Configuration

> **Requirement:** *"make app to be easy to install and use, for example all possible settings should be done via gui."*

### 18.1 Current Gaps (verified)
- **Manual secrets & certs:** Deploying `docker-compose.prod.yml` securely requires manually generating DB passwords, worker HMAC secrets, and (after P0-8) internal mTLS + LAN HTTPS certs.
- **Config split across `.properties` / env vars and DB:** `Settings.tsx` currently shows only a raw `key: value` editor for `gnm.listen.interface` and 4 `oidc.*` keys. Meanwhile `gnm.subnet` (`SubnetFilter.java:14`), scan intervals (`gnm.scan.icmp-interval`, `gnm.scan.arp-interval`), merge threshold (`gnm.fingerprint.merge-threshold`), presence/liveness thresholds, and log retention are env/file-only.

### 18.2 Proposed Installer & GUI Settings Model
1. **One-command install (`./install.sh` + compose init container):**
   - Generates strong random secrets into `.env` (`POSTGRES_PASSWORD`, `GNM_PKG_WORKER_AUTH_SECRET`, `GNM_BACKUP_KEY`) if not already present.
   - Generates the internal mTLS CA + `gnm-core` / `gnm-pkg-worker` certs and LAN HTTPS cert into persistent volumes automatically.
   - Prints a one-time bootstrap admin password (or accepts `ADMIN_PASSWORD`) and starts `docker compose up -d`. Zero manual cert/OpenSSL commands needed.
2. **First-Run Setup Wizard (in GUI):**
   - Walks a fresh install through: (1) change bootstrap admin password, (2) initialize Vault passphrase, (3) pick listening NIC & LAN subnet(s) (auto-suggested from detected local NIC IPv4/CIDRs), (4) optional scheduled backup directory & retention defaults.
3. **Structured Settings GUI (all runtime settings DB-backed & hot-reloaded via `SettingChangedEvent`):**
   - **Network & Discovery:** capture NIC, allowed subnets (`gnm.subnet` multi-CIDR), active scanning toggle, ICMP/ARP intervals, detection vs discovery mode (`APP_MODE`), fingerprint merge threshold.
   - **Security & Auth:** OIDC enable/issuer/client/claim-path + LAN private-issuer toggle, JWT session TTL, Vault auto-lock timeout.
   - **Retention & Backups:** per-table retention days/caps (`P1-13`), uptime roll-up toggle, scheduled backup cadence & target path (`P1-14`).
   - **Vulnerability & Package Mgmt:** OSV sync schedule, enabled ecosystems, worker concurrency cap (`P2-14`), default patch window.
   - **Notifications (`P2-3`):** webhook/ntfy/MQTT sinks with a "Send test alert" button.
   - *Only boot-time settings* (HTTP/HTTPS port, DB URL/credentials, worker URL/certs) remain in `.env`/compose.

| ID | Pri | Item | Target | Solution | Acceptance |
|:---|:---:|:---|:---|:---|:---|
| **P1-19** | P1 | Installer & full GUI settings | `install.sh`, `docker-compose.prod.yml`, `SettingsResource`, `SubnetFilter`, `DiscoveryScheduler`, `Settings.tsx`, new `SetupWizard.tsx` | Move runtime settings (`gnm.subnet`, intervals, threshold, vault auto-lock, retention, sync schedule) into validated `GlobalSetting` schema with live reload; add Setup Wizard + structured Settings tabs; add automated secret/mTLS-cert bootstrapper for fresh installs. | Fresh install test (`docker compose` or Testcontainers): boots with zero manual cert/secret editing, wizard configures subnet & vault, and changing subnet/intervals in the Settings GUI takes effect without restart. |

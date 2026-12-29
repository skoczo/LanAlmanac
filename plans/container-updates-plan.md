# Container Image Updates & Changelogs Plan

Goal: Add read-only container image update detection, upstream release notes ("what was fixed/added"), and deduplicated notifications for **Portainer** (v1) with a pluggable architecture ready for **Kubernetes** (Phase 2).

## Architectural Decisions (Agreed)
- **Execution boundary:**
  - `gnm-app` (Quarkus / Java 21 virtual threads): PostgreSQL/Flyway, `VaultEngine`, RBAC, Portainer REST discovery, GitHub/GitLab Releases API changelog fetching & caching, scheduling, notifications, REST/WS APIs.
  - `gnm-pkg-worker` (stateless Go 1.23+ worker): OCI registry inspection via `google/go-containerregistry` behind the HMAC-signed OpenAPI contract (`/v1/oci/check-updates`).
- **Approved New Dependencies (Invariant #15):**
  - `gnm-pkg-worker/go.mod`: `github.com/google/go-containerregistry` (Apache-2.0) for OCI Distribution v2 manifest, digest, tag listing, and image config label inspection.
- **TLS Certificate Trust (Fail-Closed TOFU):**
  - Self-signed or untrusted TLS certificates block connections immediately before any credentials are sent.
  - Safe credential-free handshake inspects certificate metadata (Subject, Issuer, SANs, validity, SHA-256 fingerprint).
  - Only `gnm-admin` can trust/revoke certificates via dedicated `@RolesAllowed("gnm-admin")` endpoints (never via mass assignment). `gnm-operator` and `gnm-viewer` receive `403 Forbidden` and see no trust button.
- **Tag Matching:**
  - Pinned SemVer tags: preserve flavor suffix (`-alpine`, `-slim`, `-debian`), skip prereleases by default, report all newer stable versions with `PATCH` / `MINOR` / `MAJOR` badges, support per-container ignore/pin rules.
  - Floating tags (`latest`, `1.24`): compare local vs. remote manifest digest and extract `org.opencontainers.image.version` / `revision` from old vs. new OCI config labels.
- **Changelogs:**
  - Resolve upstream repo via OCI `org.opencontainers.image.source` (`org.label-schema.vcs-url`), `ghcr.io/<owner>/<repo>` mapping, or manual per-image override.
  - Fetch all intermediate releases between current and target from GitHub Releases API & GitLab Releases API (optional PAT in `VaultEngine`), cache in PostgreSQL, fallback to compare URL.
- **RBAC:**
  - `gnm-admin`: CRUD on Portainer sources, registry credentials, TLS trust/revoke, repo overrides, manual scans.
  - `gnm-operator`: View updates/changelogs, trigger manual scans, ignore/pin updates.
  - `gnm-viewer`: Read-only view of updates and changelogs.
- **Scheduling & Notifications:**
  - Default every 6h + per-source cron override + manual "Check Now".
  - One deduplicated summary notification per scan via `NotificationDispatcher` when new updates are found.

---

## Stage 1 — Schema, Entities & Admin-Only TLS Certificate Trust Store
- [x] **1.1 Flyway Migration `V37__container_updates.sql`**
  - Tables: `trusted_tls_certificate`, `container_source`, `container_environment`, `container_registry_credential`, `container_workload`, `container_available_update`, `container_image_repo_override`, `container_release_notes_cache`.
- [x] **1.2 JPA Entities & Enums (`com.gnm.containers.model.*`)**
  - Panache entities matching `V37__container_updates.sql`, `@JsonIgnore` on encrypted secret/nonce columns.
- [x] **1.3 Fail-Closed TLS Trust Service (`com.gnm.containers.tls.TlsTrustService`)**
  - `inspectPeerCertificate(String host, int port)` (credential-free handshake returning Subject, Issuer, SANs, NotBefore, NotAfter, SHA-256 fingerprint, PEM).
  - `buildSslContext(String host, int port)` (system CA truststore + explicitly trusted cert for `(host, port)` verified by SHA-256 fingerprint; never trust-all).
  - `trustCertificate(...)` & `revokeCertificate(...)` with audit logging.
- [x] **1.4 Admin-Only TLS Trust REST Resource (`com.gnm.resource.TrustedTlsCertificateResource`)**
  - `@RolesAllowed("gnm-admin")`: list, inspect, trust (by host/port + expected SHA-256 fingerprint), revoke.
  - Unit tests: `TlsTrustServiceTest`, `TrustedTlsCertificateResourceTest` (including RBAC 403 checks).

## Stage 2 — Portainer Discovery & Source Management APIs
- [x] **2.1 Pluggable `ContainerSourceProvider` Interface & `PortainerSourceProvider`**
  - `discoverEnvironments`, `discoverWorkloads`, `testConnection`.
  - Uses Java 21 `HttpClient` with `TlsTrustService.buildSslContext(...)`; decrypts API key via `VaultEngine` into `byte[]`/`char[]` and zeroes after use; never logs secrets.
  - Handles untrusted TLS exception cleanly by capturing peer cert info and marking `tls_status = UNTRUSTED_CERT`.
- [x] **2.2 `ContainerSourceResource` & `ContainerRegistryCredentialResource`**
  - CRUD for Portainer sources, environment-to-`PhysicalDevice` linking, Test Connection, dedicated `POST /api/containers/sources/{id}/trust-tls` (`@RolesAllowed("gnm-admin")`).
  - CRUD for registry credentials (host, username, encrypted password/token).
  - Unit tests: `PortainerSourceProviderTest`, `ContainerSourceResourceTest`.

## Stage 3 — OCI Registry Inspection in `gnm-pkg-worker`
- [x] **3.1 OpenAPI Contract Update (`contracts/pkg-worker-v1.openapi.yaml`)**
  - Add `POST /v1/oci/check-updates` and `oci_registry_v1` capability.
- [x] **3.2 Go OCI Inspector (`gnm-pkg-worker/internal/oci/`)**
  - Add `github.com/google/go-containerregistry` to `gnm-pkg-worker/go.mod`.
  - Digest comparison, SemVer tag discovery + flavor suffix preservation, prerelease filtering, OCI image config label extraction, custom trusted PEM support, immediate secret zeroing.
  - Go unit tests (`go test ./internal/oci/...`).
- [x] **3.3 Java `PkgWorkerClient` OCI Method**
  - Add `checkOciUpdates(...)` and DTOs in `WorkerContractDtos`.

## Stage 4 — Changelogs, Orchestrator, Scheduler & Update APIs
- [x] **4.1 `ChangelogService` (`com.gnm.containers.changelog`)**
  - Repo resolution (OCI `org.opencontainers.image.source`, `ghcr.io` mapping, `container_image_repo_override`).
  - GitHub Releases API & GitLab Releases API client (with optional PAT from `VaultEngine`), intermediate release aggregation, PostgreSQL cache, compare URL fallback.
- [x] **4.2 `ContainerUpdateOrchestrator` & `ContainerUpdateScheduler`**
  - Orchestrates Portainer discovery → `gnm-pkg-worker` OCI check → `ChangelogService` → persists `ContainerAvailableUpdate`.
  - Default 6h schedule + per-source cron override + deduplicated summary notification via `NotificationDispatcher`.
- [x] **4.3 `ContainerUpdateResource`**
  - Fleet-wide container/updates query, per-device query, manual Check Now, ignore/pin update actions, repo override CRUD.
  - Unit tests: `ChangelogServiceTest`, `ContainerUpdateOrchestratorTest`, `ContainerUpdateResourceTest`.

## Stage 5 — Frontend UI
- [x] **5.1 API Client & Types (`frontend/src/lib/api/containers.ts`)**
- [x] **5.2 Fleet-Wide Containers & Updates Page (`frontend/src/pages/ContainersPage.tsx`)**
  - Sources panel (Add/Edit Portainer, Test Connection, blocked self-signed cert banner with **admin-only "Trust Certificate"** button, environment → device linking, Trusted Certificates list/revoke).
  - Updates table with `PATCH`/`MINOR`/`MAJOR`/`DIGEST` badges, filters, ignore/pin controls, and Markdown Changelog drawer (showing all intermediate releases + manual repo override).
- [x] **5.3 `DeviceDetail` Containers Tab (`frontend/src/components/device/DeviceContainersTab.tsx`)**
- [x] **5.4 Sidebar Navigation & Routing (`Layout.tsx`, `App.tsx`)**
  - Verify with `cd frontend && npx tsc -b` and `npx eslint`.

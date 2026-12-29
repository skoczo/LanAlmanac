# LanAlmanac

[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=skoczo_LanAlmanac&metric=alert_status)](https://sonarcloud.io/summary/overall_code?id=skoczo_LanAlmanac)
[![Security Rating](https://sonarcloud.io/api/project_badges/measure?project=skoczo_LanAlmanac&metric=security_rating)](https://sonarcloud.io/summary/overall_code?id=skoczo_LanAlmanac)
[![Bugs](https://sonarcloud.io/api/project_badges/measure?project=skoczo_LanAlmanac&metric=bugs)](https://sonarcloud.io/summary/overall_code?id=skoczo_LanAlmanac)
[![Vulnerabilities](https://sonarcloud.io/api/project_badges/measure?project=skoczo_LanAlmanac&metric=vulnerabilities)](https://sonarcloud.io/summary/overall_code?id=skoczo_LanAlmanac)

LanAlmanac (formerly GreatNetworkManager) is an open-source, self-hosted LAN management and network observability platform. It is engineered as a **core modular monolith** (`gnm-app`, Java 21 / Quarkus + React 19 SPA) paired with a stateless remote execution worker (`gnm-pkg-worker`, Go 1.23+) for agentless package, vulnerability, and patch management over SSH.

---

## 🛠️ System Requirements

* **Docker & Docker Compose v2+** (for TimescaleDB, `pkg_worker`, and test SSH nodes)
* **Java SDK 21** (LTS; required for local backend development)
* **Node.js 22+** and `npm` (required for local frontend development)
* **Go 1.23+** (required if running or testing `gnm-pkg-worker` locally outside Docker)

---

## 🚀 Local Development Setup

### Step 1: Start Supporting Services
Start TimescaleDB (PostgreSQL 16) and the SSH test lab containers:
```bash
docker compose up -d
```
* **PostgreSQL (TimescaleDB)**: Port `5432` (`gnm` / `gnmpassword`)
* **Package Worker (`pkg_worker`)**: Runs on the internal `ne_lab` Docker network (`:8081`, no host port published)
* **Test Node Lab**: `ubuntu_ne`, `centos_ne`, and `alpine_ne` SSH targets on `172.28.0.0/24`

> **Tip (Local Worker):** Because `pkg_worker` in `docker-compose.yml` has no host port published, when running `gnm-app` on your host via `quarkusDev` you can run `gnm-pkg-worker` locally (`cd gnm-pkg-worker && GNM_PKG_WORKER_AUTH_SECRET=dev-only-local-pkg-worker-secret-32b! go run ./cmd/worker`) or point `GNM_PKG_WORKER_BASE_URL` at your worker instance.

### Step 2: Run Quarkus Backend in Dev Mode
```bash
GNM_AUTH_LOCAL_PASSWORD=devadmin GNM_VAULT_PASSWORD=my_secure_passcode ./gradlew :gnm-app:quarkusDev
```
* **Admin Password**: Set `GNM_AUTH_LOCAL_PASSWORD` on first boot (if omitted, a one-time random password is generated and printed in the startup logs, with `mustChangePassword=true`).
* **Vault Password**: Required for Credential Vault envelope encryption (AES-256-GCM + Argon2id). Can be passed via `GNM_VAULT_PASSWORD` or entered in the Web GUI.
* **JWT Signing Keys**: Automatically generated as an RSA 2048-bit keypair in `./keys` on first boot.
* **Database Migrations**: Flyway automatically applies migrations (`V1` through `V36`).
* **REST API Port**: Listens at `http://localhost:8080`.

### Step 3: Start React Frontend
In a separate terminal:
```bash
cd frontend
npm install
npm run dev
```
* **Vite Port**: Listens at `http://localhost:5173` and proxies `/api` and `/ws` endpoints to Quarkus on port `8080`.

### Step 4: Login to the Dashboard
Open **[http://localhost:5173](http://localhost:5173)** and sign in with `admin` and the password configured in `GNM_AUTH_LOCAL_PASSWORD` (or the one-time password from the backend startup log).

---

## 🧪 Testing, Formatting & Quality Checks

### Backend (`gnm-app`)
```bash
# Format Java code with Spotless (required before committing backend changes)
./gradlew spotlessApply

# Compile check
./gradlew :gnm-app:compileJava

# Run a targeted test class
./gradlew :gnm-app:test --tests "*VaultEngineTest"

# Run all unit/integration tests (excluding @Tag("e2e"))
./gradlew :gnm-app:test

# Include E2E tests
./gradlew :gnm-app:test -PincludeE2E

# Run Checkstyle, PMD, and static analysis
./gradlew detectBackendIssues
```
*(If your host defaults to a different JDK, prefix `./gradlew` with `JAVA_HOME=/path/to/jdk-21`.)*

### Package Worker (`gnm-pkg-worker`)
```bash
cd gnm-pkg-worker
go vet ./...
go test -race -cover ./...
```

### Frontend (`frontend`)
```bash
cd frontend
npm run build          # TypeScript check (tsc -b) + Vite production build
npm run lint           # ESLint
npm run format:check   # Prettier check (npm run format to fix)
npm test               # Vitest unit tests
npm run test:e2e       # Playwright E2E tests
```
Or from the repo root:
```bash
./gradlew detectFrontendIssues
./gradlew detectAllIssues
```

### Full Stack Test Suite
```bash
./run_tests.sh
```
*(Builds container images, starts the stack, and runs the full test suite — slow; prefer targeted tests during iteration.)*

---

## 📦 Production Deployment (Docker Compose)

Pre-built Docker images are published to GitHub Container Registry (`ghcr.io`):
* `ghcr.io/skoczo/lanalmanac` (Quarkus core + embedded React SPA)
* `ghcr.io/skoczo/lanalmanac-pkg-worker` (Stateless Go SSH package worker)

### 1. Prepare Environment Configuration
Copy `.env.example` to `.env` and set required secrets (`POSTGRES_PASSWORD`, `GNM_PKG_WORKER_AUTH_SECRET` >= 32 chars, and optionally `GNM_AUTH_LOCAL_PASSWORD`, `GNM_VAULT_PASSWORD`, `GNM_HTTPS_KEYSTORE_PASSWORD`).

### 2. Deploy with Docker Compose
```bash
docker compose -f docker-compose.prod.yml up -d
```
With `GNM_HTTPS_ENABLED=true` (the default in `docker-compose.prod.yml`), the application is served at:
👉 **`https://<server-ip>:8787`**

### 3. Testing Development Branch Images
To test branch builds, set the image tags in `.env`:
```bash
GNM_APP_IMAGE=ghcr.io/skoczo/lanalmanac:dev-agentless-package-management
GNM_PKG_WORKER_IMAGE=ghcr.io/skoczo/lanalmanac-pkg-worker:dev-agentless-package-management
```
Then pull and restart:
```bash
docker compose -f docker-compose.prod.yml pull
docker compose -f docker-compose.prod.yml up -d
```

---

## 🛡️ Agentless Package, Vulnerability & Patch Management

LanAlmanac performs agentless remote package management for Linux/POSIX hosts over SSH without installing agents on managed nodes:
* **Package Inventory**: Inspects installed packages using configurable OS profiles (`apt`, `dnf`, `apk`, `pacman`, `zypper`, custom).
* **Vulnerability Assessment**: Correlates installed package versions with OSV.dev advisories, computing CVSS scores and severities.
* **SBOM Export**: Exports device software bill of materials in CycloneDX 1.5 JSON format.
* **Update Detection**: Identifies pending security and general updates.
* **Live Patch Execution**: Streams real-time patch output over SSE with SSH host-key TOFU verification and privilege controls (`NONE`, `SUDO_NOPASSWD`, `SUDO_PASSWORD`).
* **Automated Cron Scheduling**: Per-device automated update check and inventory refresh schedules.

---

## 🏗️ Building Container Images Locally

```bash
# Main application (Frontend + Quarkus Backend)
docker build -t lanalmanac:latest .

# Stateless Go package worker
docker build -t lanalmanac-pkg-worker:latest -f gnm-pkg-worker/Dockerfile ./gnm-pkg-worker
```

---

## 📂 Project Structure

* [gnm-app/](file:///workspaces/GreatNetworkManager/gnm-app) — Java 21 Quarkus modular monolith
  * `src/main/java/com/gnm/model/` — Panache entities (Devices, Identities, Credentials, ThreatEvents)
  * `src/main/java/com/gnm/resource/` — JAX-RS REST endpoints and WebSocket handlers
  * `src/main/java/com/gnm/pkgmgmt/` — Agentless package inventory, updates, vulnerability assessment, scheduling, and patch job orchestration
  * `src/main/java/com/gnm/service/` — Core services including `VaultEngine` (AES-256-GCM + Argon2id) and `BackupService`
  * `src/main/java/com/gnm/auth/` & `audit/` — Authentication, OIDC resolver, access control, and audit logging
  * `src/main/java/com/gnm/discovery/` & `fingerprint/` — Passive/active network discovery and device fingerprinting
* [gnm-pkg-worker/](file:///workspaces/GreatNetworkManager/gnm-pkg-worker) — Stateless Go 1.23+ remote execution worker
  * `internal/auth/` — HMAC-SHA256 request authentication middleware
  * `internal/sshclient/` — SSH client with TOFU host-key verification
  * `internal/parsers/`, `internal/updates/`, `internal/patcher/` — Generic output parsing, update checks, and streaming patch execution
  * `internal/httpapi/` — Versioned `v1` HTTP/NDJSON handlers and TLS 1.3 setup
* [frontend/](file:///workspaces/GreatNetworkManager/frontend) — React 19 + Vite + TypeScript dashboard
  * `src/pages/` — Application pages (Devices, Vulnerabilities, Topology, Settings, `OsProfilesSettingsTab.tsx`)
  * `src/components/device/` & `src/components/packages/` — Device detail tabs, package/update/vulnerability tables, and live patch modal
* [contracts/](file:///workspaces/GreatNetworkManager/contracts) — OpenAPI 3.1 contract (`pkg-worker-v1.openapi.yaml`)
* [plans/](file:///workspaces/GreatNetworkManager/plans) & [docs/](file:///workspaces/GreatNetworkManager/docs) — Implementation plans, architectural specs, and progress docs

# Upgrading GreatNetworkManager (Live Home-Lab & Production Guide)

This guide covers safely upgrading an existing live **GreatNetworkManager / NetAlmanac** installation (Docker Compose or Kubernetes) across schema, security, and worker contract changes without losing device inventory, vault credentials, or history.

## What Changed in Hardened Releases
1. **Stateful Data Preservation:** Flyway migrations (`V1`..`V35+`) are strictly additive or forward-only. Existing `physical_device`, `network_identity`, `credential`, and `.vault_master` key material stay intact. Out-of-scope discovered hosts are **never** auto-deleted at startup — admins review and explicitly confirm purges in the UI.
2. **Mandatory Encrypted Worker Transport (Option 2 — TLS 1.3 + Cert Pinning + Nonces):**
   - `gnm-pkg-worker` serves TLS 1.3 automatically (auto-generating an ephemeral/self-signed ECDSA P-256 cert if no `GNM_PKG_WORKER_TLS_CERT`/`KEY` is provided) and signs its certificate fingerprint via `X-GNM-Cert-Proof` using the shared `GNM_PKG_WORKER_AUTH_SECRET`.
   - `GNM_PKG_WORKER_BASE_URL` defaults to `https://pkg-worker:8081` (`GNM_PKG_WORKER_REQUIRE_TLS=true`, `GNM_PKG_WORKER_TLS_MODE=pin`).
3. **Scoped RBAC (`AccessPolicy`):**
   - `gnm-admin` retains implicit `ALL` access.
   - Non-admin users (`gnm-operator`, `gnm-viewer`) are deny-by-default until granted device/group/`ALL` access under **Settings → Access Control**.
4. **Scheduled Backups (`GNM_BACKUP_KEY`):**
   - Automated backups use a dedicated `GNM_BACKUP_KEY` env/secret independent of the Credential Vault master key, allowing backups to run even while the Vault is sealed.
5. **Authentication & Session Hygiene:**
   - First boot without `GNM_AUTH_LOCAL_PASSWORD` generates a one-time random bootstrap password logged once (`ADMIN BOOTSTRAP PASSWORD`).

## Pre-Upgrade Checklist
1. Run the non-destructive pre-flight verification script:
   ```bash
   ./scripts/migrate-live.sh --env-file .env
   ```
2. Ensure `.env` defines strong values (`>= 32 chars`) for:
   - `POSTGRES_PASSWORD`
   - `GNM_PKG_WORKER_AUTH_SECRET` (identical on `lanalmanac-app` and `pkg-worker`)
   - `GNM_BACKUP_KEY` (if enabling GUI scheduled encrypted backups)
3. Take an encrypted `.gnmbak` backup from **Settings → Backup & Restore** (or let `migrate-live.sh --backup` create a PostgreSQL `pg_dump` snapshot).
4. Verify your existing `/app/keys` persistent volume (`lanalmanac_keys`) is preserved; **never** delete `.vault_master` during upgrade.

## Zero-Surprise Upgrade Steps (Docker Compose)
```bash
# 1. Pre-flight check & database snapshot
./scripts/migrate-live.sh --env-file .env --backup

# 2. Pull or rebuild images
docker compose -f docker-compose.prod.yml pull
# Or if building locally: docker compose -f docker-compose.prod.yml build

# 3. Roll forward database + worker + app
docker compose -f docker-compose.prod.yml up -d --remove-orphans

# 4. Verify health & Flyway status
curl -fsS https://localhost:8787/q/health/ready
```

## Upgrading Existing Non-Admin Users
If you previously created non-admin `gnm-operator` or `gnm-viewer` accounts, log in as `gnm-admin` after upgrading and assign their device/group grants under **Settings → Access Control** (e.g., create Device Groups or grant `ALL` / group scope).

## Rollback Plan
1. Stop containers: `docker compose -f docker-compose.prod.yml down`
2. Restore the pre-upgrade `.gnmbak` or PostgreSQL dump taken in step 1 into your volume before restarting the previous image tag.


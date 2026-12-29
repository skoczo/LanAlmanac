-- Container Image Updates, Release Notes & Fail-Closed TLS Certificate Trust (Portainer v1, K8s-ready)

CREATE TABLE trusted_tls_certificate (
    id                  UUID PRIMARY KEY,
    host                VARCHAR(255) NOT NULL,
    port                INTEGER NOT NULL,
    sha256_fingerprint  VARCHAR(128) NOT NULL,
    pem_certificate     TEXT NOT NULL,
    subject_dn          VARCHAR(512),
    issuer_dn           VARCHAR(512),
    sans                TEXT,
    not_before          TIMESTAMPTZ,
    not_after           TIMESTAMPTZ,
    trusted_by          VARCHAR(128) NOT NULL,
    trusted_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (host, port, sha256_fingerprint)
);

CREATE INDEX idx_trusted_tls_host_port ON trusted_tls_certificate(host, port);

CREATE TABLE container_source (
    id                          UUID PRIMARY KEY,
    name                        VARCHAR(128) NOT NULL,
    source_type                 VARCHAR(32) NOT NULL,
    base_url                    VARCHAR(512) NOT NULL,
    encrypted_secret            BYTEA,
    secret_nonce                BYTEA,
    include_stopped             BOOLEAN NOT NULL DEFAULT FALSE,
    cron_schedule               VARCHAR(64) NOT NULL DEFAULT '0 */6 * * *',
    next_run_at                 TIMESTAMPTZ,
    enabled                     BOOLEAN NOT NULL DEFAULT TRUE,
    tls_status                  VARCHAR(32) NOT NULL DEFAULT 'UNKNOWN',
    untrusted_cert_fingerprint  VARCHAR(128),
    untrusted_cert_subject      VARCHAR(512),
    untrusted_cert_issuer       VARCHAR(512),
    untrusted_cert_sans         TEXT,
    untrusted_cert_not_before   TIMESTAMPTZ,
    untrusted_cert_not_after    TIMESTAMPTZ,
    last_error                  TEXT,
    last_checked_at             TIMESTAMPTZ,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_container_source_next_run ON container_source(next_run_at) WHERE enabled = TRUE;

CREATE TABLE container_environment (
    id                  UUID PRIMARY KEY,
    source_id           UUID NOT NULL REFERENCES container_source(id) ON DELETE CASCADE,
    external_id         VARCHAR(128) NOT NULL,
    name                VARCHAR(255) NOT NULL,
    environment_type    VARCHAR(32) NOT NULL DEFAULT 'DOCKER',
    endpoint_url        VARCHAR(512),
    physical_device_id  UUID REFERENCES physical_device(id) ON DELETE SET NULL,
    last_seen_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (source_id, external_id)
);

CREATE INDEX idx_container_env_device ON container_environment(physical_device_id);

CREATE TABLE container_registry_credential (
    id                  UUID PRIMARY KEY,
    registry_host       VARCHAR(255) NOT NULL UNIQUE,
    username            VARCHAR(255),
    encrypted_secret    BYTEA NOT NULL,
    secret_nonce        BYTEA NOT NULL,
    enabled             BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE container_workload (
    id                      UUID PRIMARY KEY,
    environment_id          UUID NOT NULL REFERENCES container_environment(id) ON DELETE CASCADE,
    external_id             VARCHAR(255) NOT NULL,
    name                    VARCHAR(255) NOT NULL,
    namespace               VARCHAR(255),
    workload_kind           VARCHAR(32) NOT NULL DEFAULT 'CONTAINER',
    image_reference         VARCHAR(512) NOT NULL,
    image_repository        VARCHAR(512) NOT NULL,
    image_tag               VARCHAR(128) NOT NULL,
    image_digest            VARCHAR(128),
    current_version         VARCHAR(128),
    oci_source_url          VARCHAR(512),
    state                   VARCHAR(32) NOT NULL DEFAULT 'running',
    pin_policy              VARCHAR(32) NOT NULL DEFAULT 'ALL_STABLE',
    ignored_target_version  VARCHAR(128),
    last_seen_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (environment_id, external_id)
);

CREATE INDEX idx_container_workload_env ON container_workload(environment_id);
CREATE INDEX idx_container_workload_repo ON container_workload(image_repository);

CREATE TABLE container_available_update (
    id                      UUID PRIMARY KEY,
    workload_id             UUID NOT NULL UNIQUE REFERENCES container_workload(id) ON DELETE CASCADE,
    current_tag             VARCHAR(128) NOT NULL,
    current_version         VARCHAR(128),
    current_digest          VARCHAR(128),
    target_tag              VARCHAR(128) NOT NULL,
    target_version          VARCHAR(128),
    target_digest           VARCHAR(128),
    update_type             VARCHAR(32) NOT NULL,
    repo_url                VARCHAR(512),
    changelog_url           VARCHAR(512),
    release_notes_markdown  TEXT,
    notified_target         VARCHAR(255),
    checked_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_container_update_type ON container_available_update(update_type);

CREATE TABLE container_image_repo_override (
    id                  UUID PRIMARY KEY,
    image_repository    VARCHAR(512) NOT NULL UNIQUE,
    vcs_provider        VARCHAR(32) NOT NULL,
    repo_url            VARCHAR(512) NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE container_release_notes_cache (
    id              UUID PRIMARY KEY,
    vcs_provider    VARCHAR(32) NOT NULL,
    repo_slug       VARCHAR(255) NOT NULL,
    tag_name        VARCHAR(128) NOT NULL,
    release_name    VARCHAR(255),
    body_markdown   TEXT,
    html_url        VARCHAR(512),
    published_at    TIMESTAMPTZ,
    fetched_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (vcs_provider, repo_slug, tag_name)
);

CREATE INDEX idx_release_notes_cache_repo ON container_release_notes_cache(vcs_provider, repo_slug);

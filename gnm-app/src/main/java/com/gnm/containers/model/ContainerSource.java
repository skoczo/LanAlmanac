package com.gnm.containers.model;

import com.fasterxml.jackson.annotation.JsonIgnore;
import io.quarkus.hibernate.orm.panache.PanacheEntityBase;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "container_source")
public class ContainerSource extends PanacheEntityBase {

    @Id @GeneratedValue public UUID id;

    @Column(name = "name", nullable = false, length = 128)
    public String name;

    @Enumerated(EnumType.STRING)
    @Column(name = "source_type", nullable = false, length = 32)
    public ContainerSourceType sourceType = ContainerSourceType.PORTAINER;

    @Column(name = "base_url", nullable = false, length = 512)
    public String baseUrl;

    @JsonIgnore
    @Column(name = "encrypted_secret")
    public byte[] encryptedSecret;

    @JsonIgnore
    @Column(name = "secret_nonce")
    public byte[] secretNonce;

    @Column(name = "include_stopped", nullable = false)
    public boolean includeStopped = false;

    @Column(name = "cron_schedule", nullable = false, length = 64)
    public String cronSchedule = "0 */6 * * *";

    @Column(name = "next_run_at")
    public Instant nextRunAt;

    @Column(name = "enabled", nullable = false)
    public boolean enabled = true;

    @Enumerated(EnumType.STRING)
    @Column(name = "tls_status", nullable = false, length = 32)
    public TlsVerificationStatus tlsStatus = TlsVerificationStatus.UNKNOWN;

    @Column(name = "untrusted_cert_fingerprint", length = 128)
    public String untrustedCertFingerprint;

    @Column(name = "untrusted_cert_subject", length = 512)
    public String untrustedCertSubject;

    @Column(name = "untrusted_cert_issuer", length = 512)
    public String untrustedCertIssuer;

    @Column(name = "untrusted_cert_sans", columnDefinition = "TEXT")
    public String untrustedCertSans;

    @Column(name = "untrusted_cert_not_before")
    public Instant untrustedCertNotBefore;

    @Column(name = "untrusted_cert_not_after")
    public Instant untrustedCertNotAfter;

    @Column(name = "last_error", columnDefinition = "TEXT")
    public String lastError;

    @Column(name = "last_checked_at")
    public Instant lastCheckedAt;

    @Column(name = "created_at", nullable = false)
    public Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    public Instant updatedAt = Instant.now();
}

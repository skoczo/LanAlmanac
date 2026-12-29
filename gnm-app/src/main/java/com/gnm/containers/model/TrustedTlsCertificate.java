package com.gnm.containers.model;

import io.quarkus.hibernate.orm.panache.PanacheEntityBase;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "trusted_tls_certificate")
public class TrustedTlsCertificate extends PanacheEntityBase {

    @Id @GeneratedValue public UUID id;

    @Column(name = "host", nullable = false, length = 255)
    public String host;

    @Column(name = "port", nullable = false)
    public int port;

    @Column(name = "sha256_fingerprint", nullable = false, length = 128)
    public String sha256Fingerprint;

    @Column(name = "pem_certificate", nullable = false, columnDefinition = "TEXT")
    public String pemCertificate;

    @Column(name = "subject_dn", length = 512)
    public String subjectDn;

    @Column(name = "issuer_dn", length = 512)
    public String issuerDn;

    @Column(name = "sans", columnDefinition = "TEXT")
    public String sans;

    @Column(name = "not_before")
    public Instant notBefore;

    @Column(name = "not_after")
    public Instant notAfter;

    @Column(name = "trusted_by", nullable = false, length = 128)
    public String trustedBy;

    @Column(name = "trusted_at", nullable = false)
    public Instant trustedAt = Instant.now();
}

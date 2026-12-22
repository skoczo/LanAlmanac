package com.gnm.audit;

import io.quarkus.hibernate.orm.panache.PanacheEntityBase;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

/** Immutable append-only audit record for security and administrative actions. */
@Entity
@Table(name = "audit_event")
public class AuditEvent extends PanacheEntityBase {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    public UUID id;

    @Column(nullable = false)
    public Instant at;

    @Column(nullable = false, length = 128)
    public String actor;

    @Column(name = "actor_roles", length = 256)
    public String actorRoles;

    @Column(name = "source_ip", length = 64)
    public String sourceIp;

    @Column(name = "request_id", length = 64)
    public String requestId;

    @Column(nullable = false, length = 64)
    public String action;

    @Column(name = "target_type", length = 64)
    public String targetType;

    @Column(name = "target_id", length = 128)
    public String targetId;

    @Column(nullable = false, length = 16)
    public String outcome;

    @Column(name = "error_code", length = 64)
    public String errorCode;

    @Column(columnDefinition = "TEXT")
    public String details;
}

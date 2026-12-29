package com.gnm.containers.model;

import io.quarkus.hibernate.orm.panache.PanacheEntityBase;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "container_workload")
public class ContainerWorkload extends PanacheEntityBase {

    @Id @GeneratedValue public UUID id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "environment_id", nullable = false)
    public ContainerEnvironment environment;

    @Column(name = "external_id", nullable = false, length = 255)
    public String externalId;

    @Column(name = "name", nullable = false, length = 255)
    public String name;

    @Column(name = "namespace", length = 255)
    public String namespace;

    @Column(name = "workload_kind", nullable = false, length = 32)
    public String workloadKind = "CONTAINER";

    @Column(name = "image_reference", nullable = false, length = 512)
    public String imageReference;

    @Column(name = "image_repository", nullable = false, length = 512)
    public String imageRepository;

    @Column(name = "image_tag", nullable = false, length = 128)
    public String imageTag;

    @Column(name = "image_digest", length = 128)
    public String imageDigest;

    @Column(name = "current_version", length = 128)
    public String currentVersion;

    @Column(name = "oci_source_url", length = 512)
    public String ociSourceUrl;

    @Column(name = "state", nullable = false, length = 32)
    public String state = "running";

    @Enumerated(EnumType.STRING)
    @Column(name = "pin_policy", nullable = false, length = 32)
    public ContainerPinPolicy pinPolicy = ContainerPinPolicy.ALL_STABLE;

    @Column(name = "ignored_target_version", length = 128)
    public String ignoredTargetVersion;

    @Column(name = "last_seen_at", nullable = false)
    public Instant lastSeenAt = Instant.now();
}

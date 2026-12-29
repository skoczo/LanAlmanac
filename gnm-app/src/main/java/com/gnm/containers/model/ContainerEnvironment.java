package com.gnm.containers.model;

import com.gnm.model.PhysicalDevice;
import io.quarkus.hibernate.orm.panache.PanacheEntityBase;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "container_environment")
public class ContainerEnvironment extends PanacheEntityBase {

    @Id @GeneratedValue public UUID id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "source_id", nullable = false)
    public ContainerSource source;

    @Column(name = "external_id", nullable = false, length = 128)
    public String externalId;

    @Column(name = "name", nullable = false, length = 255)
    public String name;

    @Column(name = "environment_type", nullable = false, length = 32)
    public String environmentType = "DOCKER";

    @Column(name = "endpoint_url", length = 512)
    public String endpointUrl;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "physical_device_id")
    public PhysicalDevice physicalDevice;

    @Column(name = "last_seen_at", nullable = false)
    public Instant lastSeenAt = Instant.now();
}

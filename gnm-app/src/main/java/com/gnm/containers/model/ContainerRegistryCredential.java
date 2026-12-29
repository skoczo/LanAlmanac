package com.gnm.containers.model;

import com.fasterxml.jackson.annotation.JsonIgnore;
import io.quarkus.hibernate.orm.panache.PanacheEntityBase;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "container_registry_credential")
public class ContainerRegistryCredential extends PanacheEntityBase {

    @Id @GeneratedValue public UUID id;

    @Column(name = "registry_host", nullable = false, unique = true, length = 255)
    public String registryHost;

    @Column(name = "username", length = 255)
    public String username;

    @JsonIgnore
    @Column(name = "encrypted_secret", nullable = false)
    public byte[] encryptedSecret;

    @JsonIgnore
    @Column(name = "secret_nonce", nullable = false)
    public byte[] secretNonce;

    @Column(name = "enabled", nullable = false)
    public boolean enabled = true;

    @Column(name = "created_at", nullable = false)
    public Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    public Instant updatedAt = Instant.now();
}

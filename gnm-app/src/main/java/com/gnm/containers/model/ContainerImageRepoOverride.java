package com.gnm.containers.model;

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
@Table(name = "container_image_repo_override")
public class ContainerImageRepoOverride extends PanacheEntityBase {

    @Id @GeneratedValue public UUID id;

    @Column(name = "image_repository", nullable = false, unique = true, length = 512)
    public String imageRepository;

    @Enumerated(EnumType.STRING)
    @Column(name = "vcs_provider", nullable = false, length = 32)
    public VcsProvider vcsProvider;

    @Column(name = "repo_url", nullable = false, length = 512)
    public String repoUrl;

    @Column(name = "updated_at", nullable = false)
    public Instant updatedAt = Instant.now();
}

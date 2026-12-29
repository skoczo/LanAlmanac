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
@Table(name = "container_release_notes_cache")
public class ContainerReleaseNotesCache extends PanacheEntityBase {

    @Id @GeneratedValue public UUID id;

    @Enumerated(EnumType.STRING)
    @Column(name = "vcs_provider", nullable = false, length = 32)
    public VcsProvider vcsProvider;

    @Column(name = "repo_slug", nullable = false, length = 255)
    public String repoSlug;

    @Column(name = "tag_name", nullable = false, length = 128)
    public String tagName;

    @Column(name = "release_name", length = 255)
    public String releaseName;

    @Column(name = "body_markdown", columnDefinition = "TEXT")
    public String bodyMarkdown;

    @Column(name = "html_url", length = 512)
    public String htmlUrl;

    @Column(name = "published_at")
    public Instant publishedAt;

    @Column(name = "fetched_at", nullable = false)
    public Instant fetchedAt = Instant.now();
}

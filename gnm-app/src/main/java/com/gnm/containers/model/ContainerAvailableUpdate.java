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
import jakarta.persistence.OneToOne;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "container_available_update")
public class ContainerAvailableUpdate extends PanacheEntityBase {

    @Id @GeneratedValue public UUID id;

    @OneToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "workload_id", nullable = false, unique = true)
    public ContainerWorkload workload;

    @Column(name = "current_tag", nullable = false, length = 128)
    public String currentTag;

    @Column(name = "current_version", length = 128)
    public String currentVersion;

    @Column(name = "current_digest", length = 128)
    public String currentDigest;

    @Column(name = "target_tag", nullable = false, length = 128)
    public String targetTag;

    @Column(name = "target_version", length = 128)
    public String targetVersion;

    @Column(name = "target_digest", length = 128)
    public String targetDigest;

    @Enumerated(EnumType.STRING)
    @Column(name = "update_type", nullable = false, length = 32)
    public ContainerUpdateType updateType;

    @Column(name = "repo_url", length = 512)
    public String repoUrl;

    @Column(name = "changelog_url", length = 512)
    public String changelogUrl;

    @Column(name = "release_notes_markdown", columnDefinition = "TEXT")
    public String releaseNotesMarkdown;

    @Column(name = "notified_target", length = 255)
    public String notifiedTarget;

    @Column(name = "checked_at", nullable = false)
    public Instant checkedAt = Instant.now();
}

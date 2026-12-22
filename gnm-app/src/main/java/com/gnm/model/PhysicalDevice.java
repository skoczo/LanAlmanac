package com.gnm.model;

import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import com.gnm.model.enums.ManagementState;
import com.gnm.pkgmgmt.profile.OsProfile;
import io.quarkus.hibernate.orm.panache.PanacheEntityBase;
import jakarta.persistence.*;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

@Entity
@Table(name = "physical_device")
public class PhysicalDevice extends PanacheEntityBase {

    @Id @GeneratedValue public UUID id;

    @Column(name = "display_name", nullable = false)
    public String displayName;

    @Enumerated(EnumType.STRING)
    @Column(name = "device_type")
    public DeviceType deviceType;

    @Column(name = "os_family")
    public String osFamily;

    @Column(name = "os_version")
    public String osVersion;

    @Column(name = "manufacturer")
    public String manufacturer;

    @Column(name = "model")
    public String model;

    @Column(name = "location_note")
    public String locationNote;

    @Column(name = "confidence_score")
    public Double confidenceScore = 1.0;

    @Column(name = "manually_verified")
    public Boolean manuallyVerified = false;

    @Column(name = "first_seen", nullable = false)
    public Instant firstSeen;

    @Column(name = "last_seen", nullable = false)
    public Instant lastSeen;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false)
    public DeviceStatus status = DeviceStatus.OFFLINE;

    @Enumerated(EnumType.STRING)
    @Column(name = "management_state", nullable = false)
    public ManagementState managementState = ManagementState.DISCOVERED;

    @Enumerated(EnumType.STRING)
    @Column(name = "port_scan_state", nullable = false)
    public com.gnm.model.enums.PortScanState portScanState =
            com.gnm.model.enums.PortScanState.PENDING;

    /**
     * Counts how many consecutive ICMP sweep cycles this device was NOT seen. When this reaches the
     * configured threshold, the device is marked OFFLINE. Reset to 0 on any successful sighting.
     */
    @Column(name = "consecutive_missed_probes", nullable = false)
    public int consecutiveMissedProbes = 0;

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(
            name = "physical_device_labels",
            joinColumns = @JoinColumn(name = "physical_device_id"))
    @Column(name = "label")
    @org.hibernate.annotations.BatchSize(size = 200)
    public Set<String> labels = new HashSet<>();

    @OneToMany(
            mappedBy = "physicalDevice",
            cascade = CascadeType.ALL,
            orphanRemoval = true,
            fetch = FetchType.LAZY)
    @org.hibernate.annotations.BatchSize(size = 200)
    public Set<NetworkIdentity> identities = new HashSet<>();

    @OneToMany(
            mappedBy = "physicalDevice",
            cascade = CascadeType.ALL,
            orphanRemoval = true,
            fetch = FetchType.LAZY)
    @org.hibernate.annotations.BatchSize(size = 200)
    public Set<FingerprintVector> fingerprints = new HashSet<>();

    @OneToMany(
            mappedBy = "physicalDevice",
            cascade = CascadeType.ALL,
            orphanRemoval = true,
            fetch = FetchType.LAZY)
    @org.hibernate.annotations.BatchSize(size = 200)
    public List<Credential> credentials = new ArrayList<>();

    @OneToMany(
            mappedBy = "physicalDevice",
            cascade = CascadeType.ALL,
            orphanRemoval = true,
            fetch = FetchType.LAZY)
    @org.hibernate.annotations.BatchSize(size = 200)
    public Set<NetworkService> services = new HashSet<>();

    @ManyToOne(fetch = FetchType.EAGER)
    @JoinColumn(name = "os_profile_id")
    public OsProfile osProfile;

    @Column(name = "os_profile_pinned", nullable = false)
    public boolean osProfilePinned = false;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "os_facts", columnDefinition = "jsonb")
    public Map<String, String> osFacts;

    @Column(name = "os_detected_at")
    public Instant osDetectedAt;

    @Column(name = "updates_last_checked_at")
    public Instant updatesLastCheckedAt;

    @Column(name = "reboot_required", nullable = false)
    public boolean rebootRequired = false;
}

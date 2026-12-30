package com.gnm.fingerprint;

import com.gnm.model.*;
import com.gnm.model.enums.*;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Event;
import jakarta.inject.Inject;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

@ApplicationScoped
public class DeviceIdentityManager {
    private static final Logger LOG = Logger.getLogger(DeviceIdentityManager.class);

    private static final String DEFAULT_MAC_ZERO = "00:00:00:00:00:00";
    private static final String PHYSICAL_DEVICE_ID = "physicalDevice.id";
    private static final String PHYSICAL_DEVICE_ID_PARAM = "physicalDevice.id = ?1";
    private static final String DEFAULT_MAC_COMPACT = "000000000000";
    private static final String STATUS_ONLINE = "ONLINE";
    private static final long SHARED_MAC_CONCURRENT_WINDOW_SECONDS = 60L;

    private final Event<FingerprintEngine.DeviceEvent> eventBroadcaster;
    private final Event<ThreatEvent> threatBroadcaster;
    private final SimilarityEngine similarityEngine;
    private final DeviceIdentityManager self;
    private final FingerprintEngine fingerprintEngine;
    private final DeviceLivenessManager livenessManager;

    @ConfigProperty(name = "gnm.fingerprint.merge-threshold", defaultValue = "0.75")
    Double mergeThreshold;

    @ConfigProperty(name = "gnm.identity.allow-manual-placeholder", defaultValue = "false")
    boolean allowManualPlaceholder = false;

    private static final int LOCK_STRIPES = 64;
    private final java.util.concurrent.locks.ReentrantLock dbLock =
            new java.util.concurrent.locks.ReentrantLock();
    private final java.util.concurrent.locks.ReentrantLock[] stripeLocks = initStripes();

    private static java.util.concurrent.locks.ReentrantLock[] initStripes() {
        java.util.concurrent.locks.ReentrantLock[] locks =
                new java.util.concurrent.locks.ReentrantLock[LOCK_STRIPES];
        for (int i = 0; i < LOCK_STRIPES; i++) {
            locks[i] = new java.util.concurrent.locks.ReentrantLock();
        }
        return locks;
    }

    public void lock() {
        dbLock.lock();
    }

    public boolean tryLock(long timeout, java.util.concurrent.TimeUnit unit)
            throws InterruptedException {
        return dbLock.tryLock(timeout, unit);
    }

    public void unlock() {
        dbLock.unlock();
    }

    public void lockForKey(String key) {
        int idx = Math.floorMod(key != null ? key.hashCode() : 0, LOCK_STRIPES);
        stripeLocks[idx].lock();
    }

    public boolean tryLockForKey(String key, long timeout, java.util.concurrent.TimeUnit unit)
            throws InterruptedException {
        int idx = Math.floorMod(key != null ? key.hashCode() : 0, LOCK_STRIPES);
        return stripeLocks[idx].tryLock(timeout, unit);
    }

    public void unlockForKey(String key) {
        int idx = Math.floorMod(key != null ? key.hashCode() : 0, LOCK_STRIPES);
        stripeLocks[idx].unlock();
    }

    private static boolean hasCandidateSignals(FingerprintVector candidate) {
        if (candidate == null) {
            return false;
        }
        return (candidate.dhcpOption55 != null && !candidate.dhcpOption55.isBlank())
                || (candidate.dhcpOption60 != null && !candidate.dhcpOption60.isBlank())
                || (candidate.tcpFingerprint != null && !candidate.tcpFingerprint.isBlank())
                || (candidate.mdnsServices != null && !candidate.mdnsServices.isEmpty())
                || (candidate.openPorts != null && !candidate.openPorts.isEmpty())
                || (candidate.httpServerHeader != null && !candidate.httpServerHeader.isBlank())
                || (candidate.tlsJa4 != null && !candidate.tlsJa4.isBlank())
                || (candidate.tlsCertSubject != null && !candidate.tlsCertSubject.isBlank())
                || (candidate.ssdpUsn != null && !candidate.ssdpUsn.isBlank())
                || (candidate.hostname != null && !candidate.hostname.isBlank())
                || (candidate.sshHostKeys != null && !candidate.sshHostKeys.isEmpty());
    }

    private static List<FingerprintVector> findCandidateVectors(FingerprintVector candidate) {
        if (candidate != null) {
            boolean hasHost = candidate.hostname != null && !candidate.hostname.isBlank();
            boolean hasD55 = candidate.dhcpOption55 != null && !candidate.dhcpOption55.isBlank();
            boolean hasD60 = candidate.dhcpOption60 != null && !candidate.dhcpOption60.isBlank();
            boolean hasSsdp = candidate.ssdpUsn != null && !candidate.ssdpUsn.isBlank();
            if (hasHost || hasD55 || hasD60 || hasSsdp) {
                StringBuilder jpql =
                        new StringBuilder(
                                "select distinct f from FingerprintVector f "
                                        + "left join fetch f.physicalDevice d "
                                        + "left join fetch d.identities where (");
                java.util.List<Object> params = new ArrayList<>();
                boolean first = true;
                int idx = 1;
                if (hasHost) {
                    jpql.append("f.hostname = ?").append(idx++);
                    params.add(candidate.hostname);
                    first = false;
                }
                if (hasD55) {
                    if (!first) jpql.append(" or ");
                    jpql.append("f.dhcpOption55 = ?").append(idx++);
                    params.add(candidate.dhcpOption55);
                    first = false;
                }
                if (hasD60) {
                    if (!first) jpql.append(" or ");
                    jpql.append("f.dhcpOption60 = ?").append(idx++);
                    params.add(candidate.dhcpOption60);
                    first = false;
                }
                if (hasSsdp) {
                    if (!first) jpql.append(" or ");
                    jpql.append("f.ssdpUsn = ?").append(idx);
                    params.add(candidate.ssdpUsn);
                }
                jpql.append(")");
                List<FingerprintVector> bucketed =
                        FingerprintVector.find(jpql.toString(), params.toArray()).list();
                if (!bucketed.isEmpty()) {
                    return bucketed;
                }
            }
        }
        return FingerprintVector.find(
                        "select distinct f from FingerprintVector f "
                                + "left join fetch f.physicalDevice d "
                                + "left join fetch d.identities order by f.capturedAt desc")
                .page(io.quarkus.panache.common.Page.of(0, 250))
                .list();
    }

    @jakarta.transaction.Transactional(jakarta.transaction.Transactional.TxType.REQUIRES_NEW)
    protected void saveSightingInTransaction(
            NetworkSighting sighting, FingerprintVector candidate, String resolvedHostname) {
        long txStartNanos = System.nanoTime();
        boolean sightingIsPlaceholder =
                sighting.macAddress == null
                        || sighting.macAddress.equals(DEFAULT_MAC_ZERO)
                        || sighting.macAddress.isEmpty();

        // 2. Look for existing identity (do not match historical non-current placeholder MAC
        // records)
        NetworkIdentity identity = null;
        if (!sightingIsPlaceholder) {
            identity =
                    NetworkIdentity.find(
                                    "select n from NetworkIdentity n join fetch n.physicalDevice where n.ipAddress = ?1 and n.macAddress = ?2",
                                    sighting.ipAddress,
                                    sighting.macAddress)
                            .firstResult();
        }

        if (identity == null) {
            // Check if there is an active identity on this IP first
            NetworkIdentity activeIdOnIp =
                    NetworkIdentity.find(
                                    "select n from NetworkIdentity n join fetch n.physicalDevice where n.ipAddress = ?1 and n.current = true",
                                    sighting.ipAddress)
                            .firstResult();
            if (activeIdOnIp != null) {
                boolean activeIsPlaceholder =
                        activeIdOnIp.macAddress == null
                                || activeIdOnIp.macAddress.equals(DEFAULT_MAC_ZERO)
                                || activeIdOnIp.macAddress.isEmpty();
                boolean derivedMacMatch =
                        isDerivedMacMatch(sighting.macAddress, activeIdOnIp.macAddress);
                boolean allowPlaceholderReuse =
                        sightingIsPlaceholder
                                && (activeIsPlaceholder
                                        || activeIdOnIp.physicalDevice.status
                                                == DeviceStatus.ONLINE);

                // Reuse activeIdOnIp if placeholder (for online/placeholder devices) OR if sighting
                // MAC is derived from active MAC (e.g. VAP / randomized MAC on OpenWrt/Linux)
                if (allowPlaceholderReuse || activeIsPlaceholder || derivedMacMatch) {
                    identity = activeIdOnIp;
                    if (!sightingIsPlaceholder && activeIsPlaceholder) {
                        // ARP scan upgraded a placeholder MAC to a real MAC — record this in the
                        // correlation history.
                        String oldMac = identity.macAddress;
                        identity.macAddress = sighting.macAddress;
                        LOG.info(
                                "MAC address resolved for IP "
                                        + sighting.ipAddress
                                        + ": "
                                        + oldMac
                                        + " -> "
                                        + sighting.macAddress);
                        FingerprintCorrelationEvent macEvent = new FingerprintCorrelationEvent();
                        macEvent.physicalDevice = identity.physicalDevice;
                        macEvent.ipAddress = sighting.ipAddress;
                        macEvent.macAddress = sighting.macAddress;
                        macEvent.hostname = identity.hostname;
                        macEvent.decisionType = "MAC_RESOLVED";
                        macEvent.confidenceScore = 0.9;
                        macEvent.details =
                                "MAC address resolved from ARP scan: "
                                        + sighting.macAddress
                                        + (isGloballyUniqueMac(sighting.macAddress)
                                                ? " (globally unique)"
                                                : " (locally administered / randomized)");
                        macEvent.timestamp = sighting.observedAt;
                        macEvent.persist();
                    }
                }
            }

            if (identity == null) {
                boolean isManual =
                        allowManualPlaceholder || "MANUAL_DISCOVERY".equals(sighting.source);

                boolean hasMetadata =
                        (candidate.hostname != null && !candidate.hostname.isEmpty())
                                || (candidate.dhcpOption55 != null
                                        && !candidate.dhcpOption55.isEmpty())
                                || (candidate.dhcpOption60 != null
                                        && !candidate.dhcpOption60.isEmpty())
                                || (candidate.openPorts != null && !candidate.openPorts.isEmpty())
                                || (candidate.sshHostKeys != null
                                        && !candidate.sshHostKeys.isEmpty());

                boolean isPlaceholderMac =
                        sighting.macAddress == null
                                || sighting.macAddress.isEmpty()
                                || "00:00:00:00:00:00".equals(sighting.macAddress);
                boolean isRandomizedMac =
                        !isPlaceholderMac && !isGloballyUniqueMac(sighting.macAddress);

                // Defer creating NEW physical devices for 0-signal background sightings
                // (placeholder or randomized MAC) until fingerprint metadata arrives.
                // However, a placeholder MAC MUST always be deferred in background scans, because
                // without a MAC we cannot track it across IPs.
                if (!isManual) {
                    if (isPlaceholderMac) {
                        LOG.debug(
                                "Deferring new device creation: placeholder MAC on IP "
                                        + sighting.ipAddress);
                        return;
                    }
                    if (isRandomizedMac && !hasMetadata) {
                        LOG.debug(
                                "Deferring new device creation: 0-signal randomized MAC on IP "
                                        + sighting.ipAddress);
                        return;
                    }
                }
            }
        }

        if (identity != null) {
            PhysicalDevice device = identity.physicalDevice;
            boolean statusChanged = (device.status != DeviceStatus.ONLINE);
            boolean needsIdentityCurrentSync = !Boolean.TRUE.equals(identity.current);
            boolean hasSignals = hasCandidateSignals(candidate);

            // Detect shared / proxy-ARP MACs (e.g. OpenWrt relayd / Wi-Fi repeaters):
            // If this non-current identity is seen again while ANOTHER IP with the same MAC on the
            // same PhysicalDevice is currently active and was also seen within the concurrent
            // window, both IPs are simultaneously live behind one L2 MAC. Split this identity into
            // its own PhysicalDevice instead of flapping `current` back and forth.
            if (needsIdentityCurrentSync
                    && !sightingIsPlaceholder
                    && identity.macAddress != null
                    && identity.ipAddress != null) {
                Instant seenAt = sighting.observedAt != null ? sighting.observedAt : Instant.now();
                Instant concurrentCutoff =
                        seenAt.minusSeconds(SHARED_MAC_CONCURRENT_WINDOW_SECONDS);
                NetworkIdentity concurrentSameMacOtherIp =
                        NetworkIdentity.find(
                                        "physicalDevice.id = ?1 and current = true "
                                                + "and upper(macAddress) = ?2 "
                                                + "and ipAddress <> ?3 "
                                                + "and lastSeen >= ?4",
                                        device.id,
                                        identity.macAddress.toUpperCase(java.util.Locale.ROOT),
                                        identity.ipAddress,
                                        concurrentCutoff)
                                .firstResult();
                if (concurrentSameMacOtherIp != null) {
                    splitSharedMacIdentity(
                            device, identity, sighting, candidate, resolvedHostname, seenAt);
                    return;
                }
            }

            // Fast-path: if the device is already ONLINE, this identity is already current,
            // there are no new fingerprint signals, and DB lastSeen was updated recently (<120s),
            // refresh in-memory liveness only and skip all PostgreSQL row locks/writes.
            if (!statusChanged
                    && !needsIdentityCurrentSync
                    && !hasSignals
                    && device.lastSeen != null
                    && sighting.observedAt != null
                    && !sighting.observedAt.isAfter(device.lastSeen.plusSeconds(120))) {
                livenessManager.recordActivity(sighting.ipAddress);
                return;
            }

            // Canonical lock order: update & flush physical_device BEFORE mutating network_identity
            // so concurrent transactions never deadlock between physical_device and
            // network_identity.
            if (device.managementState != com.gnm.model.enums.ManagementState.MANAGED
                    && (identity.hostname == null || identity.hostname.isEmpty())
                    && resolvedHostname != null
                    && device.displayName.startsWith("Discovered Host ")) {
                device.displayName = resolvedHostname;
            }
            device.status = DeviceStatus.ONLINE;
            device.lastSeen = sighting.observedAt;
            device.consecutiveMissedProbes = 0; // Reset on any successful sighting
            device.persistAndFlush();

            identity.lastSeen = sighting.observedAt;
            if (device.managementState != com.gnm.model.enums.ManagementState.MANAGED
                    && (identity.hostname == null || identity.hostname.isEmpty())
                    && resolvedHostname != null) {
                identity.hostname = resolvedHostname;
            }

            if (needsIdentityCurrentSync || statusChanged) {
                // Keep identities current only if already current on a different interface/MAC and
                // seen recently (within last 30 minutes)
                java.time.Instant recentCutoff =
                        java.time.Instant.now().minus(30, java.time.temporal.ChronoUnit.MINUTES);
                List<NetworkIdentity> allIdentities =
                        NetworkIdentity.find("physicalDevice.id = ?1 order by id asc", device.id)
                                .list();
                for (NetworkIdentity oldId : allIdentities) {
                    boolean sameMac =
                            oldId.macAddress != null
                                    && identity.macAddress != null
                                    && oldId.macAddress.equalsIgnoreCase(identity.macAddress);
                    if (oldId.id.equals(identity.id)
                            || (Boolean.TRUE.equals(oldId.current)
                                    && !sameMac
                                    && oldId.lastSeen != null
                                    && oldId.lastSeen.isAfter(recentCutoff))) {
                        oldId.current = true;
                    } else {
                        oldId.current = false;
                    }
                    oldId.persist();
                }
            }

            if (hasCandidateSignals(candidate)) {
                // Merge matching candidate signals to historical vector
                FingerprintVector historical =
                        FingerprintVector.find("physicalDevice.id = ?1", device.id).firstResult();
                if (historical != null) {
                    fingerprintEngine.checkSignatureMutations(candidate, historical, sighting);
                    fingerprintEngine.mergeVectors(candidate, historical);
                }
            }

            device.persist();
            identity.persist();

            // Enforce IP Uniqueness when status changed or this identity just became current
            if (statusChanged || needsIdentityCurrentSync) {
                enforceIpUniqueness(sighting.ipAddress, device.id);
            }
            livenessManager.recordActivity(sighting.ipAddress);

            long totalTxMs =
                    java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(
                            System.nanoTime() - txStartNanos);
            if (totalTxMs > 500) {
                LOG.warnf(
                        "Slow saveSightingInTransaction (%dms) for ip=%s device=%s statusChanged=%s currentSync=%s hasSignals=%s",
                        totalTxMs,
                        sighting.ipAddress,
                        device.id,
                        statusChanged,
                        needsIdentityCurrentSync,
                        hasSignals);
            }

            if (statusChanged) {
                eventBroadcaster.fireAsync(
                        new FingerprintEngine.DeviceEvent(
                                "STATUS_CHANGE",
                                device.id.toString(),
                                device.displayName,
                                "ONLINE",
                                sighting.ipAddress));
            }
            return;
        }

        // 3b. Phase A: O(1) indexed lookup by exact MAC when sighting MAC is real and not a
        // shared/proxy-ARP MAC (e.g. OpenWrt relayd / Wi-Fi repeater serving multiple live IPs).
        boolean sharedProxyMac =
                !sightingIsPlaceholder
                        && isSharedProxyMac(
                                sighting.macAddress,
                                sighting.ipAddress,
                                resolvedHostname,
                                sighting.observedAt);
        if (!sightingIsPlaceholder && !sharedProxyMac) {
            NetworkIdentity knownByMac =
                    NetworkIdentity.find(
                                    "select n from NetworkIdentity n join fetch n.physicalDevice "
                                            + "where upper(n.macAddress) = ?1 order by n.lastSeen desc",
                                    sighting.macAddress.toUpperCase(java.util.Locale.ROOT))
                            .firstResult();
            if (knownByMac != null && knownByMac.physicalDevice != null) {
                identity = knownByMac;
            }
        }

        // Phase B: Bucketed candidate similarity scan only for unknown or randomized MACs
        List<FingerprintVector> allFingerprints = List.of();
        if (identity == null && !sharedProxyMac) {
            allFingerprints = findCandidateVectors(candidate);
        }
        PhysicalDevice bestMatch = null;
        double bestScore = 0.0;
        List<String> bestDetails = new ArrayList<>();
        boolean matchedViaExactMac = false;

        if (identity != null && identity.physicalDevice != null) {
            bestScore = 1.0;
            bestMatch = identity.physicalDevice;
            matchedViaExactMac = true;
        } else
            for (FingerprintVector hist : allFingerprints) {
                boolean macMismatch = false;
                boolean exactMacMatch = false;
                // Strict Separation Rule: If the candidate MAC is globally unique (permanent
                // hardware),
                // and the historical device has any globally unique MAC that is different, they
                // CANNOT be merged.
                // This ensures two distinct physical devices (e.g. two different laptops) are never
                // conflated.
                // Locally-administered MACs (randomized) are exempt from this rule.
                if (hist.physicalDevice != null && hist.physicalDevice.identities != null) {
                    for (NetworkIdentity id : hist.physicalDevice.identities) {
                        if (isDerivedMacMatch(sighting.macAddress, id.macAddress)) {
                            exactMacMatch = true;
                            break;
                        } else if (isGloballyUniqueMac(sighting.macAddress)
                                && isGloballyUniqueMac(id.macAddress)) {
                            if (!sighting.macAddress.equalsIgnoreCase(id.macAddress)) {
                                macMismatch = true;
                                break;
                            }
                        }
                    }
                }
                if (macMismatch) {
                    continue; // Enforce separate device profile for different globally-unique MACs
                }

                if (exactMacMatch) {
                    bestScore = 1.0;
                    bestMatch = hist.physicalDevice;
                    matchedViaExactMac = true;
                    break;
                }

                SimilarityEngine.SimilarityResult result =
                        similarityEngine.calculateSimilarity(candidate, hist);
                if (result.score > bestScore) {
                    bestScore = result.score;
                    bestDetails = result.details;
                    bestMatch = hist.physicalDevice;
                }
            }

        // 4. Evaluate score thresholds
        if (bestScore >= mergeThreshold && bestMatch != null) {
            LOG.info(
                    "Matching new identity ("
                            + sighting.ipAddress
                            + " / "
                            + sighting.macAddress
                            + ") to existing device: "
                            + bestMatch.displayName
                            + " (Confidence: "
                            + Math.round(bestScore * 100)
                            + "%)");

            // Enforce IP Uniqueness: Deactivate current flag on ANY physical device currently
            // claiming this IP
            enforceIpUniqueness(sighting.ipAddress, bestMatch.id);

            // Auto-merge any existing duplicate PhysicalDevices sharing derived MACs (never for
            // shared/proxy-ARP MACs serving multiple live IPs)
            if (!sharedProxyMac) {
                mergeDuplicateDevices(bestMatch, sighting.macAddress);
            }

            // Deactivate all previous current flags for this device
            List<NetworkIdentity> oldIdentities =
                    NetworkIdentity.list("physicalDevice.id", bestMatch.id);
            for (NetworkIdentity oldId : oldIdentities) {
                oldId.current = false;
                oldId.persist();
            }

            // Merge Identity
            NetworkIdentity newId = new NetworkIdentity();
            newId.physicalDevice = bestMatch;
            newId.ipAddress = sighting.ipAddress;
            newId.macAddress = sighting.macAddress;
            newId.firstSeen = sighting.observedAt;
            newId.lastSeen = sighting.observedAt;
            newId.current = true;
            newId.hostname = resolvedHostname;
            newId.persist();

            boolean statusChanged = (bestMatch.status != DeviceStatus.ONLINE);
            bestMatch.status = DeviceStatus.ONLINE;
            bestMatch.lastSeen = sighting.observedAt;
            bestMatch.consecutiveMissedProbes = 0;
            bestMatch.confidenceScore =
                    (bestMatch.confidenceScore + bestScore) / 2.0; // rolling average

            FingerprintVector historical =
                    FingerprintVector.find("physicalDevice.id = ?1", bestMatch.id).firstResult();
            if (historical != null) {
                fingerprintEngine.checkSignatureMutations(candidate, historical, sighting);
                fingerprintEngine.mergeVectors(candidate, historical);
            }
            bestMatch.persist();
            if (candidate.openPorts != null) {
                try {
                    this.syncNetworkServices(bestMatch, candidate.openPorts);
                } catch (Exception e) {
                    LOG.error("Failed to sync network services for bestMatch " + bestMatch.id, e);
                }
            }

            FingerprintCorrelationEvent correlationEvent = new FingerprintCorrelationEvent();
            correlationEvent.physicalDevice = bestMatch;
            correlationEvent.ipAddress = sighting.ipAddress;
            correlationEvent.macAddress = sighting.macAddress;
            correlationEvent.hostname = candidate.hostname;
            if (matchedViaExactMac) {
                correlationEvent.decisionType = "DIRECT_MATCH";
                correlationEvent.details = "Direct MAC match on " + sighting.macAddress;
            } else {
                correlationEvent.decisionType = "SIMILARITY_MATCH";
                StringBuilder sb = new StringBuilder();
                sb.append("Matched existing device '")
                        .append(bestMatch.displayName)
                        .append("' using Similarity Engine (Score: ")
                        .append(Math.round(bestScore * 100))
                        .append("%)\n\n");
                sb.append("Calculation Breakdown:\n");
                for (String detail : bestDetails) {
                    sb.append(detail).append("\n");
                }
                correlationEvent.details = sb.toString().trim();
            }
            correlationEvent.confidenceScore = bestScore;
            correlationEvent.timestamp = sighting.observedAt;
            correlationEvent.persist();

            livenessManager.recordActivity(sighting.ipAddress);

            if (statusChanged) {
                eventBroadcaster.fireAsync(
                        new FingerprintEngine.DeviceEvent(
                                "STATUS_CHANGE",
                                bestMatch.id.toString(),
                                bestMatch.displayName,
                                "ONLINE",
                                sighting.ipAddress));
            }
        } else {
            GlobalSetting modeSetting = GlobalSetting.findById("APP_MODE");
            String appMode = modeSetting != null ? modeSetting.value : "DISCOVERY";

            if ("DETECTION".equals(appMode)) {
                LOG.warn(
                        "IDS DETECTION MODE: Unknown device detected on network! Generating ThreatEvent.");
                if (!sightingIsPlaceholder) {
                    enforceIpUniqueness(sighting.ipAddress, null);
                }
                Instant now = Instant.now();
                String hostnameLabel =
                        (resolvedHostname != null && !resolvedHostname.isBlank())
                                ? resolvedHostname
                                : "Unknown";
                String desc =
                        "Rogue Device Detected: Unauthorized access attempt from " + hostnameLabel;
                String macVendor = MacVendorLookup.lookupVendor(sighting.macAddress).orElse(null);
                boolean macRandomized = MacVendorLookup.isLocallyAdministered(sighting.macAddress);

                // Deduplicate active rogue alerts by MAC so subsequent sightings (e.g. mDNS/SSDP
                // resolving a hostname or a DHCP IP change) enrich the same alert instead of
                // creating duplicate cards.
                ThreatEvent existingUnresolved = null;
                if (!sightingIsPlaceholder
                        && sighting.macAddress != null
                        && !sighting.macAddress.isBlank()) {
                    existingUnresolved =
                            ThreatEvent.find(
                                            "macAddress = ?1 and resolved = false and description like 'Rogue Device Detected%' order by detectedAt desc",
                                            sighting.macAddress)
                                    .firstResult();
                } else {
                    existingUnresolved =
                            ThreatEvent.find(
                                            "ipAddress = ?1 and macAddress = ?2 and resolved = false and description like 'Rogue Device Detected%' order by detectedAt desc",
                                            sighting.ipAddress, sighting.macAddress)
                                    .firstResult();
                }

                if (existingUnresolved != null) {
                    existingUnresolved.detectedAt = now;
                    if (existingUnresolved.firstSeenAt == null) {
                        existingUnresolved.firstSeenAt = now;
                    }
                    existingUnresolved.sightingCount =
                            Math.max(1, existingUnresolved.sightingCount) + 1;
                    if (sighting.ipAddress != null && !sighting.ipAddress.isBlank()) {
                        existingUnresolved.ipAddress = sighting.ipAddress;
                    }
                    if (!"Unknown".equalsIgnoreCase(hostnameLabel)
                            && existingUnresolved.description != null
                            && existingUnresolved.description.endsWith("from Unknown")) {
                        existingUnresolved.description = desc;
                    }
                    if (existingUnresolved.macVendor == null && macVendor != null) {
                        existingUnresolved.macVendor = macVendor;
                    }
                    existingUnresolved.macRandomized =
                            existingUnresolved.macRandomized || macRandomized;
                    existingUnresolved.evidence =
                            ThreatEvidenceBuilder.mergeEvidence(
                                    existingUnresolved.evidence,
                                    sighting,
                                    candidate,
                                    resolvedHostname,
                                    bestMatch,
                                    bestScore);
                    existingUnresolved.persist();
                    threatBroadcaster.fireAsync(existingUnresolved);
                    return;
                }

                ThreatEvent alreadyResolved =
                        ThreatEvent.find(
                                        "ipAddress = ?1 and macAddress = ?2 and description = ?3 and resolved = true",
                                        sighting.ipAddress,
                                        sighting.macAddress,
                                        desc)
                                .firstResult();
                if (alreadyResolved != null) {
                    return; // Ignore if user already explicitly resolved this rogue device sighting
                }

                ThreatEvent threat = new ThreatEvent();
                threat.severity = "CRITICAL";
                threat.description = desc;
                threat.ipAddress = sighting.ipAddress;
                threat.macAddress = sighting.macAddress;
                threat.detectedAt = now;
                threat.firstSeenAt = now;
                threat.sightingCount = 1;
                threat.macVendor = macVendor;
                threat.macRandomized = macRandomized;
                threat.evidence =
                        ThreatEvidenceBuilder.mergeEvidence(
                                null, sighting, candidate, resolvedHostname, bestMatch, bestScore);
                threat.persist();
                threatBroadcaster.fireAsync(threat);
                return; // Do NOT create device in detection mode!
            }

            // No match -> Create new device
            if (bestMatch != null) {
                LOG.info(
                        String.format(
                                "Creating new physical device for sighting (%s / %s). Best match was '%s' but confidence score (%d%%) was below merge threshold (%d%%).",
                                sighting.ipAddress,
                                sighting.macAddress,
                                bestMatch.displayName,
                                Math.round(bestScore * 100),
                                Math.round(mergeThreshold * 100)));
            } else {
                LOG.info(
                        String.format(
                                "Creating new physical device for sighting (%s / %s). No existing devices had any matching fingerprint features.",
                                sighting.ipAddress, sighting.macAddress));
            }

            // Enforce IP Uniqueness: Deactivate current flag on ANY physical device currently
            // claiming this IP
            enforceIpUniqueness(sighting.ipAddress, null);

            Instant seenAt = sighting.observedAt != null ? sighting.observedAt : Instant.now();
            PhysicalDevice newDevice = new PhysicalDevice();
            newDevice.displayName =
                    resolvedHostname != null
                            ? resolvedHostname
                            : "Discovered Host " + sighting.ipAddress;
            newDevice.deviceType = DeviceType.IOT; // Default type
            newDevice.firstSeen = seenAt;
            newDevice.lastSeen = seenAt;
            newDevice.status = DeviceStatus.ONLINE;
            newDevice.confidenceScore = 1.0;
            newDevice.persistAndFlush();

            NetworkIdentity newId = new NetworkIdentity();
            newId.physicalDevice = newDevice;
            newId.ipAddress = sighting.ipAddress;
            newId.macAddress = sighting.macAddress;
            newId.firstSeen = seenAt;
            newId.lastSeen = seenAt;
            newId.current = true;
            newId.hostname = resolvedHostname;
            newId.persistAndFlush();

            FingerprintVector historical = new FingerprintVector();
            historical.physicalDevice = newDevice;
            historical.dhcpOption55 = candidate.dhcpOption55;
            historical.dhcpOption60 = candidate.dhcpOption60;
            historical.mdnsServices = candidate.mdnsServices;
            historical.openPorts = candidate.openPorts;
            historical.sshHostKeys = candidate.sshHostKeys;
            historical.httpServerHeader = candidate.httpServerHeader;
            historical.tlsJa4 = candidate.tlsJa4;
            historical.tlsCertSubject = candidate.tlsCertSubject;
            historical.ssdpUsn = candidate.ssdpUsn;
            historical.hostname =
                    resolvedHostname; // Persist hostname for later hostname-based merging
            historical.capturedAt = Instant.now();
            historical.persist();

            if (candidate.openPorts != null) {
                try {
                    this.syncNetworkServices(newDevice, candidate.openPorts);
                } catch (Exception e) {
                    LOG.error("Failed to sync network services for device " + newDevice.id, e);
                }
            }

            FingerprintCorrelationEvent correlationEvent = new FingerprintCorrelationEvent();
            correlationEvent.physicalDevice = newDevice;
            correlationEvent.ipAddress = sighting.ipAddress;
            correlationEvent.macAddress = sighting.macAddress;
            correlationEvent.hostname = resolvedHostname;
            correlationEvent.decisionType = "NEW_DEVICE";
            correlationEvent.confidenceScore = 1.0;
            correlationEvent.details = "Device first discovered on network";
            correlationEvent.timestamp = sighting.observedAt;
            correlationEvent.persist();

            livenessManager.recordActivity(sighting.ipAddress);

            eventBroadcaster.fireAsync(
                    new FingerprintEngine.DeviceEvent(
                            "NEW_DEVICE",
                            newDevice.id.toString(),
                            newDevice.displayName,
                            "ONLINE",
                            sighting.ipAddress));
        }
    }

    private boolean isSharedProxyMac(
            String macAddress, String sightingIp, String resolvedHostname, Instant observedAt) {
        if (macAddress == null || macAddress.isBlank() || DEFAULT_MAC_ZERO.equals(macAddress)) {
            return false;
        }
        String upperMac = macAddress.toUpperCase(java.util.Locale.ROOT);
        List<NetworkIdentity> macIdentities =
                NetworkIdentity.find(
                                "select n from NetworkIdentity n join fetch n.physicalDevice where upper(n.macAddress) = ?1",
                                upperMac)
                        .list();
        if (macIdentities.isEmpty()) {
            return false;
        }
        long distinctDevices =
                macIdentities.stream()
                        .map(n -> n.physicalDevice != null ? n.physicalDevice.id : null)
                        .filter(java.util.Objects::nonNull)
                        .distinct()
                        .count();
        if (distinctDevices >= 2) {
            return true;
        }
        Instant refTime = observedAt != null ? observedAt : Instant.now();
        Instant cutoff = refTime.minusSeconds(SHARED_MAC_CONCURRENT_WINDOW_SECONDS);
        for (NetworkIdentity existing : macIdentities) {
            if (!Boolean.TRUE.equals(existing.current)) {
                continue;
            }
            if (existing.ipAddress == null || existing.ipAddress.equals(sightingIp)) {
                continue;
            }
            Instant memSeen =
                    livenessManager != null
                            ? livenessManager.getLastSeen(existing.ipAddress)
                            : null;
            boolean recentlySeen =
                    (existing.lastSeen != null && !existing.lastSeen.isBefore(cutoff))
                            || (memSeen != null && !memSeen.isBefore(cutoff));
            if (recentlySeen
                    && resolvedHostname != null
                    && !resolvedHostname.isBlank()
                    && existing.hostname != null
                    && !existing.hostname.isBlank()
                    && !existing.hostname.equalsIgnoreCase(resolvedHostname)) {
                return true;
            }
        }
        return false;
    }

    private void splitSharedMacIdentity(
            PhysicalDevice sourceDevice,
            NetworkIdentity identity,
            NetworkSighting sighting,
            FingerprintVector candidate,
            String resolvedHostname,
            Instant seenAt) {
        String bestHostname =
                (resolvedHostname != null && !resolvedHostname.isBlank())
                        ? resolvedHostname
                        : (identity.hostname != null && !identity.hostname.isBlank()
                                ? identity.hostname
                                : null);

        PhysicalDevice splitDevice = new PhysicalDevice();
        splitDevice.displayName =
                bestHostname != null ? bestHostname : "Discovered Host " + sighting.ipAddress;
        splitDevice.deviceType = DeviceType.IOT;
        splitDevice.firstSeen = identity.firstSeen != null ? identity.firstSeen : seenAt;
        splitDevice.lastSeen = seenAt;
        splitDevice.status = DeviceStatus.ONLINE;
        splitDevice.confidenceScore = 1.0;
        splitDevice.persistAndFlush();

        identity.physicalDevice = splitDevice;
        identity.current = true;
        identity.lastSeen = seenAt;
        if (bestHostname != null && (identity.hostname == null || identity.hostname.isBlank())) {
            identity.hostname = bestHostname;
        }
        identity.persistAndFlush();

        FingerprintVector historical = new FingerprintVector();
        historical.physicalDevice = splitDevice;
        if (candidate != null) {
            historical.dhcpOption55 = candidate.dhcpOption55;
            historical.dhcpOption60 = candidate.dhcpOption60;
            historical.mdnsServices = candidate.mdnsServices;
            historical.openPorts = candidate.openPorts;
            historical.sshHostKeys = candidate.sshHostKeys;
            historical.httpServerHeader = candidate.httpServerHeader;
            historical.tlsJa4 = candidate.tlsJa4;
            historical.tlsCertSubject = candidate.tlsCertSubject;
            historical.ssdpUsn = candidate.ssdpUsn;
        }
        historical.hostname = bestHostname;
        historical.capturedAt = seenAt;
        historical.persist();

        if (candidate != null && candidate.openPorts != null) {
            try {
                this.syncNetworkServices(splitDevice, candidate.openPorts);
            } catch (Exception e) {
                LOG.error("Failed to sync network services for split device " + splitDevice.id, e);
            }
        }

        FingerprintCorrelationEvent correlationEvent = new FingerprintCorrelationEvent();
        correlationEvent.physicalDevice = splitDevice;
        correlationEvent.ipAddress = sighting.ipAddress;
        correlationEvent.macAddress = sighting.macAddress;
        correlationEvent.hostname = bestHostname;
        correlationEvent.decisionType = "PROXY_MAC_SPLIT";
        correlationEvent.confidenceScore = 1.0;
        correlationEvent.details =
                "Split from '"
                        + sourceDevice.displayName
                        + "' because MAC "
                        + sighting.macAddress
                        + " is simultaneously active on multiple IPs (proxy-ARP / Wi-Fi repeater)";
        correlationEvent.timestamp = seenAt;
        correlationEvent.persist();

        enforceIpUniqueness(sighting.ipAddress, splitDevice.id);
        livenessManager.recordActivity(sighting.ipAddress);

        LOG.infof(
                "Shared/proxy-ARP MAC %s detected: split simultaneously active IP %s from '%s' into separate device '%s'.",
                sighting.macAddress,
                sighting.ipAddress,
                sourceDevice.displayName,
                splitDevice.displayName);

        eventBroadcaster.fireAsync(
                new FingerprintEngine.DeviceEvent(
                        "NEW_DEVICE",
                        splitDevice.id.toString(),
                        splitDevice.displayName,
                        STATUS_ONLINE,
                        sighting.ipAddress));
    }

    private boolean isDerivedMacMatch(String mac1, String mac2) {
        if (mac1 == null || mac2 == null) return false;
        String clean1 = mac1.replace(":", "").replace("-", "").toUpperCase();
        String clean2 = mac2.replace(":", "").replace("-", "").toUpperCase();
        if (clean1.length() != 12 || clean2.length() != 12) return false;
        if (clean1.equals("000000000000") || clean2.equals("000000000000")) return false;

        // Exact MAC match
        if (clean1.equals(clean2)) return true;

        // Check if remaining 5 octets (NIC-specific bytes) match
        if (!clean1.substring(2).equals(clean2.substring(2))) return false;

        // Compare first octets clearing the 0x02 (Locally Administered / VAP) bit
        try {
            int octet1 = Integer.parseInt(clean1.substring(0, 2), 16) & ~0x02;
            int octet2 = Integer.parseInt(clean2.substring(0, 2), 16) & ~0x02;
            return octet1 == octet2;
        } catch (Exception e) {
            return false;
        }
    }

    private void mergeDuplicateDevices(PhysicalDevice targetDevice, String macAddress) {
        List<NetworkIdentity> allIdentities = NetworkIdentity.listAll();
        for (NetworkIdentity id : allIdentities) {
            if (id.physicalDevice != null && !id.physicalDevice.id.equals(targetDevice.id)) {
                if (isDerivedMacMatch(macAddress, id.macAddress)) {
                    PhysicalDevice duplicate = id.physicalDevice;
                    LOG.info(
                            "Auto-merging duplicate PhysicalDevice ("
                                    + duplicate.id
                                    + " / "
                                    + duplicate.displayName
                                    + ") into target device ("
                                    + targetDevice.id
                                    + " / "
                                    + targetDevice.displayName
                                    + ")");

                    id.physicalDevice = targetDevice;
                    id.current = false;
                    id.persist();

                    List<FingerprintVector> fps =
                            FingerprintVector.list("physicalDevice.id", duplicate.id);
                    for (FingerprintVector fp : fps) {
                        fp.delete();
                    }

                    long remaining = NetworkIdentity.count("physicalDevice.id", duplicate.id);
                    if (remaining == 0) {
                        duplicate.delete();
                    }
                }
            }
        }
    }

    private void enforceIpUniqueness(String ipAddress, java.util.UUID exemptDeviceId) {
        List<NetworkIdentity> activeIdentitiesOnIp =
                NetworkIdentity.find(
                                "select n from NetworkIdentity n join fetch n.physicalDevice where n.ipAddress = ?1 and n.current = true order by n.id asc",
                                ipAddress)
                        .list();
        for (NetworkIdentity oldId : activeIdentitiesOnIp) {
            if (exemptDeviceId != null && exemptDeviceId.equals(oldId.physicalDevice.id)) {
                continue;
            }
            oldId.current = false;
            oldId.persist();

            // Let DeviceLivenessManager handle offline marking based on actual silence
        }
    }

    private boolean isGloballyUniqueMac(String macAddress) {
        if (macAddress == null || macAddress.length() < 2) {
            return false;
        }
        try {
            String cleanMac = macAddress.replace(":", "").replace("-", "");
            if (cleanMac.equals("000000000000") || cleanMac.isEmpty()) {
                return false; // All-zeros or empty is an invalid placeholder, not globally unique
            }
            if (cleanMac.length() < 2) {
                return false;
            }
            String firstOctetHex = cleanMac.substring(0, 2);
            int firstOctet = Integer.parseInt(firstOctetHex, 16);
            // 0x02 is the locally administered bit. If 0, it is globally unique.
            return (firstOctet & 0x02) == 0;
        } catch (Exception e) {
            return false;
        }
    }

    @jakarta.transaction.Transactional(jakarta.transaction.Transactional.TxType.REQUIRES_NEW)
    public void mergeMetadataByMacInTransaction(String macAddress, FingerprintVector candidate) {
        NetworkIdentity identity =
                NetworkIdentity.find(
                                "select n from NetworkIdentity n join fetch n.physicalDevice where n.macAddress = ?1 and n.current = true",
                                macAddress)
                        .firstResult();
        if (identity != null && identity.physicalDevice != null) {
            FingerprintVector historical =
                    FingerprintVector.find("physicalDevice.id = ?1", identity.physicalDevice.id)
                            .firstResult();
            if (historical != null) {
                fingerprintEngine.mergeVectors(candidate, historical);
            }
        }
    }

    public void syncNetworkServices(PhysicalDevice device, java.util.List<Integer> openPorts) {
        if (openPorts == null || openPorts.isEmpty()) return;

        java.util.List<NetworkService> existingServices =
                NetworkService.list("physicalDevice.id", device.id);
        java.util.List<Integer> existingPorts = existingServices.stream().map(s -> s.port).toList();

        for (Integer port : openPorts) {
            if (!existingPorts.contains(port)) {
                NetworkService ns = new NetworkService();
                ns.physicalDevice = device;
                ns.port = port;
                ns.protocol = "TCP";
                ns.manageable = true;
                ns.discovered = true;
                ns.firstSeen = java.time.Instant.now();
                ns.lastSeen = java.time.Instant.now();

                if (port == 22 || port == 2222 || port == 2223 || port == 2224) {
                    ns.serviceType = "SSH";
                    ns.label = "SSH Service";
                } else if (port == 80 || port == 8080 || port == 9000 || port == 8123) {
                    ns.serviceType = "HTTP";
                    ns.label = "Web UI";
                } else if (port == 443 || port == 8443 || port == 8006 || port == 9443) {
                    ns.serviceType = "HTTPS";
                    ns.label = port == 9443 ? "Portainer HTTPS" : "Secure Web UI";
                } else if (port == 161) {
                    ns.serviceType = "SNMP";
                    ns.label = "SNMP Agent";
                    ns.protocol = "UDP";
                } else {
                    ns.serviceType = "UNKNOWN";
                    ns.label = "Discovered Port " + port;
                    ns.manageable = false;
                }

                ns.persist();
                LOG.info(
                        "Auto-created NetworkService for port " + port + " on device " + device.id);
            } else {
                existingServices.stream()
                        .filter(s -> s.port.equals(port))
                        .findFirst()
                        .ifPresent(
                                ns -> {
                                    ns.lastSeen = java.time.Instant.now();
                                    ns.persist();
                                });
            }
        }
    }

    @Inject
    public DeviceIdentityManager(
            Event<FingerprintEngine.DeviceEvent> eventBroadcaster,
            Event<ThreatEvent> threatBroadcaster,
            SimilarityEngine similarityEngine,
            DeviceIdentityManager self,
            FingerprintEngine fingerprintEngine,
            DeviceLivenessManager livenessManager) {
        this.eventBroadcaster = eventBroadcaster;
        this.threatBroadcaster = threatBroadcaster;
        this.similarityEngine = similarityEngine;
        this.self = self;
        this.fingerprintEngine = fingerprintEngine;
        this.livenessManager = livenessManager;
    }
}

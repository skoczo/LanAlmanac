package com.gnm.fingerprint;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.gnm.discovery.NetworkSightingQueue;
import com.gnm.fingerprint.probes.NetworkProbe;
import com.gnm.fingerprint.probes.ProbeContext;
import com.gnm.model.*;
import io.quarkus.runtime.ShutdownEvent;
import io.quarkus.runtime.StartupEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Event;
import jakarta.enterprise.event.Observes;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

@ApplicationScoped
public class FingerprintEngine {

    private static final Logger LOG = Logger.getLogger(FingerprintEngine.class);
    private final ObjectMapper MAPPER = new ObjectMapper();
    private final java.util.concurrent.locks.ReentrantLock dbLock =
            new java.util.concurrent.locks.ReentrantLock();
    private final java.util.Map<String, java.time.Instant> lastScanTimes =
            new java.util.concurrent.ConcurrentHashMap<>();

    // Limits max concurrent network scans globally
    private final java.util.concurrent.Semaphore activeScanConcurrency =
            new java.util.concurrent.Semaphore(24);

    // Caps concurrent DB sighting transactions below Agroal max-size (30) so REST APIs,
    // auth filters, and SmartPresence liveness updates never hit JDBC acquisition timeouts.
    private final java.util.concurrent.Semaphore dbWritePermits =
            new java.util.concurrent.Semaphore(12);

    private final Instance<NetworkProbe> networkProbes;

    private List<NetworkProbe> sortedProbes = new ArrayList<>();
    private int dynamicTimeoutMs = 60000; // default fallback

    private static final int MAX_INFLIGHT_SIGHTINGS = 64;
    private static final int MAX_TIME_CACHE_ENTRIES = 2048;

    private volatile boolean running = true;
    private volatile boolean skipActiveProbesForTest = false;
    private java.util.concurrent.ExecutorService executorService;
    private final java.util.concurrent.Semaphore processingPermits =
            new java.util.concurrent.Semaphore(MAX_INFLIGHT_SIGHTINGS);
    private Thread pollingThread;

    private final NetworkSightingQueue sightingQueue;
    private final SimilarityEngine similarityEngine;
    private final DeviceIdentityManager identityManager;
    private final DeviceLivenessManager livenessManager;
    private final com.gnm.service.SubnetFilter subnetFilter;

    private final java.util.concurrent.atomic.AtomicInteger activeProcessingCount =
            new java.util.concurrent.atomic.AtomicInteger(0);
    private final java.util.Map<String, java.time.Instant> lastDbUpdateTimes =
            new java.util.concurrent.ConcurrentHashMap<>();

    private final Event<DeviceEvent> eventBroadcaster;

    private final Event<ThreatEvent> threatBroadcaster;

    private final FingerprintEngine self;

    @ConfigProperty(name = "gnm.fingerprint.merge-threshold", defaultValue = "0.75")
    Double mergeThreshold;

    @ConfigProperty(name = "gnm.fingerprint.allow-loopback", defaultValue = "false")
    boolean allowLoopback = false;

    @ConfigProperty(name = "gnm.fingerprint.scan-throttle-seconds", defaultValue = "300")
    long scanThrottleSeconds = 300L;

    @Inject com.gnm.metrics.GnmMetrics metrics;
    @Inject java.time.Clock clock;

    public static class DeviceEvent {
        public String type; // "NEW_DEVICE", "STATUS_CHANGE"
        public String deviceId;
        public String displayName;
        public String status;
        public String ipAddress;

        public DeviceEvent(
                String type, String deviceId, String displayName, String status, String ipAddress) {
            this.type = type;
            this.deviceId = deviceId;
            this.displayName = displayName;
            this.status = status;
            this.ipAddress = ipAddress;
        }
    }

    public void start(@Observes StartupEvent ev) {
        LOG.info(
                "Starting background Fingerprint Processing Engine with Java 21 virtual threads...");
        executorService = java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor();
        pollingThread =
                Thread.ofVirtual().name("SightingQueue-Poller").start(this::runProcessingLoop);

        // Never auto-delete inventory on startup: only log a warning for devices outside
        // gnm.subnet.
        auditOutOfScopeDevicesOnStartup();

        // Setup dynamic probes
        for (NetworkProbe probe : networkProbes) {
            sortedProbes.add(probe);
        }
        sortedProbes.sort(java.util.Comparator.comparingInt(NetworkProbe::getPriority));
        dynamicTimeoutMs = sortedProbes.stream().mapToInt(NetworkProbe::getTimeoutMs).sum() + 2000;
        LOG.info(
                "Configured "
                        + sortedProbes.size()
                        + " dynamic probes. Total max timeout calculated as: "
                        + dynamicTimeoutMs
                        + "ms");
    }

    /**
     * Audits persisted devices whose current/known IPs fall outside configured {@code gnm.subnet}
     * without mutating or deleting any inventory.
     */
    public int auditOutOfScopeDevicesOnStartup() {
        return io.quarkus.narayana.jta.QuarkusTransaction.requiringNew()
                .call(
                        () -> {
                            try {
                                List<PhysicalDevice> allDevices = PhysicalDevice.listAll();
                                int outOfScope = 0;
                                for (PhysicalDevice dev : allDevices) {
                                    boolean hasAllowedIp =
                                            dev.identities.stream()
                                                    .anyMatch(
                                                            id ->
                                                                    id.ipAddress != null
                                                                            && subnetFilter
                                                                                    .isIpInSubnet(
                                                                                            id.ipAddress));
                                    if (!hasAllowedIp && !dev.identities.isEmpty()) {
                                        outOfScope++;
                                    }
                                }
                                if (outOfScope > 0) {
                                    LOG.warnf(
                                            "Found %d device(s) outside configured gnm.subnet (%s). Automatic deletion is disabled; review via /api/devices/out-of-scope.",
                                            outOfScope, subnetFilter.getSubnetConfig());
                                }
                                return outOfScope;
                            } catch (Exception e) {
                                LOG.warn("Failed to audit devices outside gnm.subnet", e);
                                return 0;
                            }
                        });
    }

    public void stop(@Observes ShutdownEvent ev) {
        LOG.info("Stopping Fingerprint Processing Engine...");
        running = false;
        if (pollingThread != null) pollingThread.interrupt();
        if (executorService != null) executorService.shutdownNow();
    }

    private void runProcessingLoop() {
        while (running) {
            try {
                NetworkSighting sighting = sightingQueue.take();
                if (sighting.ipAddress != null && !subnetFilter.isIpInSubnet(sighting.ipAddress)) {
                    LOG.debugf(
                            "Ignoring sighting for IP %s as it is outside allowed subnet (%s)",
                            sighting.ipAddress, subnetFilter.getSubnetConfig());
                    continue;
                }

                // Always refresh in-memory liveness immediately (lock-free O(1)), even if the
                // sighting is debounced or active fingerprinting is busy.
                if (isValidRoutableIp(sighting.ipAddress)) {
                    livenessManager.recordActivity(sighting.ipAddress);
                }

                String debounceKey =
                        sighting.ipAddress
                                + "|"
                                + sighting.macAddress
                                + "|"
                                + (sighting.source != null ? sighting.source : "");
                java.time.Instant now = clock != null ? clock.instant() : java.time.Instant.now();
                java.time.Instant lastDbUpdate = lastDbUpdateTimes.get(debounceKey);

                boolean isIcmpSweep = "ICMP_SWEEP".equals(sighting.source);
                boolean isManual = "MANUAL_DISCOVERY".equals(sighting.source);
                boolean hasRawMetadata =
                        sighting.rawMetadata != null && !sighting.rawMetadata.isBlank();
                long dbDebounceSeconds = hasRawMetadata ? 10L : 60L;

                if (!isIcmpSweep
                        && !isManual
                        && lastDbUpdate != null
                        && now.isBefore(lastDbUpdate.plusSeconds(dbDebounceSeconds))) {
                    continue;
                }

                putBoundedInstant(lastDbUpdateTimes, debounceKey, now);

                // Apply backpressure on the poller thread so bursts wait in NetworkSightingQueue
                // without drops; liveness is already refreshed at queue offer() time.
                processingPermits.acquire();

                executorService.submit(
                        () -> {
                            activeProcessingCount.incrementAndGet();
                            io.quarkus.arc.Arc.container().requestContext().activate();
                            try {
                                processSighting(sighting);
                            } catch (Exception e) {
                                if (running)
                                    LOG.error(
                                            "Error processing network sighting event in executor thread",
                                            e);
                            } finally {
                                io.quarkus.arc.Arc.container().requestContext().terminate();
                                activeProcessingCount.decrementAndGet();
                                processingPermits.release();
                            }
                        });
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            } catch (Throwable t) {
                if (running) LOG.error("Error taking sighting from queue", t);
            }
        }
    }

    private static void putBoundedInstant(
            java.util.Map<String, java.time.Instant> map, String key, java.time.Instant value) {
        if (map.size() >= MAX_TIME_CACHE_ENTRIES) {
            java.time.Instant cutoff = value.minusSeconds(3600);
            map.entrySet().removeIf(e -> e.getValue().isBefore(cutoff));
            if (map.size() >= MAX_TIME_CACHE_ENTRIES) {
                map.clear();
            }
        }
        map.put(key, value);
    }

    @io.quarkus.scheduler.Scheduled(
            every = "60s",
            identity = "fingerprint-health-log",
            concurrentExecution = io.quarkus.scheduler.Scheduled.ConcurrentExecution.SKIP)
    void logHealthSummary() {
        LOG.infof(
                "FingerprintHealth: queueDepth=%d activeWorkers=%d processingAvail=%d scanAvail=%d dbWriteAvail=%d",
                sightingQueue.size(),
                activeProcessingCount.get(),
                processingPermits.availablePermits(),
                activeScanConcurrency.availablePermits(),
                dbWritePermits.availablePermits());
    }

    public int getActiveScanPermitsAvailable() {
        return activeScanConcurrency.availablePermits();
    }

    public int getProcessingPermitsAvailable() {
        return processingPermits.availablePermits();
    }

    int getActiveProcessingCount() {
        return activeProcessingCount.get();
    }

    void setSkipActiveProbesForTest(boolean skip) {
        this.skipActiveProbesForTest = skip;
    }

    public void flushAndClear() {
        sightingQueue.clear();
        lastDbUpdateTimes.clear();
        while (activeProcessingCount.get() > 0) {
            try {
                Thread.sleep(10);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        dbLock.lock();
        try {
            // Drain barrier after active processing finishes
            lastDbUpdateTimes.clear();
        } finally {
            dbLock.unlock();
        }
    }

    private boolean isValidRoutableIp(String ipAddress) {
        return ipAddress != null
                && !ipAddress.isBlank()
                && !"0.0.0.0".equals(ipAddress)
                && !"255.255.255.255".equals(ipAddress)
                && (allowLoopback || !ipAddress.startsWith("127."));
    }

    protected void processSighting(NetworkSighting sighting) {
        long processingStartNanos = System.nanoTime();
        if (sighting == null || !isValidRoutableIp(sighting.ipAddress)) {
            LOG.debug(
                    "Ignoring sighting with invalid or non-routable IP address: "
                            + (sighting != null ? sighting.ipAddress : "null"));
            if (sighting != null
                    && sighting.macAddress != null
                    && !"00:00:00:00:00:00".equals(sighting.macAddress)
                    && !sighting.macAddress.isEmpty()) {
                FingerprintVector candidate = parseMetadata(sighting);
                identityManager.lock();
                try {
                    identityManager.mergeMetadataByMacInTransaction(sighting.macAddress, candidate);
                } finally {
                    identityManager.unlock();
                }
            }
            return;
        }

        // Record liveness immediately for valid in-subnet sightings so active probes or DB
        // contention never starve SmartPresence tracking.
        livenessManager.recordActivity(sighting.ipAddress);

        // 1. Parse sighting metadata into candidate FingerprintVector
        FingerprintVector candidate = parseMetadata(sighting);

        // Throttle active scanning (port scans, DNS resolution) per configured window per IP
        java.time.Instant now = clock != null ? clock.instant() : java.time.Instant.now();
        java.time.Instant lastScan = lastScanTimes.get(sighting.ipAddress);
        boolean forceScan = System.getProperty("forceNetworkScan") != null;
        boolean isManual = "MANUAL_DISCOVERY".equals(sighting.source);
        boolean shouldScan =
                !skipActiveProbesForTest
                        && (scanThrottleSeconds <= 0
                                || forceScan
                                || isManual
                                || lastScan == null
                                || now.isAfter(lastScan.plusSeconds(scanThrottleSeconds)));

        String hostname = null;
        if (shouldScan) {
            boolean scanPermitAcquired = false;
            try {
                if (forceScan || isManual) {
                    activeScanConcurrency.acquire();
                    scanPermitAcquired = true;
                } else {
                    scanPermitAcquired =
                            activeScanConcurrency.tryAcquire(
                                    250, java.util.concurrent.TimeUnit.MILLISECONDS);
                }
                if (scanPermitAcquired) {
                    putBoundedInstant(lastScanTimes, sighting.ipAddress, now);

                    ProbeContext context = new ProbeContext(sighting.ipAddress, candidate);

                    Thread currentThread = Thread.currentThread();
                    Thread timeoutWatcher =
                            Thread.ofVirtual()
                                    .name("probe-timeout-watcher")
                                    .start(
                                            () -> {
                                                try {
                                                    Thread.sleep(dynamicTimeoutMs);
                                                    currentThread.interrupt();
                                                    LOG.warn(
                                                            "Dynamic timeout ("
                                                                    + dynamicTimeoutMs
                                                                    + "ms) reached. Scanning cancelled for IP: "
                                                                    + sighting.ipAddress);
                                                } catch (InterruptedException ignored) {
                                                    Thread.currentThread().interrupt();
                                                }
                                            });

                    try {
                        for (NetworkProbe probe : sortedProbes) {
                            if (context.getResolvedHostname() != null && probe.isHostnameProbe()) {
                                continue;
                            }
                            long probeStart = System.nanoTime();
                            boolean probeOk = false;
                            try {
                                probe.execute(context);
                                probeOk = true;
                            } catch (Exception e) {
                                LOG.debug(
                                        "Probe "
                                                + probe.getClass().getSimpleName()
                                                + " failed for IP "
                                                + sighting.ipAddress
                                                + ": "
                                                + e.getMessage());
                            } finally {
                                if (metrics != null) {
                                    metrics.recordProbe(
                                            probe.getClass().getSimpleName(),
                                            java.time.Duration.ofNanos(
                                                    System.nanoTime() - probeStart),
                                            probeOk);
                                }
                            }
                        }

                    } finally {
                        timeoutWatcher.interrupt();
                        Thread.interrupted(); // clear interrupted flag
                    }

                    hostname = context.getResolvedHostname();
                } else {
                    LOG.debugf(
                            "Active scan concurrency busy; persisting liveness/identity without probing for %s",
                            sighting.ipAddress);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } finally {
                if (scanPermitAcquired) {
                    activeScanConcurrency.release();
                }
            }
        }

        // Fallback to sighting metadata host if lookup fails
        if (hostname == null && sighting.rawMetadata != null) {
            try {
                var json = MAPPER.readTree(sighting.rawMetadata);
                if (json.has("host") && !json.get("host").asText().isEmpty()) {
                    hostname = json.get("host").asText();
                }
            } catch (Exception e) {
                LOG.debugf("Failed parsing hostname from sighting metadata: %s", e.getMessage());
            }
        }

        candidate.hostname = hostname;

        // Stripe by IP address so concurrent sightings for the same IP from different sources
        // (e.g., BPF_PASSIVE with real MAC and ICMP_SWEEP with placeholder MAC) serialize cleanly.
        String lockKey =
                (sighting.ipAddress != null && !sighting.ipAddress.isBlank())
                        ? sighting.ipAddress
                        : (sighting.macAddress != null
                                ? sighting.macAddress.toUpperCase(java.util.Locale.ROOT)
                                : "");
        boolean dbPermitAcquired = false;
        boolean locked = false;
        long dbStartNanos = System.nanoTime();
        try {
            dbPermitAcquired = dbWritePermits.tryAcquire(2, java.util.concurrent.TimeUnit.SECONDS);
            if (!dbPermitAcquired) {
                LOG.debugf(
                        "DB write permits busy after 2s; skipping persistence for %s (liveness refreshed)",
                        sighting.ipAddress);
                return;
            }
            locked =
                    identityManager.tryLockForKey(
                            lockKey, 2, java.util.concurrent.TimeUnit.SECONDS);
            if (!locked) {
                LOG.debugf(
                        "Striped identity DB lock busy after 2s; skipping persistence for %s",
                        sighting.ipAddress);
                return;
            }
            identityManager.saveSightingInTransaction(sighting, candidate, hostname);
            long dbMs =
                    java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(
                            System.nanoTime() - dbStartNanos);
            if (dbMs > 500) {
                LOG.warnf(
                        "Slow sighting DB tx (%dms) for ip=%s source=%s",
                        dbMs, sighting.ipAddress, sighting.source);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            if (locked) {
                identityManager.unlockForKey(lockKey);
            }
            if (dbPermitAcquired) {
                dbWritePermits.release();
            }
            if (metrics != null) {
                metrics.recordSightingLatency(
                        java.time.Duration.ofNanos(System.nanoTime() - processingStartNanos));
            }
        }
    }

    private FingerprintVector parseMetadata(NetworkSighting sighting) {
        FingerprintVector v = new FingerprintVector();
        v.macOui = sighting.macAddress.length() >= 8 ? sighting.macAddress.substring(0, 8) : "";
        v.capturedAt = sighting.observedAt;

        if (sighting.rawMetadata != null) {
            try {
                var json = MAPPER.readTree(sighting.rawMetadata);
                if (json.has("dhcpOption55")) {
                    v.dhcpOption55 = json.get("dhcpOption55").asText();
                }
                if (json.has("dhcpOption60")) {
                    v.dhcpOption60 = json.get("dhcpOption60").asText();
                }
                if (json.has("host")) {
                    v.hostname = json.get("host").asText();
                }
                if (json.has("services")) {
                    List<String> svcs = new ArrayList<>();
                    json.get("services").forEach(node -> svcs.add(node.asText()));
                    v.mdnsServices = svcs;
                }
                if (json.has("ports")) {
                    List<Integer> pts = new ArrayList<>();
                    json.get("ports").forEach(node -> pts.add(node.asInt()));
                    v.openPorts = pts;
                }
            } catch (Exception e) {
                LOG.debugf("Failed parsing metadata JSON for vector: %s", e.getMessage());
            }
        }
        return v;
    }

    public void checkSignatureMutations(
            FingerprintVector candidate, FingerprintVector historical, NetworkSighting sighting) {
        boolean hasOpenPorts = candidate.openPorts != null && !candidate.openPorts.isEmpty();
        boolean hasSshKeys = candidate.sshHostKeys != null && !candidate.sshHostKeys.isEmpty();
        if (!hasOpenPorts && !hasSshKeys) {
            return;
        }

        GlobalSetting modeSetting = GlobalSetting.findById("APP_MODE");
        String appMode = modeSetting != null ? modeSetting.value : "DISCOVERY";

        boolean isManaged =
                historical.physicalDevice != null
                        && historical.physicalDevice.managementState
                                == com.gnm.model.enums.ManagementState.MANAGED;

        if ("DETECTION".equals(appMode) || isManaged) {
            if (candidate.openPorts != null && !candidate.openPorts.isEmpty()) {
                for (Integer port : candidate.openPorts) {
                    if (historical.openPorts != null && !historical.openPorts.contains(port)) {
                        String desc = "New unexpected open port detected: " + port;
                        ThreatEvent existing =
                                ThreatEvent.find(
                                                "physicalDeviceId = ?1 and description = ?2",
                                                historical.physicalDevice.id,
                                                desc)
                                        .firstResult();
                        if (existing != null) {
                            if (!existing.resolved) {
                                existing.detectedAt = Instant.now();
                                existing.persist();
                                threatBroadcaster.fire(existing);
                            }
                        } else {
                            ThreatEvent threat = new ThreatEvent();
                            threat.severity = "MEDIUM";
                            threat.description = desc;
                            threat.physicalDeviceId = historical.physicalDevice.id;
                            threat.ipAddress = sighting.ipAddress;
                            threat.macAddress = sighting.macAddress;
                            threat.detectedAt = Instant.now();
                            threat.persist();
                            threatBroadcaster.fire(threat);
                        }
                    }
                }
            }
            if (candidate.sshHostKeys != null && !candidate.sshHostKeys.isEmpty()) {
                for (String key : candidate.sshHostKeys) {
                    LOG.debugf(
                            "Checking SSH Key %s against historical keys: %s",
                            key, historical.sshHostKeys);
                    if (historical.sshHostKeys != null && !historical.sshHostKeys.isEmpty()) {
                        if (!historical.sshHostKeys.contains(key)) {
                            String desc =
                                    "SSH Host Key mutation detected! Remote host identification has changed. Key: "
                                            + key;
                            ThreatEvent existing =
                                    ThreatEvent.find(
                                                    "physicalDeviceId = ?1 and description = ?2",
                                                    historical.physicalDevice.id,
                                                    desc)
                                            .firstResult();
                            if (existing != null) {
                                if (!existing.resolved) {
                                    existing.detectedAt = Instant.now();
                                    existing.persist();
                                    threatBroadcaster.fire(existing);
                                }
                            } else {
                                ThreatEvent threat = new ThreatEvent();
                                threat.severity = "HIGH";
                                threat.description = desc;
                                threat.physicalDeviceId = historical.physicalDevice.id;
                                threat.ipAddress = sighting.ipAddress;
                                threat.macAddress = sighting.macAddress;
                                threat.detectedAt = Instant.now();
                                threat.persist();
                                threatBroadcaster.fire(threat);
                            }
                        } else {
                            // Auto-mitigation: Key is trusted! Resolve any pending SSH mismatch
                            // alarms.
                            LOG.debugf(
                                    "SSH Key %s is trusted. Searching for unresolved threats for device %s",
                                    key, historical.physicalDevice.id);
                            List<ThreatEvent> unresolved =
                                    ThreatEvent.find(
                                                    "physicalDeviceId = ?1 and resolved = false and description like 'SSH Host Key mutation%'",
                                                    historical.physicalDevice.id)
                                            .list();
                            for (ThreatEvent threat : unresolved) {
                                LOG.infof("Auto-mitigating threat %s", threat.id);
                                threat.resolved = true;
                                threat.notes =
                                        "Key reverted to original trusted value. Previous mismatch may indicate a temporary MitM attack or network misconfiguration.";
                                threat.persist();
                                threatBroadcaster.fire(threat);
                            }
                        }
                    }
                }
            }
        }
    }

    public void mergeVectors(FingerprintVector source, FingerprintVector dest) {
        if (source.dhcpOption55 != null) dest.dhcpOption55 = source.dhcpOption55;
        if (source.dhcpOption60 != null) dest.dhcpOption60 = source.dhcpOption60;
        if (source.tcpFingerprint != null) dest.tcpFingerprint = source.tcpFingerprint;
        if (source.mdnsServices != null && !source.mdnsServices.isEmpty()) {
            dest.mdnsServices = new ArrayList<>(source.mdnsServices);
        }
        if (source.openPorts != null && !source.openPorts.isEmpty()) {
            dest.openPorts = new ArrayList<>(source.openPorts);
        }
        if (source.httpServerHeader != null) dest.httpServerHeader = source.httpServerHeader;
        if (source.tlsJa4 != null) dest.tlsJa4 = source.tlsJa4;
        if (source.tlsCertSubject != null) dest.tlsCertSubject = source.tlsCertSubject;
        if (source.ssdpUsn != null && !source.ssdpUsn.isEmpty()) dest.ssdpUsn = source.ssdpUsn;
        if (source.hostname != null && !source.hostname.isEmpty())
            dest.hostname = source.hostname; // Keep hostname current
        if (source.sshHostKeys != null && !source.sshHostKeys.isEmpty()) {
            GlobalSetting modeSetting = GlobalSetting.findById("APP_MODE");
            String appMode = modeSetting != null ? modeSetting.value : "DISCOVERY";
            boolean isManaged =
                    dest.physicalDevice != null
                            && dest.physicalDevice.managementState
                                    == com.gnm.model.enums.ManagementState.MANAGED;

            // Only merge new SSH keys automatically if not managed and not in detection mode
            if (!"DETECTION".equals(appMode) && !isManaged) {
                for (String key : source.sshHostKeys) {
                    if (!dest.sshHostKeys.contains(key)) {
                        dest.sshHostKeys.add(key);
                    }
                }
            }
        }
        dest.capturedAt = Instant.now();
        dest.persist();
    }

    @Inject
    public FingerprintEngine(
            Instance<NetworkProbe> networkProbes,
            NetworkSightingQueue sightingQueue,
            SimilarityEngine similarityEngine,
            DeviceIdentityManager identityManager,
            DeviceLivenessManager livenessManager,
            com.gnm.service.SubnetFilter subnetFilter,
            Event<DeviceEvent> eventBroadcaster,
            Event<ThreatEvent> threatBroadcaster,
            FingerprintEngine self) {
        this.networkProbes = networkProbes;
        this.sightingQueue = sightingQueue;
        this.similarityEngine = similarityEngine;
        this.identityManager = identityManager;
        this.livenessManager = livenessManager;
        this.subnetFilter = subnetFilter;
        this.eventBroadcaster = eventBroadcaster;
        this.threatBroadcaster = threatBroadcaster;
        this.self = self;
    }
}

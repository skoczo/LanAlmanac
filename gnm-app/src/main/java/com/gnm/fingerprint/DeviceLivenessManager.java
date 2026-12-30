package com.gnm.fingerprint;

import com.gnm.discovery.IcmpSweeper;
import com.gnm.discovery.PassivePacketListener;
import com.gnm.model.GlobalSetting;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.DeviceStatus;
import io.quarkus.scheduler.Scheduled;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Event;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.time.Instant;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import org.jboss.logging.Logger;

@ApplicationScoped
public class DeviceLivenessManager {
    private static final Logger LOG = Logger.getLogger(DeviceLivenessManager.class);

    private final Event<FingerprintEngine.DeviceEvent> eventBroadcaster;
    private final Event<com.gnm.resource.EventWebSocket.DiscoveryActivityEvent> activityBroadcaster;
    private final IcmpSweeper icmpSweeper;
    private final PassivePacketListener passivePacketListener;
    private final DeviceLivenessManager self;

    // Track the exact last time an IP was seen (by passive sniffer, DHCP, manual scans, etc.)
    private final Map<String, Instant> lastSeenMap = new ConcurrentHashMap<>();
    // Track when we last broadcast a PASSIVE_HEARTBEAT over WebSocket per IP (60s throttle)
    private final Map<String, Instant> lastHeartbeatBroadcastMap = new ConcurrentHashMap<>();
    private static final long HEARTBEAT_BROADCAST_INTERVAL_SECONDS = 60L;
    private static final int MAX_HEARTBEAT_CACHE_ENTRIES = 4096;
    // Track when we last triggered an active check per physical device
    private final Map<UUID, Instant> lastDeviceActiveCheckMap = new ConcurrentHashMap<>();
    // Single-flight active check per physical device (prevents unbounded virtual-thread buildup)
    private final Map<UUID, CompletableFuture<Void>> inFlightDeviceChecks =
            new ConcurrentHashMap<>();

    private final java.util.concurrent.atomic.AtomicReference<Set<String>> cachedLocalHostIps =
            new java.util.concurrent.atomic.AtomicReference<>(Set.of());
    private volatile Instant localHostIpsRefreshedAt = Instant.EPOCH;

    private volatile Instant lastSummaryLogAt = Instant.EPOCH;
    private static final int MAX_CONCURRENT_ACTIVE_CHECKS = 24;
    private final java.util.concurrent.Semaphore activeCheckPermits =
            new java.util.concurrent.Semaphore(MAX_CONCURRENT_ACTIVE_CHECKS);
    private final java.util.concurrent.atomic.AtomicReference<java.util.function.Predicate<String>>
            reachabilityCheckOverride = new java.util.concurrent.atomic.AtomicReference<>();

    void setReachabilityCheckForTest(java.util.function.Predicate<String> override) {
        this.reachabilityCheckOverride.set(override);
    }

    @Inject java.time.Clock clock;

    private Instant currentInstant() {
        return clock != null ? clock.instant() : Instant.now();
    }

    public void recordActivity(String ip) {
        if (ip == null || ip.isBlank() || "0.0.0.0".equals(ip) || "255.255.255.255".equals(ip))
            return;
        Instant now = currentInstant();
        lastSeenMap.put(ip, now);
        if (activityBroadcaster != null && shouldBroadcastHeartbeat(ip, now)) {
            activityBroadcaster.fireAsync(
                    new com.gnm.resource.EventWebSocket.DiscoveryActivityEvent(
                            "PASSIVE_HEARTBEAT", ip, "Passive network traffic observed", null));
        }
    }

    boolean shouldBroadcastHeartbeat(String ip, Instant now) {
        Instant last = lastHeartbeatBroadcastMap.get(ip);
        if (last != null && now.isBefore(last.plusSeconds(HEARTBEAT_BROADCAST_INTERVAL_SECONDS))) {
            return false;
        }
        if (lastHeartbeatBroadcastMap.size() >= MAX_HEARTBEAT_CACHE_ENTRIES) {
            lastHeartbeatBroadcastMap.clear();
        }
        lastHeartbeatBroadcastMap.put(ip, now);
        return true;
    }

    public Instant getLastSeen(String ip) {
        return lastSeenMap.get(ip);
    }

    public void clearCache() {
        lastSeenMap.clear();
        lastHeartbeatBroadcastMap.clear();
        lastDeviceActiveCheckMap.clear();
    }

    void resetActiveCheckThrottleForTest() {
        lastDeviceActiveCheckMap.clear();
    }

    void awaitActiveChecks(java.time.Duration timeout) {
        var snapshot = inFlightDeviceChecks.values().toArray(CompletableFuture<?>[]::new);
        if (snapshot.length == 0) {
            return;
        }
        try {
            CompletableFuture.allOf(snapshot)
                    .get(timeout.toMillis(), java.util.concurrent.TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception ignored) {
            // callers/tests check resulting state directly
        }
    }

    boolean isLocalHostIp(String ip, Instant now) {
        if (ip == null || ip.isBlank() || ip.startsWith("127.")) {
            return false;
        }
        if (passivePacketListener != null && passivePacketListener.isLocalIp(ip)) {
            return true;
        }
        if (localHostIpsRefreshedAt.plusSeconds(60).isBefore(now)) {
            refreshLocalHostIps(now);
        }
        return cachedLocalHostIps.get().contains(ip);
    }

    private void refreshLocalHostIps(Instant now) {
        Set<String> detected = new java.util.HashSet<>();
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            while (ifaces != null && ifaces.hasMoreElements()) {
                NetworkInterface netIf = ifaces.nextElement();
                if (!netIf.isUp() || netIf.isLoopback()) {
                    continue;
                }
                Enumeration<InetAddress> addrs = netIf.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress addr = addrs.nextElement();
                    if (addr instanceof Inet4Address ipv4 && !ipv4.isLoopbackAddress()) {
                        detected.add(ipv4.getHostAddress());
                    }
                }
            }
        } catch (Exception e) {
            LOG.debug("Could not enumerate local host IPv4 interfaces", e);
        }
        cachedLocalHostIps.set(Set.copyOf(detected));
        localHostIpsRefreshedAt = now;
    }

    @org.eclipse.microprofile.config.inject.ConfigProperty(
            name = "gnm.liveness.enabled",
            defaultValue = "true")
    boolean livenessEnabled = true;

    @Scheduled(
            every = "15s",
            identity = "smart-presence-job",
            concurrentExecution = Scheduled.ConcurrentExecution.SKIP)
    public void evaluatePresenceScheduled() {
        if (!livenessEnabled) {
            return;
        }
        evaluatePresence();
    }

    public void evaluatePresence() {
        GlobalSetting setting =
                io.quarkus.narayana.jta.QuarkusTransaction.requiringNew()
                        .call(() -> GlobalSetting.findById("ENABLE_ACTIVE_SCANNING"));
        if (setting != null && "false".equalsIgnoreCase(setting.value)) {
            return; // Smart presence requires active checking when silent
        }

        int missedThreshold = 5; // Default: 5 consecutive unanswered active checks before OFFLINE
        try {
            GlobalSetting offlineSetting =
                    io.quarkus.narayana.jta.QuarkusTransaction.requiringNew()
                            .call(
                                    () ->
                                            GlobalSetting.findById(
                                                    "DEVICE_OFFLINE_MISSED_PROBES_THRESHOLD"));
            if (offlineSetting != null && offlineSetting.value != null) {
                try {
                    missedThreshold = Math.max(1, Integer.parseInt(offlineSetting.value.trim()));
                } catch (NumberFormatException e) {
                    LOG.debug("Invalid DEVICE_OFFLINE_MISSED_PROBES_THRESHOLD, using defaults");
                }
            }
        } catch (Exception e) {
            LOG.debug("Failed to read offline threshold setting, using defaults", e);
        }

        // Passive silence window before sending lightweight active ARP/TCP probe (30s..120s)
        int activeCheckSeconds = Math.clamp(missedThreshold * 30L, 30, 120);

        List<PhysicalDevice> allDevices;
        try {
            allDevices =
                    io.quarkus.narayana.jta.QuarkusTransaction.requiringNew()
                            .call(
                                    () ->
                                            PhysicalDevice.find(
                                                            "SELECT distinct p FROM PhysicalDevice p "
                                                                    + "LEFT JOIN FETCH p.identities "
                                                                    + "LEFT JOIN FETCH p.services")
                                                    .list());
        } catch (Exception e) {
            LOG.error("Failed to list devices for smart presence evaluation", e);
            return;
        }

        Instant now = currentInstant();
        long evalStartNanos = System.nanoTime();
        int onlineCount = 0;
        int offlineCount = 0;
        for (PhysicalDevice device : allDevices) {
            if (device.status == DeviceStatus.ONLINE) {
                onlineCount++;
            } else {
                offlineCount++;
            }
            processDevicePresence(device, now, activeCheckSeconds, missedThreshold);
        }
        if (lastSummaryLogAt.plusSeconds(60).isBefore(now)) {
            lastSummaryLogAt = now;
            long evalMs =
                    java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(
                            System.nanoTime() - evalStartNanos);
            LOG.infof(
                    "SmartPresenceHealth: total=%d online=%d offline=%d memSeenSize=%d checksInFlight=%d checkPermitsAvail=%d evalMs=%d",
                    allDevices.size(),
                    onlineCount,
                    offlineCount,
                    lastSeenMap.size(),
                    inFlightDeviceChecks.size(),
                    activeCheckPermits.availablePermits(),
                    evalMs);
        }
    }

    private void processDevicePresence(
            PhysicalDevice device, Instant now, int activeCheckSeconds, int missedThreshold) {
        List<String> currentIps =
                device.identities.stream()
                        .filter(id -> id.current)
                        .map(id -> id.ipAddress)
                        .filter(ip -> ip != null && !ip.isBlank())
                        .distinct()
                        .toList();

        // Mobile phones sleep longer in Doze/power-save modes when using default fleet thresholds.
        int effActiveCheckSeconds = activeCheckSeconds;
        int effMissedThreshold = missedThreshold;
        if (device.deviceType == com.gnm.model.enums.DeviceType.PHONE && missedThreshold >= 5) {
            effActiveCheckSeconds = Math.max(activeCheckSeconds, 180);
            effMissedThreshold = missedThreshold + 2;
        }

        // If the device has no current active identities on the network, wait until its own
        // persisted lastSeen exceeds the silence window before marking it OFFLINE. This prevents
        // false OFFLINE flapping when enforceIpUniqueness transiently deactivates a contested or
        // dual-interface IP while the device is actively talking on the network.
        if (currentIps.isEmpty()) {
            if (device.status != DeviceStatus.OFFLINE) {
                long deviceSilenceSeconds =
                        device.lastSeen != null
                                ? java.time.Duration.between(device.lastSeen, now).getSeconds()
                                : Long.MAX_VALUE;
                if (deviceSilenceSeconds > effActiveCheckSeconds) {
                    self.markOfflineIfNoActiveIdentities(device.id, now, effActiveCheckSeconds);
                }
            }
            return;
        }

        String primaryIp = currentIps.get(0);

        // Self-host safeguard: the machine running GNM is inherently online even though
        // PassivePacketListener skips self-originated frames via isLocal().
        if (reachabilityCheckOverride.get() == null) {
            for (String ip : currentIps) {
                if (isLocalHostIp(ip, now)) {
                    recordActivity(ip);
                    if (device.status != DeviceStatus.ONLINE
                            || device.consecutiveMissedProbes > 0
                            || device.lastSeen == null
                            || java.time.Duration.between(device.lastSeen, now).getSeconds()
                                    > 120) {
                        self.markOnline(device.id, ip);
                    }
                    return;
                }
            }
        }

        Instant latestSeen = device.lastSeen;
        for (String ip : currentIps) {
            Instant memSeen = lastSeenMap.get(ip);
            if (memSeen != null && (latestSeen == null || memSeen.isAfter(latestSeen))) {
                latestSeen = memSeen;
            }
        }

        long silenceSeconds =
                latestSeen != null ? java.time.Duration.between(latestSeen, now).getSeconds() : 0L;
        LOG.debugf(
                "SmartPresence: Evaluating %s, silenceSeconds=%d, effActiveCheck=%d, missed=%d/%d",
                primaryIp,
                silenceSeconds,
                effActiveCheckSeconds,
                device.consecutiveMissedProbes,
                effMissedThreshold);

        if (latestSeen != null && silenceSeconds <= effActiveCheckSeconds) {
            // Device was recently observed talking on the network.
            if (device.status != DeviceStatus.ONLINE || device.consecutiveMissedProbes > 0) {
                self.markOnline(device.id, primaryIp);
            }
            return;
        }

        // Device has been passively quiet beyond effActiveCheckSeconds (or has no timestamp yet):
        // verify liveness actively via Layer-2 ARP + TCP/ICMP before ever marking OFFLINE.
        List<Integer> knownServicePorts =
                device.services == null
                        ? List.of()
                        : device.services.stream()
                                .map(svc -> svc.port)
                                .filter(p -> p != null && p > 0 && p <= 65535)
                                .distinct()
                                .toList();
        triggerTargetedCheckForDevice(
                device, currentIps, knownServicePorts, now, silenceSeconds, effMissedThreshold);
    }

    private void triggerTargetedCheckForDevice(
            PhysicalDevice device,
            List<String> currentIps,
            List<Integer> knownServicePorts,
            Instant now,
            long silenceSeconds,
            int effMissedThreshold) {
        UUID deviceId = device.id;
        if (deviceId == null || inFlightDeviceChecks.containsKey(deviceId)) {
            return;
        }

        long minIntervalSeconds =
                device.status == DeviceStatus.OFFLINE
                        ? 60L
                        : (device.consecutiveMissedProbes > 0 ? 30L : 60L);
        Instant lastCheck = lastDeviceActiveCheckMap.get(deviceId);
        if (lastCheck != null
                && java.time.Duration.between(lastCheck, now).getSeconds() < minIntervalSeconds) {
            return;
        }

        CompletableFuture<Void> placeholder = new CompletableFuture<>();
        if (inFlightDeviceChecks.putIfAbsent(deviceId, placeholder) != null) {
            return;
        }
        lastDeviceActiveCheckMap.put(deviceId, now);

        String primaryIp = currentIps.get(0);
        String displayName = device.displayName;
        boolean wasOnline = device.status == DeviceStatus.ONLINE;
        boolean hadMissedProbes = device.consecutiveMissedProbes > 0;
        Instant previousDbLastSeen = device.lastSeen;

        if (activityBroadcaster != null) {
            activityBroadcaster.fireAsync(
                    new com.gnm.resource.EventWebSocket.DiscoveryActivityEvent(
                            "TARGETED_SCAN",
                            primaryIp,
                            "Silent for " + silenceSeconds + "s, verifying liveness...",
                            displayName));
        }

        Thread.ofVirtual()
                .name("smart-presence-check-" + primaryIp)
                .start(
                        () -> {
                            boolean acquired = false;
                            try {
                                activeCheckPermits.acquire();
                                acquired = true;
                                runTargetedDeviceCheck(
                                        deviceId,
                                        displayName,
                                        wasOnline,
                                        hadMissedProbes,
                                        previousDbLastSeen,
                                        currentIps,
                                        knownServicePorts,
                                        now,
                                        effMissedThreshold);
                            } catch (InterruptedException e) {
                                Thread.currentThread().interrupt();
                            } catch (Throwable t) {
                                LOG.errorf(
                                        t, "SmartPresence: targeted check threw for %s", primaryIp);
                            } finally {
                                if (acquired) {
                                    activeCheckPermits.release();
                                }
                                inFlightDeviceChecks.remove(deviceId, placeholder);
                                placeholder.complete(null);
                            }
                        });
    }

    private void runTargetedDeviceCheck(
            UUID deviceId,
            String displayName,
            boolean wasOnline,
            boolean hadMissedProbes,
            Instant previousDbLastSeen,
            List<String> currentIps,
            List<Integer> knownServicePorts,
            Instant probeStartedAt,
            int effMissedThreshold) {
        String respondingIp = null;
        for (String targetIp : currentIps) {
            java.util.function.Predicate<String> checker = reachabilityCheckOverride.get();
            boolean reachable =
                    checker != null
                            ? checker.test(targetIp)
                            : icmpSweeper.checkTargetReachable(targetIp, knownServicePorts);
            if (!reachable) {
                Instant memSeen = lastSeenMap.get(targetIp);
                if (memSeen != null && !memSeen.isBefore(probeStartedAt)) {
                    reachable = true;
                }
            }
            if (reachable) {
                respondingIp = targetIp;
                break;
            }
        }

        if (respondingIp != null) {
            LOG.debugf(
                    "SmartPresence: %s was silent, but responded to targeted check. Resetting lastSeen.",
                    respondingIp);
            recordActivity(respondingIp);
            Instant checkCompletedAt = currentInstant();
            if (!wasOnline
                    || hadMissedProbes
                    || previousDbLastSeen == null
                    || java.time.Duration.between(previousDbLastSeen, checkCompletedAt).getSeconds()
                            > 120) {
                self.markOnline(deviceId, respondingIp);
            }
            if (activityBroadcaster != null) {
                activityBroadcaster.fireAsync(
                        new com.gnm.resource.EventWebSocket.DiscoveryActivityEvent(
                                "TARGETED_SCAN_RESULT",
                                respondingIp,
                                "Responded to active scan",
                                displayName));
            }
            return;
        }

        String primaryIp = currentIps.get(0);
        LOG.debugf(
                "SmartPresence: %s targeted check failed. Recording missed active probe.",
                primaryIp);
        if (activityBroadcaster != null) {
            activityBroadcaster.fireAsync(
                    new com.gnm.resource.EventWebSocket.DiscoveryActivityEvent(
                            "TARGETED_SCAN_RESULT",
                            primaryIp,
                            "Did not respond to active scan",
                            displayName));
        }
        // Only write to PostgreSQL if the device is currently ONLINE (avoid redundant DB writes on
        // every retry cycle for devices that are already OFFLINE).
        if (wasOnline) {
            self.recordFailedProbe(
                    deviceId, primaryIp, currentIps, probeStartedAt, effMissedThreshold);
        }
    }

    @Transactional(Transactional.TxType.REQUIRES_NEW)
    public void recordFailedProbe(
            UUID deviceId,
            String primaryIp,
            List<String> currentIps,
            Instant probeStartedAt,
            int missedThreshold) {
        for (String ip : currentIps) {
            Instant memSeen = lastSeenMap.get(ip);
            if (memSeen != null && !memSeen.isBefore(probeStartedAt)) {
                return; // Late passive/ARP reply arrived before DB update
            }
        }
        PhysicalDevice device = PhysicalDevice.findById(deviceId);
        if (device == null || device.status == DeviceStatus.OFFLINE) {
            return;
        }
        if (device.lastSeen != null && !device.lastSeen.isBefore(probeStartedAt)) {
            return;
        }
        int missed = Math.max(0, device.consecutiveMissedProbes) + 1;
        device.consecutiveMissedProbes = missed;
        if (missed >= missedThreshold) {
            device.status = DeviceStatus.OFFLINE;
            device.persist();
            if (eventBroadcaster != null) {
                eventBroadcaster.fireAsync(
                        new FingerprintEngine.DeviceEvent(
                                "STATUS_CHANGE",
                                device.id.toString(),
                                device.displayName,
                                "OFFLINE",
                                primaryIp));
            }
            LOG.infof(
                    "SmartPresence: Marked device %s (%s) as OFFLINE after %d consecutive failed active probes.",
                    device.displayName, primaryIp, missed);
        } else {
            device.persist();
            LOG.debugf(
                    "SmartPresence: Device %s (%s) missed active probe %d/%d; keeping ONLINE.",
                    device.displayName, primaryIp, missed, missedThreshold);
        }
    }

    @Transactional(Transactional.TxType.REQUIRES_NEW)
    public void markOnline(java.util.UUID deviceId, String currentIp) {
        PhysicalDevice device = PhysicalDevice.findById(deviceId);
        if (device != null) {
            boolean statusChanged = (device.status != DeviceStatus.ONLINE);
            device.status = DeviceStatus.ONLINE;
            device.consecutiveMissedProbes = 0;
            device.lastSeen = currentInstant();
            device.persist();
            if (statusChanged && eventBroadcaster != null) {
                eventBroadcaster.fireAsync(
                        new FingerprintEngine.DeviceEvent(
                                "ONLINE",
                                device.id.toString(),
                                device.displayName,
                                "ONLINE",
                                currentIp));
            }
        }
    }

    @Transactional(Transactional.TxType.REQUIRES_NEW)
    public void markOfflineIfNoActiveIdentities(java.util.UUID deviceId, Instant evaluatedAt) {
        markOfflineIfNoActiveIdentities(deviceId, evaluatedAt, 0);
    }

    @Transactional(Transactional.TxType.REQUIRES_NEW)
    public void markOfflineIfNoActiveIdentities(
            java.util.UUID deviceId, Instant evaluatedAt, int graceSeconds) {
        PhysicalDevice device = PhysicalDevice.findById(deviceId);
        if (device == null || device.status == DeviceStatus.OFFLINE) {
            return;
        }
        // Re-check live DB state: a concurrent sighting may have activated an identity or updated
        // lastSeen after evaluatePresence() loaded its snapshot.
        long activeIdentities =
                com.gnm.model.NetworkIdentity.count(
                        "physicalDevice.id = ?1 and current = true and ipAddress is not null and ipAddress <> ''",
                        deviceId);
        if (activeIdentities > 0) {
            return;
        }
        if (evaluatedAt != null && device.lastSeen != null) {
            if (graceSeconds <= 0) {
                if (device.lastSeen.isAfter(evaluatedAt)) {
                    return;
                }
            } else if (java.time.Duration.between(device.lastSeen, evaluatedAt).getSeconds()
                    <= graceSeconds) {
                return;
            }
        }
        com.gnm.model.NetworkIdentity latestId =
                com.gnm.model.NetworkIdentity.find(
                                "physicalDevice.id = ?1 and ipAddress is not null order by lastSeen desc",
                                deviceId)
                        .firstResult();
        String fallbackIp = latestId != null ? latestId.ipAddress : null;
        markOfflineInternal(device, fallbackIp);
    }

    @Transactional(Transactional.TxType.REQUIRES_NEW)
    public void markOffline(java.util.UUID deviceId, String currentIp) {
        PhysicalDevice device = PhysicalDevice.findById(deviceId);
        if (device != null && device.status != DeviceStatus.OFFLINE) {
            markOfflineInternal(device, currentIp);
        }
    }

    private void markOfflineInternal(PhysicalDevice device, String currentIp) {
        device.status = DeviceStatus.OFFLINE;
        device.consecutiveMissedProbes = Math.max(device.consecutiveMissedProbes, 1);
        device.persist();
        if (eventBroadcaster != null) {
            eventBroadcaster.fireAsync(
                    new FingerprintEngine.DeviceEvent(
                            "STATUS_CHANGE",
                            device.id.toString(),
                            device.displayName,
                            "OFFLINE",
                            currentIp));
        }
        LOG.infof(
                "SmartPresence: Marked device %s (%s) as OFFLINE (no active network identities).",
                device.displayName, currentIp != null ? currentIp : "no-ip");
    }

    public DeviceLivenessManager(
            IcmpSweeper icmpSweeper,
            DeviceLivenessManager self,
            Event<FingerprintEngine.DeviceEvent> eventBroadcaster,
            Event<com.gnm.resource.EventWebSocket.DiscoveryActivityEvent> activityBroadcaster) {
        this(icmpSweeper, null, self, eventBroadcaster, activityBroadcaster);
    }

    @Inject
    public DeviceLivenessManager(
            IcmpSweeper icmpSweeper,
            PassivePacketListener passivePacketListener,
            DeviceLivenessManager self,
            Event<FingerprintEngine.DeviceEvent> eventBroadcaster,
            Event<com.gnm.resource.EventWebSocket.DiscoveryActivityEvent> activityBroadcaster) {
        this.icmpSweeper = icmpSweeper;
        this.passivePacketListener = passivePacketListener;
        this.self = self;
        this.eventBroadcaster = eventBroadcaster;
        this.activityBroadcaster = activityBroadcaster;
    }
}

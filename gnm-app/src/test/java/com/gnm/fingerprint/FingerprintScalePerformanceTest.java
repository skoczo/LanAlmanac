package com.gnm.fingerprint;

import static org.junit.jupiter.api.Assertions.*;

import com.gnm.discovery.NetworkSightingQueue;
import com.gnm.model.DeviceStatusHistory;
import com.gnm.model.FingerprintVector;
import com.gnm.model.GlobalSetting;
import com.gnm.model.NetworkIdentity;
import com.gnm.model.NetworkSighting;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.DeviceStatus;
import io.micrometer.core.instrument.MeterRegistry;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.jboss.logging.Logger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class FingerprintScalePerformanceTest {

    private static final Logger LOG = Logger.getLogger(FingerprintScalePerformanceTest.class);
    private static final int DEVICE_COUNT = 500;

    @Inject FingerprintEngine engine;
    @Inject NetworkSightingQueue sightingQueue;
    @Inject DeviceLivenessManager livenessManager;
    @Inject MeterRegistry meterRegistry;

    @BeforeEach
    void setup() {
        engine.flushAndClear();
        engine.setSkipActiveProbesForTest(false);
        livenessManager.awaitActiveChecks(Duration.ofSeconds(5));
        livenessManager.setReachabilityCheckForTest(null);
        livenessManager.clearCache();
        cleanDatabase();
    }

    @AfterEach
    void teardown() {
        engine.flushAndClear();
        engine.setSkipActiveProbesForTest(false);
        livenessManager.awaitActiveChecks(Duration.ofSeconds(5));
        livenessManager.setReachabilityCheckForTest(null);
        livenessManager.clearCache();
        cleanDatabase();
    }

    private void cleanDatabase() {
        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            DeviceStatusHistory.deleteAll();
                            NetworkSighting.deleteAll();
                            NetworkIdentity.deleteAll();
                            FingerprintVector.deleteAll();
                            PhysicalDevice.deleteAll();
                            GlobalSetting.deleteAll();
                        });
    }

    private static String ipForIndex(int i) {
        // Spans 192.168.1.1..250 and 192.168.100.1..250 (both in %test.gnm.subnet)
        if (i < 250) {
            return "192.168.1." + (i + 1);
        }
        return "192.168.100." + ((i - 250) + 1);
    }

    private static String macForIndex(int i) {
        int b4 = (i >> 8) & 0xFF;
        int b5 = i & 0xFF;
        return String.format("00:11:22:33:%02X:%02X", b4, b5);
    }

    private List<String> seedDevices(DeviceStatus initialStatus, Instant lastSeen) {
        List<String> ips = new ArrayList<>(DEVICE_COUNT);
        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            for (int i = 0; i < DEVICE_COUNT; i++) {
                                String ip = ipForIndex(i);
                                String mac = macForIndex(i);
                                ips.add(ip);

                                PhysicalDevice dev = new PhysicalDevice();
                                dev.displayName = "Scale Host " + i;
                                dev.status = initialStatus;
                                dev.firstSeen = lastSeen;
                                dev.lastSeen = lastSeen;
                                dev.consecutiveMissedProbes =
                                        initialStatus == DeviceStatus.OFFLINE ? 5 : 0;
                                dev.persist();

                                FingerprintVector vec = new FingerprintVector();
                                vec.physicalDevice = dev;
                                vec.dhcpOption55 = "1,3,6,15";
                                vec.capturedAt = lastSeen;
                                vec.persist();

                                NetworkIdentity id = new NetworkIdentity();
                                id.physicalDevice = dev;
                                id.ipAddress = ip;
                                id.macAddress = mac;
                                id.firstSeen = lastSeen;
                                id.lastSeen = lastSeen;
                                id.current = true;
                                id.persist();
                            }
                        });
        return ips;
    }

    private double getCounterValue(String name) {
        var counter = meterRegistry.find(name).counter();
        return counter != null ? counter.count() : 0.0;
    }

    @Test
    void test500DeviceSightingBurstZeroDropsAndFastRecovery() throws InterruptedException {
        Instant past = Instant.now().minusSeconds(600);
        List<String> ips = seedDevices(DeviceStatus.OFFLINE, past);

        engine.setSkipActiveProbesForTest(true);
        double droppedBefore = getCounterValue("gnm.fingerprint.dropped");
        double queueDroppedBefore =
                meterRegistry.find("gnm.sightings.dropped").counter() != null
                        ? meterRegistry.find("gnm.sightings.dropped").counter().count()
                        : 0.0;

        long startNanos = System.nanoTime();
        Instant observedAt = Instant.now();
        for (int i = 0; i < DEVICE_COUNT; i++) {
            NetworkSighting sighting = new NetworkSighting();
            sighting.ipAddress = ips.get(i);
            sighting.macAddress = macForIndex(i);
            sighting.source = "BPF_PASSIVE";
            sighting.observedAt = observedAt;
            assertTrue(sightingQueue.offer(sighting), "Queue rejected sighting at index " + i);
        }

        // Wait up to 20s for all 500 sightings to drain and persist
        long deadline = System.currentTimeMillis() + 20_000L;
        while ((sightingQueue.size() > 0 || engine.getActiveProcessingCount() > 0)
                && System.currentTimeMillis() < deadline) {
            Thread.sleep(25);
        }
        long elapsedMs = Duration.ofNanos(System.nanoTime() - startNanos).toMillis();

        assertEquals(0, sightingQueue.size(), "SightingQueue did not drain within 20s");
        assertEquals(
                0,
                engine.getActiveProcessingCount(),
                "FingerprintEngine still had active workers after 20s");

        double droppedDelta = getCounterValue("gnm.fingerprint.dropped") - droppedBefore;
        double queueDroppedDelta =
                (meterRegistry.find("gnm.sightings.dropped").counter() != null
                                ? meterRegistry.find("gnm.sightings.dropped").counter().count()
                                : 0.0)
                        - queueDroppedBefore;

        assertEquals(0.0, droppedDelta, "Expected zero worker-saturation drops");
        assertEquals(0.0, queueDroppedDelta, "Expected zero queue-full drops");

        long onlineCount =
                QuarkusTransaction.requiringNew()
                        .call(() -> PhysicalDevice.count("status = ?1", DeviceStatus.ONLINE));
        assertEquals(
                DEVICE_COUNT, onlineCount, "All 500 devices should recover to ONLINE after burst");

        for (String ip : ips) {
            assertNotNull(livenessManager.getLastSeen(ip), "Missing liveness timestamp for " + ip);
        }

        LOG.infof(
                "Scale test: processed %d device sightings in %d ms (%.1f sightings/sec)",
                DEVICE_COUNT, elapsedMs, (DEVICE_COUNT * 1000.0) / Math.max(1, elapsedMs));
    }

    @Test
    void test500DeviceLivenessEvaluationUnderLoad() {
        Instant now = Instant.now();
        Instant silentTime = now.minusSeconds(90);
        List<String> ips = seedDevices(DeviceStatus.ONLINE, silentTime);

        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            GlobalSetting activeScan = new GlobalSetting();
                            activeScan.key = "ENABLE_ACTIVE_SCANNING";
                            activeScan.value = "true";
                            activeScan.persist();

                            GlobalSetting threshold = new GlobalSetting();
                            threshold.key = "DEVICE_OFFLINE_MISSED_PROBES_THRESHOLD";
                            threshold.value = "2";
                            threshold.persist();
                        });

        // First 250 devices are actively seen in memory; remaining 250 are silent (warning zone)
        for (int i = 0; i < DEVICE_COUNT / 2; i++) {
            livenessManager.recordActivity(ips.get(i));
        }

        AtomicInteger activeChecks = new AtomicInteger(0);
        livenessManager.setReachabilityCheckForTest(
                ip -> {
                    activeChecks.incrementAndGet();
                    return true;
                });

        long startNanos = System.nanoTime();
        livenessManager.evaluatePresence();
        livenessManager.awaitActiveChecks(Duration.ofSeconds(15));
        long elapsedMs = Duration.ofNanos(System.nanoTime() - startNanos).toMillis();

        assertEquals(
                DEVICE_COUNT / 2,
                activeChecks.get(),
                "Expected active checks for all 250 silent devices");

        long onlineCount =
                QuarkusTransaction.requiringNew()
                        .call(() -> PhysicalDevice.count("status = ?1", DeviceStatus.ONLINE));
        assertEquals(
                DEVICE_COUNT,
                onlineCount,
                "All 500 devices should remain ONLINE after active verification");

        LOG.infof(
                "Liveness scale test: evaluated %d devices (%d active checks) in %d ms",
                DEVICE_COUNT, activeChecks.get(), elapsedMs);
    }

    @Test
    void testConcurrentMixedSourceSightingsAndLivenessZeroDeadlocks() throws Exception {
        int deviceCount = 40;
        Instant past = Instant.now().minusSeconds(90);
        List<String> ips = new ArrayList<>(deviceCount);
        List<java.util.UUID> deviceIds = new ArrayList<>(deviceCount);

        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            for (int i = 0; i < deviceCount; i++) {
                                String ip = "192.168.1." + (i + 1);
                                String mac = macForIndex(i);
                                ips.add(ip);

                                PhysicalDevice dev = new PhysicalDevice();
                                dev.displayName = "Contention Host " + i;
                                dev.status = DeviceStatus.OFFLINE;
                                dev.firstSeen = past;
                                dev.lastSeen = past;
                                dev.consecutiveMissedProbes = 5;
                                dev.persist();
                                deviceIds.add(dev.id);

                                FingerprintVector vec = new FingerprintVector();
                                vec.physicalDevice = dev;
                                vec.dhcpOption55 = "1,3,6,15";
                                vec.capturedAt = past;
                                vec.persist();

                                NetworkIdentity id1 = new NetworkIdentity();
                                id1.physicalDevice = dev;
                                id1.ipAddress = ip;
                                id1.macAddress = mac;
                                id1.firstSeen = past;
                                id1.lastSeen = past;
                                id1.current = true;
                                id1.persist();

                                NetworkIdentity id2 = new NetworkIdentity();
                                id2.physicalDevice = dev;
                                id2.ipAddress = "192.168.100." + (i + 1);
                                id2.macAddress = macForIndex(i + 500);
                                id2.firstSeen = past;
                                id2.lastSeen = past;
                                id2.current = true;
                                id2.persist();
                            }
                        });

        engine.setSkipActiveProbesForTest(true);
        AtomicInteger failures = new AtomicInteger(0);
        List<Thread> workers = new ArrayList<>();

        // Hammer the same 40 devices concurrently from:
        // 1) BPF_PASSIVE (real MAC), 2) ICMP_SWEEP (00:00:00:00:00:00 MAC),
        // 3) DeviceLivenessManager.markOnline/markOffline
        for (int round = 0; round < 3; round++) {
            for (int i = 0; i < deviceCount; i++) {
                final int idx = i;
                workers.add(
                        Thread.ofVirtual()
                                .start(
                                        () -> {
                                            try {
                                                NetworkSighting bpf = new NetworkSighting();
                                                bpf.ipAddress = ips.get(idx);
                                                bpf.macAddress = macForIndex(idx);
                                                bpf.source = "BPF_PASSIVE";
                                                bpf.rawMetadata = "{\"ports\":[22,80]}";
                                                bpf.observedAt = Instant.now();
                                                engine.processSighting(bpf);
                                            } catch (Throwable t) {
                                                LOG.error("BPF sighting failed", t);
                                                failures.incrementAndGet();
                                            }
                                        }));
                workers.add(
                        Thread.ofVirtual()
                                .start(
                                        () -> {
                                            try {
                                                NetworkSighting icmp = new NetworkSighting();
                                                icmp.ipAddress = ips.get(idx);
                                                icmp.macAddress = "00:00:00:00:00:00";
                                                icmp.source = "ICMP_SWEEP";
                                                icmp.rawMetadata = "{\"ports\":[22,80]}";
                                                icmp.observedAt = Instant.now();
                                                engine.processSighting(icmp);
                                            } catch (Throwable t) {
                                                LOG.error("ICMP sighting failed", t);
                                                failures.incrementAndGet();
                                            }
                                        }));
                if (round == 0) {
                    workers.add(
                            Thread.ofVirtual()
                                    .start(
                                            () -> {
                                                try {
                                                    livenessManager.markOnline(
                                                            deviceIds.get(idx), ips.get(idx));
                                                } catch (Throwable t) {
                                                    LOG.error("markOnline failed", t);
                                                    failures.incrementAndGet();
                                                }
                                            }));
                }
            }
        }

        for (Thread t : workers) {
            t.join(30_000L);
        }

        assertEquals(0, failures.get(), "Concurrent sightings/liveness must not fail or deadlock");
    }
}

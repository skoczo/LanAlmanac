package com.gnm.fingerprint;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.gnm.metrics.GnmMetrics;
import com.gnm.model.DeviceStatusHistory;
import com.gnm.model.FingerprintCorrelationEvent;
import com.gnm.model.FingerprintVector;
import com.gnm.model.NetworkIdentity;
import com.gnm.model.NetworkService;
import com.gnm.model.NetworkSighting;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import com.gnm.model.enums.PortScanState;
import com.gnm.service.scanner.BackgroundScannerService;
import com.gnm.service.scanner.PortScannerEngine;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class ConcurrencyAndIngestHygieneTest {

    @Inject DeviceIdentityManager identityManager;
    @Inject BackgroundScannerService scannerService;
    @Inject MeterRegistry meterRegistry;

    @BeforeEach
    @AfterEach
    void cleanup() {
        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            FingerprintCorrelationEvent.deleteAll();
                            NetworkService.deleteAll();
                            NetworkIdentity.deleteAll();
                            DeviceStatusHistory.deleteAll();
                            FingerprintVector.deleteAll();
                            PhysicalDevice.deleteAll();
                        });
    }

    @Test
    void failedPortScanResetsScanInProgressStateAndIncrementsFailureMetric() {
        UUID devId =
                QuarkusTransaction.requiringNew()
                        .call(
                                () -> {
                                    PhysicalDevice d = new PhysicalDevice();
                                    d.displayName = "scan-fail-host";
                                    d.deviceType = DeviceType.SERVER;
                                    d.status = DeviceStatus.ONLINE;
                                    d.portScanState = PortScanState.PENDING;
                                    d.firstSeen = Instant.now();
                                    d.lastSeen = Instant.now();
                                    d.persist();

                                    NetworkIdentity id = new NetworkIdentity();
                                    id.physicalDevice = d;
                                    id.ipAddress = "192.168.1.88";
                                    id.macAddress = "00:11:22:33:44:88";
                                    id.current = true;
                                    id.firstSeen = Instant.now();
                                    id.lastSeen = Instant.now();
                                    id.persist();
                                    return d.id;
                                });

        PortScannerEngine failingEngine = mock(PortScannerEngine.class);
        when(failingEngine.scanPorts(anyString(), anyList(), anyInt()))
                .thenThrow(new RuntimeException("simulated scan boom"));

        BackgroundScannerService isolatedScanner = new BackgroundScannerService(failingEngine);
        isolatedScanner.setMetricsForTest(new GnmMetrics(meterRegistry));

        Counter failedBefore = meterRegistry.find("gnm.scans.failed").counter();
        double beforeCount = failedBefore != null ? failedBefore.count() : 0.0;

        assertThrows(RuntimeException.class, () -> isolatedScanner.scanDevice(devId));

        PhysicalDevice reloaded = PhysicalDevice.findById(devId);
        assertEquals(
                PortScanState.PENDING,
                reloaded.portScanState,
                "Failed port scan must never leave device stuck in SCAN_IN_PROGRESS");

        Counter failedAfter = meterRegistry.find("gnm.scans.failed").counter();
        assertTrue(failedAfter != null && failedAfter.count() >= beforeCount + 1.0);
    }

    @Test
    void staleScanInProgressDevicesAreReconciledOnStartup() {
        UUID staleId =
                QuarkusTransaction.requiringNew()
                        .call(
                                () -> {
                                    PhysicalDevice d = new PhysicalDevice();
                                    d.displayName = "stale-scan-host";
                                    d.deviceType = DeviceType.SERVER;
                                    d.status = DeviceStatus.ONLINE;
                                    d.portScanState = PortScanState.SCAN_IN_PROGRESS;
                                    d.firstSeen = Instant.now();
                                    d.lastSeen = Instant.now();
                                    d.persist();
                                    return d.id;
                                });

        scannerService.reconcileStaleScans();

        PhysicalDevice reloaded = PhysicalDevice.findById(staleId);
        assertEquals(PortScanState.PENDING, reloaded.portScanState);
    }

    @Test
    void identityMatchingCharacterisationPreservesRandomizedMergeAndStrictMacSeparation() {
        // 1. Seed initial randomized MAC device with rich DHCP+ports fingerprint
        NetworkSighting s1 = new NetworkSighting();
        s1.ipAddress = "192.168.1.40";
        s1.macAddress = "02:AA:BB:CC:DD:01"; // locally administered (bit 1 set)
        s1.source = "DHCP_SNIFF";
        s1.observedAt = Instant.now();

        FingerprintVector fv1 = new FingerprintVector();
        fv1.dhcpOption55 = "1,3,6,15,28,42,119,252";
        fv1.dhcpOption60 = "android-dhcp-14";
        fv1.hostname = "pixel-phone";
        fv1.openPorts = List.of(62078, 8008);

        identityManager.saveSightingInTransaction(s1, fv1, "pixel-phone");

        // 2. Same randomized fingerprint rotates MAC & IP -> must merge into same device!
        NetworkSighting s2 = new NetworkSighting();
        s2.ipAddress = "192.168.1.41";
        s2.macAddress = "02:AA:BB:CC:DD:99";
        s2.source = "DHCP_SNIFF";
        s2.observedAt = Instant.now().plusSeconds(10);

        FingerprintVector fv2 = new FingerprintVector();
        fv2.dhcpOption55 = "1,3,6,15,28,42,119,252";
        fv2.dhcpOption60 = "android-dhcp-14";
        fv2.hostname = "pixel-phone";
        fv2.openPorts = List.of(62078, 8008);

        identityManager.saveSightingInTransaction(s2, fv2, "pixel-phone");

        List<PhysicalDevice> afterRandMerge = PhysicalDevice.listAll();
        assertEquals(
                1,
                afterRandMerge.size(),
                "Randomized MAC rotation with matching signals must merge");

        // 3. Different globally unique MAC even with similar signals -> must NEVER merge!
        NetworkSighting g1 = new NetworkSighting();
        g1.ipAddress = "192.168.1.50";
        g1.macAddress = "00:11:22:33:44:10";
        g1.source = "MANUAL_DISCOVERY";
        g1.observedAt = Instant.now();
        FingerprintVector gfv1 = new FingerprintVector();
        gfv1.dhcpOption55 = "1,3,6,15";
        gfv1.openPorts = List.of(22, 80);
        identityManager.saveSightingInTransaction(g1, gfv1, "laptop-a");

        NetworkSighting g2 = new NetworkSighting();
        g2.ipAddress = "192.168.1.51";
        g2.macAddress = "00:11:22:33:44:20";
        g2.source = "MANUAL_DISCOVERY";
        g2.observedAt = Instant.now();
        FingerprintVector gfv2 = new FingerprintVector();
        gfv2.dhcpOption55 = "1,3,6,15";
        gfv2.openPorts = List.of(22, 80);
        identityManager.saveSightingInTransaction(g2, gfv2, "laptop-b");

        NetworkIdentity idA = NetworkIdentity.find("macAddress", "00:11:22:33:44:10").firstResult();
        NetworkIdentity idB = NetworkIdentity.find("macAddress", "00:11:22:33:44:20").firstResult();
        assertNotNull(idA);
        assertNotNull(idB);
        assertNotEquals(
                idA.physicalDevice.id,
                idB.physicalDevice.id,
                "Distinct globally unique MACs must remain separate physical devices");
    }

    @Test
    void productionCodeUsesVirtualThreadsInsteadOfLegacyThreadPoolsOrNewThread()
            throws IOException {
        Path srcMain = Path.of("src/main/java");
        if (!Files.exists(srcMain)) {
            srcMain = Path.of("gnm-app/src/main/java");
        }
        try (Stream<Path> walk = Files.walk(srcMain)) {
            List<String> offending =
                    walk.filter(p -> p.toString().endsWith(".java"))
                            .filter(
                                    p -> {
                                        try {
                                            String content = Files.readString(p);
                                            return content.contains("new ThreadPoolExecutor(")
                                                    || content.contains("newScheduledThreadPool(")
                                                    || content.contains("newCachedThreadPool(")
                                                    || content.contains("new Thread(")
                                                    || (content.contains("Thread.ofPlatform(")
                                                            && !p.toString()
                                                                    .endsWith(
                                                                            "PassivePacketListener.java"));
                                        } catch (IOException e) {
                                            return false;
                                        }
                                    })
                            .map(Path::toString)
                            .toList();
            assertTrue(
                    offending.isEmpty(),
                    "Legacy thread pools / raw new Thread prohibited by Invariant #2: "
                            + offending);
        }
    }
}

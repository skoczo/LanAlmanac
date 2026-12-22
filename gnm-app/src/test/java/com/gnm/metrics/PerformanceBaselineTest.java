package com.gnm.metrics;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasSize;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.gnm.fingerprint.SimilarityEngine;
import com.gnm.model.DeviceStatusHistory;
import com.gnm.model.FingerprintCorrelationEvent;
import com.gnm.model.FingerprintVector;
import com.gnm.model.NetworkIdentity;
import com.gnm.model.NetworkService;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import io.micrometer.core.instrument.MeterRegistry;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.security.TestSecurity;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManagerFactory;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.hibernate.SessionFactory;
import org.hibernate.stat.Statistics;
import org.jboss.logging.Logger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class PerformanceBaselineTest {

    private static final Logger LOG = Logger.getLogger(PerformanceBaselineTest.class);

    @Inject EntityManagerFactory entityManagerFactory;
    @Inject SimilarityEngine similarityEngine;
    @Inject GnmMetrics gnmMetrics;
    @Inject MeterRegistry meterRegistry;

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
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void captureBaselineMetricsAndLatencyOnFiftySeededDevices() {
        List<FingerprintVector> vectors = new ArrayList<>(50);
        long seedStartNs = System.nanoTime();
        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            DeviceStatusHistory.deleteAll();
                            FingerprintCorrelationEvent.deleteAll();
                            NetworkService.deleteAll();
                            NetworkIdentity.deleteAll();
                            FingerprintVector.deleteAll();
                            PhysicalDevice.deleteAll();

                            Instant now = Instant.now();
                            for (int i = 0; i < 50; i++) {
                                PhysicalDevice d = new PhysicalDevice();
                                d.displayName = "baseline-host-" + i;
                                d.deviceType = DeviceType.SERVER;
                                d.status = DeviceStatus.ONLINE;
                                d.firstSeen = now;
                                d.lastSeen = now;
                                d.persist();

                                NetworkIdentity id = new NetworkIdentity();
                                id.physicalDevice = d;
                                id.ipAddress = "192.168.1." + (10 + i);
                                id.macAddress = String.format("AA:BB:CC:00:00:%02X", i);
                                id.hostname = d.displayName;
                                id.current = true;
                                id.firstSeen = now;
                                id.lastSeen = now;
                                id.persist();

                                FingerprintVector fv = new FingerprintVector();
                                fv.physicalDevice = d;
                                fv.hostname = d.displayName;
                                fv.dhcpOption55 = "1,3,6,15,28,42";
                                fv.openPorts = List.of(22, 80, 443);
                                fv.capturedAt = now;
                                fv.persist();
                                vectors.add(fv);
                            }
                        });
        long seedMs = Duration.ofNanos(System.nanoTime() - seedStartNs).toMillis();

        SessionFactory sessionFactory = entityManagerFactory.unwrap(SessionFactory.class);
        Statistics stats = sessionFactory.getStatistics();
        boolean prevStatsEnabled = stats.isStatisticsEnabled();
        stats.setStatisticsEnabled(true);
        stats.clear();

        long apiStartNs = System.nanoTime();
        try {
            given().when()
                    .get("/api/devices")
                    .then()
                    .statusCode(200)
                    .body("$", hasSize(greaterThanOrEqualTo(50)));
        } finally {
            long queryCount = stats.getPrepareStatementCount();
            long apiMs = Duration.ofNanos(System.nanoTime() - apiStartNs).toMillis();
            stats.setStatisticsEnabled(prevStatsEnabled);

            long simStartNs = System.nanoTime();
            FingerprintVector probe = vectors.getFirst();
            for (int r = 0; r < 20; r++) {
                for (FingerprintVector candidate : vectors) {
                    similarityEngine.calculateSimilarity(probe, candidate);
                }
            }
            long simMs = Duration.ofNanos(System.nanoTime() - simStartNs).toMillis();
            long heapMb =
                    (Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory())
                            / (1024 * 1024);

            LOG.infof(
                    "BASELINE_METRICS devices=50 seedMs=%d listDevicesMs=%d listDevicesSqlCount=%d sim1000PairMs=%d heapUsedMb=%d",
                    seedMs, apiMs, queryCount, simMs, heapMb);
            assertTrue(apiMs >= 0);
        }

        gnmMetrics.recordSightingLatency(Duration.ofMillis(12));
        gnmMetrics.recordProbe("TestProbe", Duration.ofMillis(5), true);
        gnmMetrics.recordProbe("TestProbe", Duration.ofMillis(7), false);
        gnmMetrics.recordScan(Duration.ofMillis(40), true);
        gnmMetrics.recordWorkerCall("/v1/health", "success", Duration.ofMillis(9));

        assertTrue(meterRegistry.find("gnm.sighting.latency").timer() != null);
        assertTrue(
                meterRegistry.find("gnm.probe.duration").tag("probe", "TestProbe").timer() != null);
        assertTrue(meterRegistry.find("gnm.scan.duration").timer() != null);
        assertTrue(meterRegistry.find("gnm.worker.calls").tag("op", "/v1/health").timer() != null);
    }
}

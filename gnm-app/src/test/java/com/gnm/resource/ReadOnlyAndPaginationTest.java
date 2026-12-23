package com.gnm.resource;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.gnm.auth.AccessGrant;
import com.gnm.auth.Permissions;
import com.gnm.fingerprint.FingerprintEngine;
import com.gnm.model.DeviceStatusHistory;
import com.gnm.model.FingerprintCorrelationEvent;
import com.gnm.model.FingerprintVector;
import com.gnm.model.NetworkIdentity;
import com.gnm.model.NetworkService;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.ThreatEvent;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.security.TestSecurity;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManagerFactory;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.hibernate.SessionFactory;
import org.hibernate.stat.Statistics;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class ReadOnlyAndPaginationTest {

    @Inject EntityManagerFactory entityManagerFactory;
    @Inject FingerprintEngine fingerprintEngine;

    @BeforeEach
    void flushAsyncIngest() {
        fingerprintEngine.flushAndClear();
    }

    @AfterEach
    void cleanup() {
        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            AccessGrant.deleteAll();
                            ThreatEvent.deleteAll();
                            FingerprintCorrelationEvent.deleteAll();
                            NetworkService.deleteAll();
                            NetworkIdentity.deleteAll();
                            DeviceStatusHistory.deleteAll();
                            FingerprintVector.deleteAll();
                            PhysicalDevice.deleteAll();
                        });
    }

    @Test
    @TestSecurity(user = "viewer", roles = "gnm-viewer")
    void getThreatsMustBeStrictlyReadOnlyAndNeverMutateRows() {
        UUID threatId =
                QuarkusTransaction.requiringNew()
                        .call(
                                () -> {
                                    ThreatEvent.deleteAll();
                                    PhysicalDevice dev = new PhysicalDevice();
                                    dev.displayName = "known-dev";
                                    dev.deviceType = DeviceType.SERVER;
                                    dev.status = DeviceStatus.ONLINE;
                                    dev.firstSeen = Instant.now();
                                    dev.lastSeen = Instant.now();
                                    dev.persist();

                                    NetworkIdentity id = new NetworkIdentity();
                                    id.physicalDevice = dev;
                                    id.ipAddress = "192.168.1.77";
                                    id.macAddress = "AA:11:22:33:44:55";
                                    id.current = true;
                                    id.firstSeen = Instant.now();
                                    id.lastSeen = Instant.now();
                                    id.persist();

                                    ThreatEvent threat = new ThreatEvent();
                                    threat.severity = "HIGH";
                                    threat.description =
                                            "Rogue Device Detected: unapproved host on LAN";
                                    threat.macAddress = "AA:11:22:33:44:55";
                                    threat.ipAddress = "192.168.1.77";
                                    threat.physicalDeviceId = null;
                                    threat.resolved = false;
                                    threat.detectedAt = Instant.now();
                                    threat.persist();
                                    return threat.id;
                                });

        given().when().get("/api/threats").then().statusCode(200);
        given().when().get("/api/threats").then().statusCode(200);

        ThreatEvent reloaded = ThreatEvent.findById(threatId);
        assertFalse(reloaded.resolved, "GET /api/threats must never auto-resolve threats");
        assertNull(reloaded.physicalDeviceId, "GET /api/threats must not mutate DB foreign keys");
    }

    @Test
    @TestSecurity(user = "viewer", roles = "gnm-viewer")
    void getAllDevicesPaginatesClampsSizeAndUsesConstantBoundedQueries() {
        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            AccessGrant.deleteAll();
                            DeviceStatusHistory.deleteAll();
                            FingerprintCorrelationEvent.deleteAll();
                            NetworkService.deleteAll();
                            NetworkIdentity.deleteAll();
                            FingerprintVector.deleteAll();
                            PhysicalDevice.deleteAll();

                            AccessGrant viewerGrant = new AccessGrant();
                            viewerGrant.subjectType = AccessGrant.SubjectType.USER;
                            viewerGrant.subjectId = "viewer";
                            viewerGrant.scopeType = AccessGrant.ScopeType.ALL;
                            viewerGrant.permissions = java.util.Set.of(Permissions.DEVICE_VIEW);
                            viewerGrant.createdBy = "test";
                            viewerGrant.createdAt = Instant.now();
                            viewerGrant.persist();

                            Instant now = Instant.now();
                            for (int i = 0; i < 30; i++) {
                                PhysicalDevice d = new PhysicalDevice();
                                d.displayName = String.format("paged-dev-%02d", i);
                                d.deviceType = DeviceType.SERVER;
                                d.status = DeviceStatus.ONLINE;
                                d.firstSeen = now;
                                d.lastSeen = now;
                                d.persist();

                                NetworkIdentity id = new NetworkIdentity();
                                id.physicalDevice = d;
                                id.ipAddress = "192.168.1." + (20 + i);
                                id.macAddress = String.format("00:AA:BB:CC:00:%02X", i);
                                id.current = true;
                                id.firstSeen = now;
                                id.lastSeen = now;
                                id.persist();

                                FingerprintVector fv = new FingerprintVector();
                                fv.physicalDevice = d;
                                fv.hostname = d.displayName;
                                fv.openPorts = List.of(22, 443);
                                fv.capturedAt = now;
                                fv.persist();
                            }
                        });

        given().when()
                .get("/api/devices?page=1&size=5")
                .then()
                .statusCode(200)
                .header("X-Total-Count", equalTo("30"))
                .header("X-Page", equalTo("1"))
                .header("X-Page-Size", equalTo("5"))
                .body("$", hasSize(5));

        given().when()
                .get("/api/devices?page=0&size=500")
                .then()
                .statusCode(200)
                .header("X-Page-Size", equalTo("200"));

        SessionFactory sf = entityManagerFactory.unwrap(SessionFactory.class);
        Statistics stats = sf.getStatistics();
        boolean prev = stats.isStatisticsEnabled();
        stats.setStatisticsEnabled(true);
        stats.clear();
        try {
            given().when()
                    .get("/api/devices?page=0&size=30")
                    .then()
                    .statusCode(200)
                    .body("$", hasSize(30));
            long stmtCount = stats.getPrepareStatementCount();
            assertTrue(
                    stmtCount <= 9,
                    "Expected constant batched SQL queries (<=9), got " + stmtCount);
        } finally {
            stats.setStatisticsEnabled(prev);
        }
    }
}

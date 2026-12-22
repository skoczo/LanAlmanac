package com.gnm.health;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.gnm.discovery.NetworkSightingQueue;
import com.gnm.model.NetworkSighting;
import com.gnm.pkgmgmt.client.PkgWorkerClient;
import com.gnm.pkgmgmt.client.PkgWorkerException;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.security.TestSecurity;
import jakarta.inject.Inject;
import org.eclipse.microprofile.health.HealthCheckResponse;
import org.eclipse.microprofile.health.Readiness;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class HealthAndMetricsEndpointTest {

    @Inject NetworkSightingQueue sightingQueue;
    @Inject MeterRegistry meterRegistry;
    @Inject @Readiness DatabaseHealthCheck databaseHealthCheck;
    @Inject @Readiness DiscoveryHealthCheck discoveryHealthCheck;

    @AfterEach
    void cleanup() {
        sightingQueue.clear();
    }

    @Test
    void livenessAndReadinessAreExposedAndReportUp() {
        given().when().get("/q/health/live").then().statusCode(200).body("status", is("UP"));

        given().when()
                .get("/q/health/ready")
                .then()
                .statusCode(200)
                .body("status", is("UP"))
                .body("checks.name", hasItem("database"))
                .body("checks.name", hasItem("pkg-worker"))
                .body("checks.name", hasItem("discovery"));

        assertEquals(HealthCheckResponse.Status.UP, databaseHealthCheck.call().getStatus());
        assertEquals(HealthCheckResponse.Status.UP, discoveryHealthCheck.call().getStatus());
    }

    @Test
    void pkgWorkerReadinessFlipsDownWhenWorkerUnreachableAndCheckEnabled() {
        PkgWorkerClient failingClient = mock(PkgWorkerClient.class);
        when(failingClient.getHealth())
                .thenThrow(new PkgWorkerException("WORKER_DOWN", "connection refused", 503));

        PkgWorkerHealthCheck check = new PkgWorkerHealthCheck(failingClient, true);
        HealthCheckResponse response = check.call();
        assertEquals(HealthCheckResponse.Status.DOWN, response.getStatus());
    }

    @Test
    void databaseReadinessFlipsDownWhenDataSourceFails() throws Exception {
        io.agroal.api.AgroalDataSource failingDs = mock(io.agroal.api.AgroalDataSource.class);
        when(failingDs.getConnection()).thenThrow(new java.sql.SQLException("db down"));

        DatabaseHealthCheck check = new DatabaseHealthCheck(failingDs);
        assertEquals(HealthCheckResponse.Status.DOWN, check.call().getStatus());
    }

    @Test
    void prometheusMetricsRequiresAdminAuthentication() {
        given().when().get("/q/metrics").then().statusCode(401);
    }

    @Test
    @TestSecurity(user = "viewer", roles = "gnm-viewer")
    void prometheusMetricsForbidsViewerRole() {
        given().when().get("/q/metrics").then().statusCode(403);
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void prometheusMetricsExposesGnmMetersForAdminAndCountsQueueDrops() {
        Counter droppedBefore =
                meterRegistry.find("gnm.sightings.dropped").tag("reason", "queue_full").counter();
        double initialDrops = droppedBefore != null ? droppedBefore.count() : 0.0;

        // Deterministic bounded-queue overflow test (isolated from background FingerprintEngine
        // poller)
        NetworkSightingQueue isolatedQueue =
                new NetworkSightingQueue(new com.gnm.metrics.GnmMetrics(meterRegistry));
        for (int i = 0; i < 1005; i++) {
            NetworkSighting s = new NetworkSighting();
            s.ipAddress = "192.168.1." + (1 + (i % 200));
            s.macAddress = "00:11:22:33:44:55";
            boolean ok = isolatedQueue.offer(s);
            if (i < 1000) {
                assertTrue(ok);
            } else {
                assertFalse(ok);
            }
        }
        isolatedQueue.clear();

        // Also offer a sighting through the live CDI-managed queue
        NetworkSighting liveSighting = new NetworkSighting();
        liveSighting.ipAddress = "192.168.1.42";
        liveSighting.macAddress = "00:11:22:33:44:66";
        assertTrue(sightingQueue.offer(liveSighting));

        Counter droppedAfter =
                meterRegistry.find("gnm.sightings.dropped").tag("reason", "queue_full").counter();
        assertTrue(droppedAfter != null && droppedAfter.count() >= initialDrops + 5.0);

        given().when()
                .get("/q/metrics")
                .then()
                .statusCode(200)
                .body(containsString("gnm_sightings_offered_total"))
                .body(containsString("gnm_sightings_dropped_total"))
                .body(containsString("gnm_sighting_queue_depth"));
    }
}

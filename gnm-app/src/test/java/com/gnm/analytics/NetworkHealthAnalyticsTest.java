package com.gnm.analytics;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;

import com.gnm.auth.AccessGrant;
import com.gnm.auth.Permissions;
import com.gnm.model.DeviceStatusHistory;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.security.TestSecurity;
import jakarta.ws.rs.core.MediaType;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class NetworkHealthAnalyticsTest {

    private UUID flappyId;
    private UUID stableId;

    @BeforeEach
    void seedAnalyticsData() {
        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            AccessGrant.deleteAll();
                            DeviceUptimeDaily.deleteAll();
                            DeviceStatusHistory.deleteAll();
                            PhysicalDevice.deleteAll();

                            PhysicalDevice flappy = new PhysicalDevice();
                            flappy.displayName = "flappy-ap";
                            flappy.deviceType = DeviceType.SERVER;
                            flappy.status = DeviceStatus.ONLINE;
                            flappy.firstSeen = Instant.now();
                            flappy.lastSeen = Instant.now();
                            flappy.persist();
                            flappyId = flappy.id;

                            for (int i = 0; i < 8; i++) {
                                DeviceStatusHistory h = new DeviceStatusHistory();
                                h.physicalDevice = flappy;
                                h.status =
                                        (i % 2 == 0) ? DeviceStatus.OFFLINE : DeviceStatus.ONLINE;
                                h.ipAddress = "192.168.1.60";
                                h.timestamp = Instant.now().minusSeconds(300L * (i + 1));
                                h.persist();
                            }

                            PhysicalDevice stable = new PhysicalDevice();
                            stable.displayName = "stable-nas";
                            stable.deviceType = DeviceType.SERVER;
                            stable.status = DeviceStatus.ONLINE;
                            stable.firstSeen = Instant.now();
                            stable.lastSeen = Instant.now();
                            stable.persist();
                            stableId = stable.id;

                            DeviceStatusHistory single = new DeviceStatusHistory();
                            single.physicalDevice = stable;
                            single.status = DeviceStatus.ONLINE;
                            single.ipAddress = "192.168.1.61";
                            single.timestamp = Instant.now().minusSeconds(600);
                            single.persist();

                            DeviceUptimeDaily rollup = new DeviceUptimeDaily();
                            rollup.physicalDeviceId = stableId;
                            rollup.day = LocalDate.now(ZoneOffset.UTC);
                            rollup.onlineSeconds = 82800;
                            rollup.offlineSeconds = 3600;
                            rollup.transitions = 1;
                            rollup.persist();

                            AccessGrant viewerGrant = new AccessGrant();
                            viewerGrant.subjectType = AccessGrant.SubjectType.USER;
                            viewerGrant.subjectId = "scoped_analytics_viewer";
                            viewerGrant.scopeType = AccessGrant.ScopeType.DEVICE;
                            viewerGrant.scopeId = stableId;
                            viewerGrant.permissions = Set.of(Permissions.DEVICE_VIEW);
                            viewerGrant.createdBy = "system";
                            viewerGrant.createdAt = Instant.now();
                            viewerGrant.persist();
                        });
    }

    @AfterEach
    void cleanup() {
        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            AccessGrant.deleteAll();
                            DeviceUptimeDaily.deleteAll();
                            DeviceStatusHistory.deleteAll();
                            PhysicalDevice.deleteAll();
                        });
    }

    @Test
    void anonymousCannotAccessAnalyticsOrTestNotification() {
        given().when().get("/api/analytics/health").then().statusCode(401);
        given().contentType(MediaType.APPLICATION_JSON)
                .when()
                .post("/api/settings/notifications/test")
                .then()
                .statusCode(401);
    }

    @Test
    @TestSecurity(user = "admin", roles = Permissions.ROLE_ADMIN)
    void adminGetsFullHealthSummaryFlappingDevicesAndCanSendTestNotification() {
        given().when()
                .get("/api/analytics/health")
                .then()
                .statusCode(200)
                .body("visibleDeviceCount", is(2))
                .body("fleetUptimePercent", greaterThan(0.0f))
                .body("subsystems.database", equalTo("UP"))
                .body("flappingDevices.displayName", hasItem("flappy-ap"))
                .body("flappingDevices.displayName", not(hasItem("stable-nas")));

        given().contentType(MediaType.APPLICATION_JSON)
                .when()
                .post("/api/settings/notifications/test")
                .then()
                .statusCode(200)
                .body("attempted", is(0));
    }

    @Test
    @TestSecurity(user = "scoped_analytics_viewer", roles = Permissions.ROLE_VIEWER)
    void viewerOnlySeesGrantedDevicesInAnalyticsSummary() {
        given().when()
                .get("/api/analytics/health")
                .then()
                .statusCode(200)
                .body("visibleDeviceCount", is(1))
                .body("flappingDevices.size()", is(0));
    }
}

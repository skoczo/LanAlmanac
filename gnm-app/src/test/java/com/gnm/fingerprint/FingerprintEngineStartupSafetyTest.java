package com.gnm.fingerprint;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.gnm.model.NetworkIdentity;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.DeviceStatus;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.security.TestSecurity;
import io.restassured.http.ContentType;
import jakarta.inject.Inject;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class FingerprintEngineStartupSafetyTest {

    @Inject FingerprintEngine fingerprintEngine;

    private UUID inScopeId;
    private UUID outOfScopeId;

    @BeforeEach
    void setupDevices() {
        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            NetworkIdentity.deleteAll();
                            PhysicalDevice.deleteAll();

                            PhysicalDevice inScope = new PhysicalDevice();
                            inScope.displayName = "In-Scope Host";
                            inScope.status = DeviceStatus.ONLINE;
                            inScope.firstSeen = Instant.now();
                            inScope.lastSeen = Instant.now();
                            inScope.persist();

                            NetworkIdentity inId = new NetworkIdentity();
                            inId.physicalDevice = inScope;
                            inId.ipAddress = "192.168.1.55";
                            inId.macAddress = "AA:BB:CC:11:22:33";
                            inId.firstSeen = Instant.now();
                            inId.lastSeen = Instant.now();
                            inId.current = true;
                            inId.persist();
                            inScopeId = inScope.id;

                            PhysicalDevice outScope = new PhysicalDevice();
                            outScope.displayName = "Out-Of-Scope Host";
                            outScope.status = DeviceStatus.ONLINE;
                            outScope.firstSeen = Instant.now();
                            outScope.lastSeen = Instant.now();
                            outScope.persist();

                            NetworkIdentity outId = new NetworkIdentity();
                            outId.physicalDevice = outScope;
                            outId.ipAddress = "172.30.99.5";
                            outId.macAddress = "DD:EE:FF:44:55:66";
                            outId.firstSeen = Instant.now();
                            outId.lastSeen = Instant.now();
                            outId.current = true;
                            outId.persist();
                            outOfScopeId = outScope.id;
                        });
    }

    @Test
    void startupMustNeverDeleteDevicesOutsideConfiguredSubnet() {
        int outOfScopeCount = fingerprintEngine.auditOutOfScopeDevicesOnStartup();
        assertEquals(1, outOfScopeCount);
        assertNotNull(
                PhysicalDevice.findById(outOfScopeId),
                "Out-of-scope device must NOT be auto-deleted during startup");
        assertNotNull(PhysicalDevice.findById(inScopeId));
    }

    @Test
    @TestSecurity(user = "viewer", roles = "gnm-viewer")
    void viewerCannotListOutOfScopeDevices() {
        given().when().get("/api/devices/out-of-scope").then().statusCode(403);
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void adminCanDryRunListAndExplicitlyPurgeOutOfScopeDevices() {
        given().when()
                .get("/api/devices/out-of-scope")
                .then()
                .statusCode(200)
                .body("size()", is(1))
                .body("id", hasItem(outOfScopeId.toString()));

        // Purge without explicit confirm=true must fail and delete nothing
        given().contentType(ContentType.JSON)
                .body(Map.of("confirm", false, "deviceIds", List.of(outOfScopeId)))
                .when()
                .post("/api/devices/out-of-scope/purge")
                .then()
                .statusCode(400);
        assertNotNull(PhysicalDevice.findById(outOfScopeId));

        // Explicit confirm=true purges only confirmed out-of-scope device
        given().contentType(ContentType.JSON)
                .body(Map.of("confirm", true, "deviceIds", List.of(outOfScopeId)))
                .when()
                .post("/api/devices/out-of-scope/purge")
                .then()
                .statusCode(200)
                .body("deletedCount", is(1));

        assertNull(
                QuarkusTransaction.requiringNew()
                        .call(
                                () -> {
                                    PhysicalDevice.getEntityManager().clear();
                                    return PhysicalDevice.findById(outOfScopeId);
                                }));
        assertNotNull(
                QuarkusTransaction.requiringNew()
                        .call(
                                () -> {
                                    PhysicalDevice.getEntityManager().clear();
                                    return PhysicalDevice.findById(inScopeId);
                                }));
    }
}

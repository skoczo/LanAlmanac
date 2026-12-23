package com.gnm.resource;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.*;
import static org.junit.jupiter.api.Assertions.*;

import com.gnm.model.FingerprintVector;
import com.gnm.model.NetworkService;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.ThreatEvent;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.security.TestSecurity;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

@QuarkusTest
class ThreatResourceTest {

    @Test
    @TestSecurity(
            user = "admin",
            roles = {"gnm-admin", "ADMIN"})
    void testApproveDeviceResolvesAllAlertsForSameMac() {
        String testMac = "AA:BB:CC:DD:EE:FF";
        final java.util.concurrent.atomic.AtomicReference<java.util.UUID> threat1Id =
                new java.util.concurrent.atomic.AtomicReference<>();
        final java.util.concurrent.atomic.AtomicReference<java.util.UUID> threat2Id =
                new java.util.concurrent.atomic.AtomicReference<>();

        io.quarkus.narayana.jta.QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            ThreatEvent threat1 = new ThreatEvent();
                            threat1.severity = "CRITICAL";
                            threat1.description =
                                    "Rogue Device Detected: Unauthorized access attempt from TestHost";
                            threat1.ipAddress = "192.168.1.200";
                            threat1.macAddress = testMac;
                            threat1.detectedAt = Instant.now();
                            threat1.resolved = false;
                            threat1.persist();
                            threat1Id.set(threat1.id);

                            ThreatEvent threat2 = new ThreatEvent();
                            threat2.severity = "CRITICAL";
                            threat2.description =
                                    "Rogue Device Detected: Unauthorized access attempt from TestHost";
                            threat2.ipAddress = "192.168.1.201";
                            threat2.macAddress = testMac;
                            threat2.detectedAt = Instant.now();
                            threat2.resolved = false;
                            threat2.persist();
                            threat2Id.set(threat2.id);
                        });

        given().contentType("application/json")
                .body(Map.of("displayName", "Approved Test Phone"))
                .when()
                .post("/api/threats/" + threat1Id.get() + "/approve-device")
                .then()
                .statusCode(200)
                .body("resolved", is(true))
                .body("physicalDeviceId", notNullValue());

        io.quarkus.narayana.jta.QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            ThreatEvent t1After = ThreatEvent.findById(threat1Id.get());
                            ThreatEvent t2After = ThreatEvent.findById(threat2Id.get());

                            assertTrue(t1After.resolved);
                            assertTrue(t2After.resolved);
                            assertEquals(t1After.physicalDeviceId, t2After.physicalDeviceId);

                            PhysicalDevice dev = PhysicalDevice.findById(t1After.physicalDeviceId);
                            assertNotNull(dev);
                            assertEquals("Approved Test Phone", dev.displayName);
                        });
    }

    @Test
    @TestSecurity(
            user = "admin",
            roles = {"gnm-admin", "ADMIN"})
    void testResolveAllAndDeviceThreats() {
        UUID devId =
                io.quarkus.narayana.jta.QuarkusTransaction.requiringNew()
                        .call(
                                () -> {
                                    Instant now = Instant.now();
                                    PhysicalDevice device = new PhysicalDevice();
                                    device.displayName = "Threat Resolution Target";
                                    device.firstSeen = now;
                                    device.lastSeen = now;
                                    device.persistAndFlush();

                                    ThreatEvent t1 = new ThreatEvent();
                                    t1.severity = "HIGH";
                                    t1.description = "Test threat on device";
                                    t1.physicalDeviceId = device.id;
                                    t1.detectedAt = now;
                                    t1.persist();

                                    ThreatEvent t2 = new ThreatEvent();
                                    t2.severity = "MEDIUM";
                                    t2.description = "Global unassigned threat";
                                    t2.detectedAt = now;
                                    t2.persist();
                                    return device.id;
                                });

        // Resolve by device
        given().when()
                .put("/api/threats/devices/" + devId + "/resolve")
                .then()
                .statusCode(200)
                .body("resolvedCount", greaterThanOrEqualTo(1));

        // Resolve all
        given().when()
                .put("/api/threats/resolve-all")
                .then()
                .statusCode(200)
                .body("resolvedCount", greaterThanOrEqualTo(1));
    }

    @Test
    @TestSecurity(
            user = "admin",
            roles = {"gnm-admin"})
    void testListResolveUnresolveNoteAndAcceptSshKeyLifecycle() {
        final java.util.concurrent.atomic.AtomicReference<java.util.UUID> sshThreatId =
                new java.util.concurrent.atomic.AtomicReference<>();
        final java.util.concurrent.atomic.AtomicReference<java.util.UUID> devIdRef =
                new java.util.concurrent.atomic.AtomicReference<>();

        io.quarkus.narayana.jta.QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            PhysicalDevice dev = new PhysicalDevice();
                            dev.displayName = "SSH Target";
                            dev.firstSeen = Instant.now();
                            dev.lastSeen = Instant.now();
                            dev.persist();
                            devIdRef.set(dev.id);

                            FingerprintVector fp = new FingerprintVector();
                            fp.physicalDevice = dev;
                            fp.version = 1;
                            fp.sshHostKeys = new java.util.ArrayList<>(List.of("SHA256:oldKey"));
                            fp.capturedAt = Instant.now();
                            fp.persist();

                            NetworkService ssh = new NetworkService();
                            ssh.physicalDevice = dev;
                            ssh.port = 22;
                            ssh.protocol = "TCP";
                            ssh.serviceType = "SSH";
                            ssh.firstSeen = dev.firstSeen;
                            ssh.lastSeen = dev.lastSeen;
                            ssh.sshHostKey = "SHA256:oldKey";
                            ssh.sshHostKeyTrusted = false;
                            ssh.persist();

                            ThreatEvent t = new ThreatEvent();
                            t.severity = "HIGH";
                            t.description =
                                    "SSH Host Key mutation detected! Key: SHA256:newTrustedKey123";
                            t.physicalDeviceId = dev.id;
                            t.detectedAt = Instant.now();
                            t.resolved = false;
                            t.persist();
                            sshThreatId.set(t.id);
                        });

        given().when()
                .get("/api/threats")
                .then()
                .statusCode(200)
                .body("size()", greaterThanOrEqualTo(1));

        given().contentType("application/json")
                .body(Map.of("notes", "Verified maintenance rotation"))
                .when()
                .put("/api/threats/" + sshThreatId.get() + "/note")
                .then()
                .statusCode(200)
                .body("notes", is("Verified maintenance rotation"));

        given().when()
                .put("/api/threats/" + sshThreatId.get() + "/resolve")
                .then()
                .statusCode(200)
                .body("resolved", is(true));

        given().when()
                .put("/api/threats/" + sshThreatId.get() + "/unresolve")
                .then()
                .statusCode(200)
                .body("resolved", is(false));

        given().when()
                .put("/api/threats/" + sshThreatId.get() + "/accept-ssh-key")
                .then()
                .statusCode(200)
                .body("resolved", is(true));

        io.quarkus.narayana.jta.QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            NetworkService ssh =
                                    NetworkService.find(
                                                    "physicalDevice.id = ?1 and serviceType = 'SSH'",
                                                    devIdRef.get())
                                            .firstResult();
                            assertNotNull(ssh);
                            assertEquals("SHA256:newTrustedKey123", ssh.sshHostKey);
                            assertTrue(ssh.sshHostKeyTrusted);
                        });
    }
}

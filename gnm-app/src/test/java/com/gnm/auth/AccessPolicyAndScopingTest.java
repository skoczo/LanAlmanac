package com.gnm.auth;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.gnm.dto.AuthTicket;
import com.gnm.model.DeviceStatusHistory;
import com.gnm.model.FingerprintCorrelationEvent;
import com.gnm.model.FingerprintVector;
import com.gnm.model.NetworkIdentity;
import com.gnm.model.NetworkService;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.ThreatEvent;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import com.gnm.resource.EventWebSocket;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.security.TestSecurity;
import jakarta.inject.Inject;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class AccessPolicyAndScopingTest {

    @Inject AccessPolicy accessPolicy;
    @Inject EventWebSocket eventWebSocket;

    private UUID devA;
    private UUID devB;
    private UUID devC;
    private UUID groupLab;

    @BeforeEach
    void setup() {
        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            AccessGrant.deleteAll();
                            DeviceGroupMember.deleteAll();
                            DeviceGroup.deleteAll();
                            ThreatEvent.deleteAll();
                            FingerprintCorrelationEvent.deleteAll();
                            NetworkService.deleteAll();
                            NetworkIdentity.deleteAll();
                            DeviceStatusHistory.deleteAll();
                            FingerprintVector.deleteAll();
                            PhysicalDevice.deleteAll();

                            devA = persistDevice("device-a", "192.168.1.10");
                            devB = persistDevice("device-b", "192.168.1.11");
                            devC = persistDevice("device-c", "192.168.1.12");

                            DeviceGroup g = new DeviceGroup();
                            g.name = "Home Lab";
                            g.description = "Scoped lab switches and servers";
                            g.createdAt = Instant.now();
                            g.persist();
                            groupLab = g.id;

                            DeviceGroupMember m = new DeviceGroupMember();
                            m.groupId = groupLab;
                            m.deviceId = devA;
                            m.persist();
                        });
    }

    @AfterEach
    void cleanup() {
        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            AccessGrant.deleteAll();
                            DeviceGroupMember.deleteAll();
                            DeviceGroup.deleteAll();
                            ThreatEvent.deleteAll();
                            FingerprintCorrelationEvent.deleteAll();
                            NetworkService.deleteAll();
                            NetworkIdentity.deleteAll();
                            DeviceStatusHistory.deleteAll();
                            FingerprintVector.deleteAll();
                            PhysicalDevice.deleteAll();
                        });
    }

    private static UUID persistDevice(String name, String ip) {
        PhysicalDevice d = new PhysicalDevice();
        d.displayName = name;
        d.deviceType = DeviceType.SERVER;
        d.status = DeviceStatus.ONLINE;
        d.firstSeen = Instant.now();
        d.lastSeen = Instant.now();
        d.persist();

        NetworkIdentity id = new NetworkIdentity();
        id.physicalDevice = d;
        id.ipAddress = ip;
        id.macAddress = "00:11:22:33:44:" + ip.substring(ip.lastIndexOf('.') + 1);
        id.current = true;
        id.firstSeen = Instant.now();
        id.lastSeen = Instant.now();
        id.persist();
        return d.id;
    }

    @Test
    @TestSecurity(user = "scoped-op", roles = "gnm-operator")
    void operatorWithNoGrantIsDeniedOnAllDevices() {
        given().when().get("/api/devices").then().statusCode(200).body("$", hasSize(0));
        given().when().get("/api/devices/" + devA).then().statusCode(403);
        given().contentType("application/json")
                .body(Map.of("displayName", "hijack"))
                .when()
                .put("/api/devices/" + devA)
                .then()
                .statusCode(403);
        given().when().get("/api/credentials/device/" + devA).then().statusCode(403);
        given().when().get("/api/devices/" + devA + "/packages").then().statusCode(403);
    }

    @Test
    @TestSecurity(user = "scoped-op", roles = "gnm-operator")
    void deviceAndGroupGrantsScopeListDetailAndMutationsStrictly() {
        // Grant DEVICE_VIEW + DEVICE_EDIT on groupLab (contains devA)
        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            AccessGrant grant = new AccessGrant();
                            grant.subjectType = AccessGrant.SubjectType.USER;
                            grant.subjectId = "scoped-op";
                            grant.scopeType = AccessGrant.ScopeType.GROUP;
                            grant.scopeId = groupLab;
                            grant.permissions =
                                    Set.of(
                                            Permissions.DEVICE_VIEW,
                                            Permissions.DEVICE_EDIT,
                                            Permissions.PACKAGE_INVENTORY);
                            grant.createdBy = "admin";
                            grant.createdAt = Instant.now();
                            grant.persist();
                        });

        given().when()
                .get("/api/devices")
                .then()
                .statusCode(200)
                .body("$", hasSize(1))
                .body("id", contains(devA.toString()));

        given().when().get("/api/devices/" + devA).then().statusCode(200);
        given().when().get("/api/devices/" + devB).then().statusCode(403);
        given().when().get("/api/devices/" + devC).then().statusCode(403);

        // Allowed mutation on granted devA
        given().contentType("application/json")
                .body(Map.of("displayName", "device-a-updated"))
                .when()
                .put("/api/devices/" + devA)
                .then()
                .statusCode(200);

        // Wrong permission: operator has DEVICE_VIEW+EDIT on devA, NOT DEVICE_TERMINAL
        given().contentType("application/json")
                .body(Map.of("purpose", "ws-terminal", "resourceId", devA.toString()))
                .when()
                .post("/api/auth/ticket")
                .then()
                .statusCode(403);

        // Expired grant on devB -> still denied
        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            AccessGrant expired = new AccessGrant();
                            expired.subjectType = AccessGrant.SubjectType.USER;
                            expired.subjectId = "scoped-op";
                            expired.scopeType = AccessGrant.ScopeType.DEVICE;
                            expired.scopeId = devB;
                            expired.permissions = Set.of(Permissions.DEVICE_VIEW);
                            expired.createdBy = "admin";
                            expired.createdAt = Instant.now().minusSeconds(3600);
                            expired.expiresAt = Instant.now().minusSeconds(60);
                            expired.persist();
                        });
        given().when().get("/api/devices/" + devB).then().statusCode(403);
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void adminCanManageGroupsGrantsAndHasImplicitAllScope() {
        given().when().get("/api/devices").then().statusCode(200).body("$", hasSize(3));

        // WebSocket event filtering check
        AuthTicket scopedTicket =
                new AuthTicket(
                        "ws-ticket-1",
                        "scoped-viewer",
                        Set.of(Permissions.ROLE_VIEWER),
                        AuthTicket.PURPOSE_WS_EVENTS,
                        null,
                        Instant.now().plusSeconds(60));
        assertFalse(
                eventWebSocket.canDeliverDeviceEvent(scopedTicket, devA.toString()),
                "User with no grants must never receive WS events for invisible devices");

        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            AccessGrant g = new AccessGrant();
                            g.subjectType = AccessGrant.SubjectType.USER;
                            g.subjectId = "scoped-viewer";
                            g.scopeType = AccessGrant.ScopeType.DEVICE;
                            g.scopeId = devA;
                            g.permissions = Set.of(Permissions.DEVICE_VIEW);
                            g.createdBy = "admin";
                            g.createdAt = Instant.now();
                            g.persist();
                        });
        assertTrue(eventWebSocket.canDeliverDeviceEvent(scopedTicket, devA.toString()));
        assertFalse(eventWebSocket.canDeliverDeviceEvent(scopedTicket, devB.toString()));

        // Create group + assign member + create grant via REST API
        String newGroupId =
                given().contentType("application/json")
                        .body(Map.of("name", "DMZ Hosts", "description", "Edge devices"))
                        .when()
                        .post("/api/access/groups")
                        .then()
                        .statusCode(201)
                        .body("name", is("DMZ Hosts"))
                        .extract()
                        .path("id");

        given().contentType("application/json")
                .body(Map.of("deviceId", devC.toString()))
                .when()
                .post("/api/access/groups/" + newGroupId + "/members")
                .then()
                .statusCode(200);

        given().contentType("application/json")
                .body(
                        Map.of(
                                "subjectType",
                                "USER",
                                "subjectId",
                                "scoped-viewer",
                                "scopeType",
                                "GROUP",
                                "scopeId",
                                newGroupId,
                                "permissions",
                                List.of(Permissions.DEVICE_VIEW)))
                .when()
                .post("/api/access/grants")
                .then()
                .statusCode(201);

        assertTrue(
                accessPolicy.can(
                        "scoped-viewer",
                        Set.of(Permissions.ROLE_VIEWER),
                        Permissions.DEVICE_VIEW,
                        devC));
    }
}

package com.gnm.audit;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.gnm.auth.LoginThrottle;
import com.gnm.auth.PasswordService;
import com.gnm.model.Credential;
import com.gnm.model.GnmUser;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.ThreatEvent;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import com.gnm.service.VaultEngine;
import io.agroal.api.AgroalDataSource;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.security.TestSecurity;
import jakarta.inject.Inject;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.Statement;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

@QuarkusTest
class AuditServiceAndResourceTest {

    @Inject PasswordService passwordService;
    @Inject LoginThrottle loginThrottle;
    @Inject VaultEngine vaultEngine;
    @Inject AgroalDataSource dataSource;

    @TempDir Path tempVaultDir;

    @BeforeEach
    void setup() {
        loginThrottle.clearForTest();
        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            Credential.deleteAll();
                            PhysicalDevice.deleteAll();
                            ThreatEvent.deleteAll();
                            GnmUser.deleteAll();
                            GnmUser admin = new GnmUser();
                            admin.username = "audit-admin";
                            admin.passwordHash = passwordService.hashPassword("CorrectPass123!");
                            admin.displayName = "Audit Admin";
                            admin.role = "gnm-admin";
                            admin.enabled = true;
                            admin.mustChangePassword = false;
                            admin.persist();
                        });
    }

    @Test
    void auditEndpointRequiresAdminRole() {
        given().when().get("/api/audit").then().statusCode(401);
    }

    @Test
    @TestSecurity(user = "viewer", roles = "gnm-viewer")
    void auditEndpointRejectsViewer() {
        given().when().get("/api/audit").then().statusCode(403);
    }

    @Test
    @TestSecurity(user = "operator", roles = "gnm-operator")
    void auditEndpointRejectsOperator() {
        given().when().get("/api/audit").then().statusCode(403);
    }

    @Test
    @TestSecurity(user = "audit-admin", roles = "gnm-admin")
    void auditEventsAreAppendOnlyInDatabaseAndRedactSecrets() throws Exception {
        // Trigger LOGIN_FAILURE and LOGIN_SUCCESS
        given().contentType("application/json")
                .body(Map.of("username", "audit-admin", "password", "WrongSecretPass!"))
                .when()
                .post("/api/auth/login")
                .then()
                .statusCode(401);

        given().contentType("application/json")
                .body(Map.of("username", "audit-admin", "password", "CorrectPass123!"))
                .when()
                .post("/api/auth/login")
                .then()
                .statusCode(200);

        // Trigger SETTING_UPDATE and THREAT_RESOLVE_ALL
        given().contentType("application/json")
                .body(Map.of("value", "DETECTION"))
                .when()
                .put("/api/settings/APP_MODE")
                .then()
                .statusCode(200);

        given().when().put("/api/threats/resolve-all").then().statusCode(200);

        // Trigger VAULT_UNSEAL + CREDENTIAL_CREATE + CREDENTIAL_REVEAL
        vaultEngine.setVaultPathForTest(tempVaultDir.resolve(".vault_master"));
        try {
            vaultEngine.initializeVault("VaultSecretPass!".toCharArray());
            UUID devId =
                    QuarkusTransaction.requiringNew()
                            .call(
                                    () -> {
                                        PhysicalDevice d = new PhysicalDevice();
                                        d.displayName = "audit-device";
                                        d.deviceType = DeviceType.SERVER;
                                        d.status = DeviceStatus.ONLINE;
                                        d.firstSeen = Instant.now();
                                        d.lastSeen = Instant.now();
                                        d.persist();
                                        return d.id;
                                    });

            String superSecret = "TOP_SECRET_CREDENTIAL_VALUE_999";
            String credId =
                    given().contentType("application/json")
                            .body(
                                    Map.of(
                                            "label",
                                            "root-ssh",
                                            "type",
                                            "PASSWORD",
                                            "username",
                                            "root",
                                            "secret",
                                            superSecret))
                            .when()
                            .post("/api/credentials/device/" + devId)
                            .then()
                            .statusCode(200)
                            .extract()
                            .path("id");

            given().when().get("/api/credentials/" + credId + "/reveal").then().statusCode(200);

            String auditJson =
                    given().when()
                            .get("/api/audit?page=0&size=50")
                            .then()
                            .statusCode(200)
                            .body("items.size()", greaterThanOrEqualTo(5))
                            .body("items.action", hasItem("LOGIN_FAILURE"))
                            .body("items.action", hasItem("LOGIN_SUCCESS"))
                            .body("items.action", hasItem("SETTING_UPDATE"))
                            .body("items.action", hasItem("THREAT_RESOLVE_ALL"))
                            .body("items.action", hasItem("CREDENTIAL_CREATE"))
                            .body("items.action", hasItem("CREDENTIAL_REVEAL"))
                            .body(not(containsString(superSecret)))
                            .body(not(containsString("WrongSecretPass!")))
                            .body(not(containsString("CorrectPass123!")))
                            .extract()
                            .asString();

            assertFalse(auditJson.contains(superSecret), "Audit log must never expose secrets");

            List<AuditEvent> events = AuditEvent.listAll();
            assertTrue(events.size() >= 5);
            AuditEvent revealEvent =
                    events.stream()
                            .filter(e -> "CREDENTIAL_REVEAL".equals(e.action))
                            .findFirst()
                            .orElseThrow();
            assertEquals("audit-admin", revealEvent.actor);
            assertEquals("SUCCESS", revealEvent.outcome);
            assertEquals(credId, revealEvent.targetId);

            // Verify PostgreSQL trigger enforces append-only immutability
            try (Connection conn = dataSource.getConnection();
                    Statement stmt = conn.createStatement()) {
                assertThrows(
                        Exception.class,
                        () ->
                                stmt.executeUpdate(
                                        "UPDATE audit_event SET actor = 'tampered' WHERE id = '"
                                                + revealEvent.id
                                                + "'"));
                assertThrows(
                        Exception.class,
                        () ->
                                stmt.executeUpdate(
                                        "DELETE FROM audit_event WHERE id = '"
                                                + revealEvent.id
                                                + "'"));
            }
        } finally {
            vaultEngine.resetForTest();
            Files.deleteIfExists(tempVaultDir.resolve(".vault_master"));
        }
    }
}

package com.gnm.resource;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.*;

import com.gnm.model.Credential;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import com.gnm.service.VaultEngine;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.security.TestSecurity;
import io.restassured.http.ContentType;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class CredentialResourceTest {

    private PhysicalDevice testDevice;

    @Inject VaultEngine vaultEngine;

    @BeforeEach
    @Transactional
    void setup() {
        Credential.deleteAll();
        PhysicalDevice.deleteAll();

        testDevice = new PhysicalDevice();
        testDevice.displayName = "Credential Target";
        testDevice.deviceType = DeviceType.SERVER;
        testDevice.firstSeen = Instant.now();
        testDevice.lastSeen = Instant.now();
        testDevice.status = DeviceStatus.ONLINE;
        testDevice.persist();

        // Ensure vault is unsealed for the test
        if (!vaultEngine.isInitialized()) {
            vaultEngine.initializeVault("test_passcode");
        } else if (!vaultEngine.isUnsealed()) {
            vaultEngine.unsealVault("test_passcode");
        }
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void testCreateAndListCredentials() {
        // Create credential
        given().contentType(ContentType.JSON)
                .body(
                        Map.of(
                                "label", "Root Access",
                                "type", "SSH_KEY",
                                "username", "root",
                                "secret", "secret123"))
                .when()
                .post("/api/credentials/device/" + testDevice.id)
                .then()
                .statusCode(200);

        // List credentials
        given().when()
                .get("/api/credentials/device/" + testDevice.id)
                .then()
                .statusCode(200)
                .body("size()", is(1))
                .body("[0].type", is("SSH_KEY"))
                .body("[0].username", is("root"));
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void testUpdateRevealExclusiveCategoriesDeleteAndSealedVaultGuards() {
        String id1 =
                given().contentType(ContentType.JSON)
                        .body(
                                Map.of(
                                        "label",
                                        "Pkg Primary",
                                        "type",
                                        "PASSWORD",
                                        "username",
                                        "ops",
                                        "port",
                                        2222,
                                        "secret",
                                        "topSecretPw1!",
                                        "categories",
                                        java.util.List.of("PKG_MANAGEMENT", "SSH_TERMINAL")))
                        .when()
                        .post("/api/credentials/device/" + testDevice.id)
                        .then()
                        .statusCode(200)
                        .extract()
                        .path("id");

        // Conflict when assigning exclusive PKG_MANAGEMENT without reassignExclusiveCategories
        given().contentType(ContentType.JSON)
                .body(
                        Map.of(
                                "label",
                                "Pkg Secondary",
                                "type",
                                "PASSWORD",
                                "username",
                                "ops2",
                                "secret",
                                "topSecretPw2!",
                                "categories",
                                java.util.List.of("PKG_MANAGEMENT")))
                .when()
                .post("/api/credentials/device/" + testDevice.id)
                .then()
                .statusCode(409);

        // Succeeds when reassignExclusiveCategories = true
        String id2 =
                given().contentType(ContentType.JSON)
                        .body(
                                Map.of(
                                        "label",
                                        "Pkg Secondary",
                                        "type",
                                        "PASSWORD",
                                        "username",
                                        "ops2",
                                        "secret",
                                        "topSecretPw2!",
                                        "categories",
                                        java.util.List.of("PKG_MANAGEMENT"),
                                        "reassignExclusiveCategories",
                                        true))
                        .when()
                        .post("/api/credentials/device/" + testDevice.id)
                        .then()
                        .statusCode(200)
                        .extract()
                        .path("id");

        // Update credential
        given().contentType(ContentType.JSON)
                .body(
                        Map.of(
                                "label",
                                "Pkg Secondary Updated",
                                "type",
                                "PASSWORD",
                                "username",
                                "ops2_new",
                                "port",
                                22,
                                "secret",
                                "rotatedPw3!",
                                "categories",
                                java.util.List.of("PKG_MANAGEMENT", "SSH_TERMINAL")))
                .when()
                .put("/api/credentials/" + id2)
                .then()
                .statusCode(200);

        // Reveal updated secret
        given().when()
                .get("/api/credentials/" + id2 + "/reveal")
                .then()
                .statusCode(200)
                .body("secret", is("rotatedPw3!"));

        // Not-found paths
        java.util.UUID missing = java.util.UUID.randomUUID();
        given().when().get("/api/credentials/" + missing + "/reveal").then().statusCode(404);
        given().contentType(ContentType.JSON)
                .body(Map.of("label", "x"))
                .when()
                .put("/api/credentials/" + missing)
                .then()
                .statusCode(404);

        // Sealed vault rejects mutations and reveals
        vaultEngine.lockVault();
        try {
            given().when().get("/api/credentials/" + id2 + "/reveal").then().statusCode(403);
            given().contentType(ContentType.JSON)
                    .body(Map.of("label", "blocked"))
                    .when()
                    .put("/api/credentials/" + id2)
                    .then()
                    .statusCode(403);
            given().contentType(ContentType.JSON)
                    .body(Map.of("label", "blocked", "type", "PASSWORD"))
                    .when()
                    .post("/api/credentials/device/" + testDevice.id)
                    .then()
                    .statusCode(403);
        } finally {
            vaultEngine.unsealVault("test_passcode");
        }

        // Delete credentials
        given().when().delete("/api/credentials/" + id1).then().statusCode(204);
        given().when().delete("/api/credentials/" + id2).then().statusCode(204);
    }
}

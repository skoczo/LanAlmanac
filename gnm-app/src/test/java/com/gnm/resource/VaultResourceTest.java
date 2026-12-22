package com.gnm.resource;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.is;

import com.gnm.auth.LoginThrottle;
import com.gnm.service.VaultEngine;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.security.TestSecurity;
import io.restassured.http.ContentType;
import jakarta.inject.Inject;
import java.io.File;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class VaultResourceTest {

    @Inject VaultEngine vaultEngine;
    @Inject LoginThrottle loginThrottle;

    private static final String VAULT_FILE_PATH = "keys/.vault_master";

    @BeforeEach
    void setup() {
        File file = new File(VAULT_FILE_PATH);
        if (file.exists()) {
            file.delete();
        }
        vaultEngine.lockVault();
        loginThrottle.clearForTest();
    }

    @AfterEach
    void cleanup() {
        File file = new File(VAULT_FILE_PATH);
        if (file.exists()) {
            file.delete();
        }
        vaultEngine.lockVault();
        loginThrottle.clearForTest();
    }

    @Test
    void anonymousCannotAccessVaultEndpoints() {
        given().when().get("/api/vault/status").then().statusCode(401);
        given().contentType(ContentType.JSON).when().post("/api/vault/init").then().statusCode(401);
        given().contentType(ContentType.JSON)
                .when()
                .post("/api/vault/unseal")
                .then()
                .statusCode(401);
        given().contentType(ContentType.JSON).when().post("/api/vault/lock").then().statusCode(401);
    }

    @Test
    @TestSecurity(user = "operator", roles = "gnm-operator")
    void nonAdminCannotAccessVaultEndpoints() {
        given().when().get("/api/vault/status").then().statusCode(403);
        given().contentType(ContentType.JSON)
                .body(Map.of("password", "secret_passcode"))
                .when()
                .post("/api/vault/unseal")
                .then()
                .statusCode(403);
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void testVaultStatusAndLifecycleWithoutConfigFallback() {
        given().when()
                .get("/api/vault/status")
                .then()
                .statusCode(200)
                .body("initialized", is(false))
                .body("sealed", is(true));

        // Empty body must fail -> no server config fallback
        given().contentType(ContentType.JSON).when().post("/api/vault/init").then().statusCode(400);

        // Initialize with explicit password
        given().contentType(ContentType.JSON)
                .body(Map.of("password", "explicit_passcode"))
                .when()
                .post("/api/vault/init")
                .then()
                .statusCode(200)
                .body("success", is(true));

        given().when()
                .get("/api/vault/status")
                .then()
                .statusCode(200)
                .body("initialized", is(true))
                .body("sealed", is(false));

        given().contentType(ContentType.JSON).when().post("/api/vault/lock").then().statusCode(200);

        given().when().get("/api/vault/status").then().statusCode(200).body("sealed", is(true));

        // Unseal without password -> 400 (no fallback)
        given().contentType(ContentType.JSON)
                .when()
                .post("/api/vault/unseal")
                .then()
                .statusCode(400);

        // 3 wrong unseal attempts -> 401, 4th -> 429
        for (int i = 0; i < 3; i++) {
            given().contentType(ContentType.JSON)
                    .body(Map.of("password", "wrong_pass"))
                    .when()
                    .post("/api/vault/unseal")
                    .then()
                    .statusCode(401);
        }
        given().contentType(ContentType.JSON)
                .body(Map.of("password", "explicit_passcode"))
                .when()
                .post("/api/vault/unseal")
                .then()
                .statusCode(429);

        // Reset throttle -> valid password succeeds
        loginThrottle.clearForTest();
        given().contentType(ContentType.JSON)
                .body(Map.of("password", "explicit_passcode"))
                .when()
                .post("/api/vault/unseal")
                .then()
                .statusCode(200);
    }
}

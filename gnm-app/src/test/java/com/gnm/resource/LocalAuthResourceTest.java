package com.gnm.resource;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.notNullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.gnm.auth.LoginThrottle;
import com.gnm.auth.PasswordService;
import com.gnm.model.GnmUser;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class LocalAuthResourceTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Inject PasswordService passwordService;
    @Inject LoginThrottle loginThrottle;

    @BeforeEach
    @Transactional
    void setup() {
        GnmUser.deleteAll();
        loginThrottle.clearForTest();

        GnmUser user = new GnmUser();
        user.username = "testuser";
        user.passwordHash = passwordService.hashPassword("Password123!");
        user.displayName = "Test User";
        user.role = "gnm-operator";
        user.enabled = true;
        user.mustChangePassword = false;
        user.persist();
    }

    @Test
    void testLoginSuccessIncludesJtiAudienceAndTokenVersion() throws Exception {
        String token =
                given().contentType(ContentType.JSON)
                        .body(Map.of("username", "testuser", "password", "Password123!"))
                        .when()
                        .post("/api/auth/login")
                        .then()
                        .statusCode(200)
                        .body("token", notNullValue())
                        .body("username", is("testuser"))
                        .body("roles", hasItem("gnm-operator"))
                        .extract()
                        .path("token");

        String[] parts = token.split("\\.");
        assertEquals(3, parts.length);
        JsonNode claims =
                MAPPER.readTree(
                        new String(
                                Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8));
        assertTrue(claims.hasNonNull("jti"));
        assertTrue(claims.has("aud"));
        assertTrue(claims.has("tokenVersion"));
    }

    @Test
    void testLoginInvalidCredentialsAndThrottling() {
        for (int i = 0; i < 5; i++) {
            given().contentType(ContentType.JSON)
                    .body(Map.of("username", "testuser", "password", "wrongpass"))
                    .when()
                    .post("/api/auth/login")
                    .then()
                    .statusCode(401);
        }

        // 6th attempt -> 429 even with valid password
        given().contentType(ContentType.JSON)
                .body(Map.of("username", "testuser", "password", "Password123!"))
                .when()
                .post("/api/auth/login")
                .then()
                .statusCode(429);

        // Missing fields
        given().contentType(ContentType.JSON)
                .body(Map.of("username", "testuser"))
                .when()
                .post("/api/auth/login")
                .then()
                .statusCode(400);
    }

    @Test
    void testUnknownUserTimingIsNormalizedWithDummyArgon2() {
        long startWrong = System.nanoTime();
        given().contentType(ContentType.JSON)
                .body(Map.of("username", "testuser", "password", "wrong"))
                .when()
                .post("/api/auth/login")
                .then()
                .statusCode(401);
        long wrongMs = Math.max(1L, (System.nanoTime() - startWrong) / 1_000_000L);

        long startUnknown = System.nanoTime();
        given().contentType(ContentType.JSON)
                .body(Map.of("username", "nonexistent_user", "password", "wrong"))
                .when()
                .post("/api/auth/login")
                .then()
                .statusCode(401);
        long unknownMs = Math.max(1L, (System.nanoTime() - startUnknown) / 1_000_000L);

        assertTrue(
                unknownMs >= wrongMs / 5 && unknownMs <= Math.max(wrongMs * 5, 1000L),
                "Unknown user timing ("
                        + unknownMs
                        + "ms) must be comparable to wrong-password Argon2 verify ("
                        + wrongMs
                        + "ms)");
    }

    @Test
    void testChangePasswordRejectsUnauthenticatedAndTamperedJwtAndRevokesOldTokens() {
        // 1. Anonymous rejected with 401
        given().contentType(ContentType.JSON)
                .body(Map.of("currentPassword", "Password123!", "newPassword", "NewPassword456!"))
                .when()
                .post("/api/auth/change-password")
                .then()
                .statusCode(401);

        // 2. Forged/tampered JWT without valid signature rejected with 401
        String fakeHeader =
                Base64.getUrlEncoder()
                        .withoutPadding()
                        .encodeToString("{\"alg\":\"RS256\"}".getBytes(StandardCharsets.UTF_8));
        String fakePayload =
                Base64.getUrlEncoder()
                        .withoutPadding()
                        .encodeToString(
                                "{\"upn\":\"testuser\",\"iss\":\"https://gnm.local\"}"
                                        .getBytes(StandardCharsets.UTF_8));
        String forgedToken = fakeHeader + "." + fakePayload + ".invalidsignature";

        given().header("Authorization", "Bearer " + forgedToken)
                .contentType(ContentType.JSON)
                .body(Map.of("currentPassword", "Password123!", "newPassword", "NewPassword456!"))
                .when()
                .post("/api/auth/change-password")
                .then()
                .statusCode(401);

        // 3. Valid login -> change password -> old token revoked, new token works
        String oldToken =
                given().contentType(ContentType.JSON)
                        .body(Map.of("username", "testuser", "password", "Password123!"))
                        .when()
                        .post("/api/auth/login")
                        .then()
                        .statusCode(200)
                        .extract()
                        .path("token");

        String newToken =
                given().header("Authorization", "Bearer " + oldToken)
                        .contentType(ContentType.JSON)
                        .body(
                                Map.of(
                                        "currentPassword",
                                        "Password123!",
                                        "newPassword",
                                        "NewPassword456!"))
                        .when()
                        .post("/api/auth/change-password")
                        .then()
                        .statusCode(200)
                        .body("token", notNullValue())
                        .body("mustChangePassword", is(false))
                        .extract()
                        .path("token");

        // Old token must now be rejected (tokenVersion incremented)
        given().header("Authorization", "Bearer " + oldToken)
                .when()
                .get("/api/devices")
                .then()
                .statusCode(401);

        // New token works
        given().header("Authorization", "Bearer " + newToken)
                .when()
                .get("/api/devices")
                .then()
                .statusCode(200);
    }
}

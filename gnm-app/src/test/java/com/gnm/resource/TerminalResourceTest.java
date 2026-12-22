package com.gnm.resource;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.empty;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.gnm.service.TerminalSessionManager;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.security.TestSecurity;
import io.restassured.http.ContentType;
import jakarta.inject.Inject;
import java.util.UUID;
import org.junit.jupiter.api.Test;

@QuarkusTest
class TerminalResourceTest {

    @Inject TerminalSessionManager sessionManager;

    @Test
    void testListSessionsWithoutAuth() {
        UUID deviceId = UUID.randomUUID();
        given().when()
                .get("/api/devices/" + deviceId + "/terminal/sessions")
                .then()
                .statusCode(401);
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void testListSessionsWithAuth() {
        UUID deviceId = UUID.randomUUID();
        given().contentType(ContentType.JSON)
                .when()
                .get("/api/devices/" + deviceId + "/terminal/sessions")
                .then()
                .statusCode(200)
                .body("$", empty());
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void testTerminateNonExistentSession() {
        UUID deviceId = UUID.randomUUID();
        given().contentType(ContentType.JSON)
                .when()
                .delete("/api/devices/" + deviceId + "/terminal/sessions/non-existent-session-id")
                .then()
                .statusCode(404);
    }

    @Test
    void testSessionManagerDirectOperations() {
        assertNull(sessionManager.getSession("non-existent"));
        assertNull(sessionManager.findActiveSession(UUID.randomUUID(), UUID.randomUUID()));
        assertFalse(sessionManager.terminateSession("non-existent"));
    }
}

package com.gnm.resource;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.anyOf;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;

import com.gnm.service.BackupService;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.security.TestSecurity;
import io.restassured.http.ContentType;
import jakarta.inject.Inject;
import java.io.IOException;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class BackupResourceTest {

    @Inject BackupService backupService;

    @AfterEach
    void cleanup() {
        backupService.resetToolRunnerForTest();
    }

    @Test
    void testDownloadBackupUnauthorized() {
        given().contentType(ContentType.JSON)
                .body(Map.of("password", "testpass"))
                .when()
                .post("/api/backup/download")
                .then()
                .statusCode(401);
    }

    @Test
    @TestSecurity(user = "viewer", roles = "gnm-viewer")
    void testDownloadBackupForbiddenForViewer() {
        given().contentType(ContentType.JSON)
                .body(Map.of("password", "testpass"))
                .when()
                .post("/api/backup/download")
                .then()
                .statusCode(403);
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void testDownloadBackupQueryStringGetIsDisabled() {
        given().when()
                .get("/api/backup/download?password=testpassword123")
                .then()
                .statusCode(not(200));
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void testDownloadBackupMissingPassword() {
        given().contentType(ContentType.JSON)
                .body(Map.of())
                .when()
                .post("/api/backup/download")
                .then()
                .statusCode(400);
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void testDownloadBackupFailsLoudlyWhenPgDumpMissing() {
        backupService.setToolRunnerForTest(
                (cmd, env, pgPassContent, timeoutSec) -> {
                    throw new IOException("Cannot run program pg_dump: not found");
                });
        given().contentType(ContentType.JSON)
                .body(Map.of("password", "testpassword123"))
                .when()
                .post("/api/backup/download")
                .then()
                .statusCode(500)
                .body("errorCode", anyOf(is("BACKUP_TOOL_MISSING"), is("BACKUP_FAILED")));
    }
}

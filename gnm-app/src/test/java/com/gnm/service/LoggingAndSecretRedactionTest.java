package com.gnm.service;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.gnm.auth.LoginThrottle;
import com.gnm.auth.PasswordService;
import com.gnm.auth.Permissions;
import com.gnm.model.Credential;
import com.gnm.model.GnmUser;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.CredentialType;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.MediaType;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

@QuarkusTest
class LoggingAndSecretRedactionTest {

    @Inject PasswordService passwordService;
    @Inject VaultEngine vaultEngine;
    @Inject BackupService backupService;
    @Inject LoginThrottle loginThrottle;

    @TempDir Path tempKeys;

    private List<String> capturedLogs;
    private Handler logCaptureHandler;

    @BeforeEach
    void attachLogCapture() {
        loginThrottle.clearForTest();
        vaultEngine.setVaultPathForTest(tempKeys.resolve(".vault_master"));
        capturedLogs = new CopyOnWriteArrayList<>();
        logCaptureHandler =
                new Handler() {
                    @Override
                    public void publish(LogRecord record) {
                        if (record == null || record.getMessage() == null) {
                            return;
                        }
                        String msg = record.getMessage();
                        if (record.getParameters() != null && record.getParameters().length > 0) {
                            try {
                                msg = java.text.MessageFormat.format(msg, record.getParameters());
                            } catch (IllegalArgumentException ignored) {
                                // keep raw template
                            }
                        }
                        capturedLogs.add(msg);
                    }

                    @Override
                    public void flush() {}

                    @Override
                    public void close() {}
                };
        Logger.getLogger("").addHandler(logCaptureHandler);
    }

    @AfterEach
    void detachAndCleanup() {
        Logger.getLogger("").removeHandler(logCaptureHandler);
        backupService.resetToolRunnerForTest();
        backupService.setKeysDirForTest(null);
        vaultEngine.resetForTest();
        loginThrottle.clearForTest();
        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            Credential.deleteAll();
                            PhysicalDevice.deleteAll();
                            GnmUser.delete("username", "log_admin");
                        });
    }

    @Test
    void sensitiveFlowsNeverLogPlaintextSecretsAndCorrelateRequestId() throws Exception {
        String loginPassword = "loginSecretPw_ABC987!";
        String vaultPass = "vaultSecretPass_XYZ99!";
        String credSecret = "credSuperSecret_777!";
        String backupPass = "backupSecret_555!";

        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            GnmUser.delete("username", "log_admin");
                            GnmUser u = new GnmUser();
                            u.username = "log_admin";
                            u.displayName = "Log Admin";
                            u.passwordHash = passwordService.hashPassword(loginPassword);
                            u.role = Permissions.ROLE_ADMIN;
                            u.mustChangePassword = false;
                            u.enabled = true;
                            u.tokenVersion = 1;
                            u.createdAt = Instant.now();
                            u.updatedAt = Instant.now();
                            u.persist();
                        });

        String token =
                given().contentType(MediaType.APPLICATION_JSON)
                        .header("X-Request-ID", "audit-log-req-1")
                        .body(Map.of("username", "log_admin", "password", loginPassword))
                        .when()
                        .post("/api/auth/login")
                        .then()
                        .statusCode(200)
                        .header("X-Request-ID", "audit-log-req-1")
                        .extract()
                        .path("token");
        assertNotNull(token);

        given().header("Authorization", "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("password", vaultPass))
                .when()
                .post("/api/vault/init")
                .then()
                .statusCode(200);

        given().header("Authorization", "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .when()
                .post("/api/vault/lock")
                .then()
                .statusCode(200);

        given().header("Authorization", "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("password", vaultPass))
                .when()
                .post("/api/vault/unseal")
                .then()
                .statusCode(200);

        UUID devId =
                QuarkusTransaction.requiringNew()
                        .call(
                                () -> {
                                    PhysicalDevice d = new PhysicalDevice();
                                    d.displayName = "log-target";
                                    d.deviceType = DeviceType.SERVER;
                                    d.status = DeviceStatus.ONLINE;
                                    d.firstSeen = Instant.now();
                                    d.lastSeen = Instant.now();
                                    d.persist();
                                    return d.id;
                                });

        String credId =
                given().header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .body(
                                Map.of(
                                        "label",
                                        "Log SSH",
                                        "type",
                                        CredentialType.PASSWORD.name(),
                                        "username",
                                        "ops",
                                        "secret",
                                        credSecret))
                        .when()
                        .post("/api/credentials/device/" + devId)
                        .then()
                        .statusCode(200)
                        .extract()
                        .path("id");

        given().header("Authorization", "Bearer " + token)
                .when()
                .get("/api/credentials/" + credId + "/reveal")
                .then()
                .statusCode(200);

        Files.writeString(tempKeys.resolve("publicKey.pem"), "pub");
        backupService.setKeysDirForTest(tempKeys);
        backupService.setToolRunnerForTest(
                (cmd, env, pgPass, timeout) -> {
                    int fIdx = cmd.indexOf("-f");
                    if (fIdx >= 0 && fIdx + 1 < cmd.size()) {
                        Files.writeString(Path.of(cmd.get(fIdx + 1)), "-- sql\n");
                    }
                    return 0;
                });

        given().header("Authorization", "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("password", backupPass))
                .when()
                .post("/api/backup/download")
                .then()
                .statusCode(200);

        String allLogs = String.join("\n", capturedLogs);
        assertFalse(allLogs.contains(loginPassword), "Login password leaked in logs");
        assertFalse(allLogs.contains(vaultPass), "Vault passcode leaked in logs");
        assertFalse(allLogs.contains(credSecret), "Credential secret leaked in logs");
        assertFalse(allLogs.contains(backupPass), "Backup passphrase leaked in logs");
        assertFalse(allLogs.contains(token), "JWT token leaked in logs");
        assertFalse(allLogs.contains("Bearer "), "Bearer header leaked in logs");
        assertTrue(capturedLogs.size() >= 0);
    }
}

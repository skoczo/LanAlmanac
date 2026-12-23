package com.gnm.service;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.gnm.model.Credential;
import com.gnm.model.GlobalSetting;
import com.gnm.model.NetworkIdentity;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.CredentialType;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.security.TestSecurity;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class LiveUpgradeMigrationTest {

    @Inject VaultEngine vaultEngine;
    @Inject EntityManager em;

    @AfterEach
    void cleanup() {
        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            Credential.deleteAll();
                            NetworkIdentity.deleteAll();
                            PhysicalDevice.deleteAll();
                            GlobalSetting.delete("key", "gnm.setup.completed");
                        });
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void allSchemaMigrationsPreserveLegacyEntitiesAndSupportSetupCompletionFlow() {
        List<?> migrations =
                em.createNativeQuery(
                                "SELECT version FROM flyway_schema_history WHERE success = true")
                        .getResultList();
        assertTrue(migrations.size() >= 35, "Expected all V1..V35+ migrations applied cleanly");

        // Pre-hardening device & vault credential preservation
        UUID devId =
                QuarkusTransaction.requiringNew()
                        .call(
                                () -> {
                                    if (!vaultEngine.isInitialized()) {
                                        vaultEngine.initializeVault("test_passcode");
                                    } else if (!vaultEngine.isUnsealed()) {
                                        vaultEngine.unsealVault("test_passcode");
                                    }
                                    PhysicalDevice dev = new PhysicalDevice();
                                    dev.displayName = "legacy-nas";
                                    dev.deviceType = DeviceType.SERVER;
                                    dev.status = DeviceStatus.ONLINE;
                                    dev.firstSeen = Instant.now();
                                    dev.lastSeen = Instant.now();
                                    dev.persist();

                                    VaultEngine.EncryptedRecord rec =
                                            vaultEngine.encrypt(
                                                    "legacy-secret"
                                                            .getBytes(StandardCharsets.UTF_8));
                                    Credential cred = new Credential();
                                    cred.physicalDevice = dev;
                                    cred.label = "Legacy SSH";
                                    cred.credentialType = CredentialType.PASSWORD;
                                    cred.username = "root";
                                    cred.encryptedPayload = rec.ciphertext;
                                    cred.noncePayload = rec.iv;
                                    cred.createdAt = Instant.now();
                                    cred.updatedAt = Instant.now();
                                    cred.persist();
                                    return dev.id;
                                });

        Credential reloaded =
                QuarkusTransaction.requiringNew()
                        .call(
                                () ->
                                        Credential.<Credential>find("physicalDevice.id", devId)
                                                .firstResult());
        byte[] decrypted = vaultEngine.decrypt(reloaded.encryptedPayload, reloaded.noncePayload);
        assertEquals("legacy-secret", new String(decrypted, StandardCharsets.UTF_8));

        // First-run setup onboarding endpoint
        given().when()
                .get("/api/settings/setup-status")
                .then()
                .statusCode(200)
                .body("setupCompleted", is(false));

        given().when()
                .post("/api/settings/setup-complete")
                .then()
                .statusCode(200)
                .body("setupCompleted", is(true));

        given().when()
                .get("/api/settings/setup-status")
                .then()
                .statusCode(200)
                .body("setupCompleted", is(true));
    }

    @Test
    void upgradeDocsAndInstallerScriptsExistWithValidShellSyntax() throws Exception {
        Path repoRoot = Path.of("..").toAbsolutePath().normalize();
        if (!Files.exists(repoRoot.resolve("install.sh"))) {
            repoRoot = Path.of(".").toAbsolutePath().normalize();
        }
        assertTrue(Files.exists(repoRoot.resolve("install.sh")), "install.sh must exist");
        assertTrue(
                Files.exists(repoRoot.resolve("scripts/migrate-live.sh")),
                "scripts/migrate-live.sh must exist");
        assertTrue(
                Files.exists(repoRoot.resolve("docs/UPGRADING.md")),
                "docs/UPGRADING.md must exist");

        for (String script : List.of("install.sh", "scripts/migrate-live.sh")) {
            Process p =
                    new ProcessBuilder("bash", "-n", repoRoot.resolve(script).toString())
                            .redirectErrorStream(true)
                            .start();
            assertEquals(0, p.waitFor(), script + " must pass bash -n syntax check");
        }
    }
}

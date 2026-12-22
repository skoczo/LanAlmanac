package com.gnm.auth;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.gnm.model.GnmUser;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import java.util.Properties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class StartupSecurityValidatorTest {

    @Inject PasswordService passwordService;
    @Inject UserBootstrap userBootstrap;

    @BeforeEach
    @Transactional
    void cleanupUsers() {
        GnmUser.delete("username like 'boot_%'");
    }

    @Test
    void privateKeyPemMustNotExistInResourcesOrGit() {
        assertNull(
                getClass().getResource("/privateKey.pem"),
                "Committed privateKey.pem must not be packaged on classpath");
        assertFalse(
                Files.exists(Path.of("src/main/resources/privateKey.pem")),
                "gnm-app/src/main/resources/privateKey.pem must be deleted");
    }

    @Test
    void baseApplicationPropertiesMustNotShipDefaultProdSecrets() throws IOException {
        Properties props = new Properties();
        try (var in = Files.newInputStream(Path.of("src/main/resources/application.properties"))) {
            props.load(in);
        }
        assertNotEquals("gnmpassword", props.getProperty("quarkus.datasource.password"));
        assertNotEquals("admin", props.getProperty("gnm.auth.local.password"));
        String workerSecret = props.getProperty("gnm.pkg-worker.auth-secret", "");
        assertFalse(
                workerSecret.contains("dev-only-local-pkg-worker-secret-32b!"),
                "Base config must not fall back to default worker secret");
    }

    @Test
    void prodComposeAndDockerfileMustBeHardened() throws IOException {
        String dockerfile = Files.readString(Path.of("../Dockerfile"));
        assertTrue(dockerfile.contains("USER "), "Dockerfile must switch to non-root USER");
        assertFalse(dockerfile.contains("chmod 777"), "Dockerfile must not use chmod 777");
        assertTrue(dockerfile.contains("HEALTHCHECK "), "Dockerfile must define HEALTHCHECK");

        String prodCompose = Files.readString(Path.of("../docker-compose.prod.yml"));
        assertFalse(
                prodCompose.contains("lanalmanacpassword"),
                "docker-compose.prod.yml must not contain default DB password fallback");
        assertFalse(
                prodCompose.contains("GNM_AUTH_LOCAL_PASSWORD=${ADMIN_PASSWORD:-admin}")
                        || prodCompose.contains("GNM_AUTH_LOCAL_PASSWORD:-admin"),
                "docker-compose.prod.yml must not contain default admin password fallback");
        assertFalse(
                prodCompose.contains("dev-only-local-pkg-worker-secret-32b!"),
                "docker-compose.prod.yml must not contain default worker secret fallback");
        assertTrue(
                prodCompose.contains("no-new-privileges:true"),
                "docker-compose.prod.yml must enforce no-new-privileges");
        assertTrue(
                prodCompose.contains("lanalmanac_keys"),
                "docker-compose.prod.yml must persist /app/keys volume");
    }

    @Test
    void prodProfileRefusesDefaultOrWeakSecretsWithoutLeakingThem() {
        String secretValue = "dev-only-local-pkg-worker-secret-32b!";
        IllegalStateException ex =
                assertThrows(
                        IllegalStateException.class,
                        () ->
                                StartupSecurityValidator.validateConfiguration(
                                        "prod",
                                        "gnmpassword",
                                        Optional.of("admin"),
                                        secretValue,
                                        "192.168.1.0/24"));
        assertTrue(ex.getMessage().contains("quarkus.datasource.password"));
        assertTrue(ex.getMessage().contains("gnm.auth.local.password"));
        assertTrue(ex.getMessage().contains("gnm.pkg-worker.auth-secret"));
        assertFalse(ex.getMessage().contains(secretValue));
        assertFalse(ex.getMessage().contains("gnmpassword"));
    }

    @Test
    void prodProfileAcceptsStrongNonDefaultConfiguration() {
        assertDoesNotThrow(
                () ->
                        StartupSecurityValidator.validateConfiguration(
                                "prod",
                                "V3ry$tr0ngDbPassw0rd!",
                                Optional.empty(),
                                "a-very-strong-random-worker-secret-value-at-least-32-chars",
                                "192.168.1.0/24,10.0.0.0/8"));
    }

    @Test
    void invalidSubnetFailsFastInAnyProfile() {
        assertThrows(
                IllegalStateException.class,
                () ->
                        StartupSecurityValidator.validateConfiguration(
                                "dev",
                                "gnmpassword",
                                Optional.empty(),
                                "dev-only-local-pkg-worker-secret-32b!",
                                "not-a-valid-cidr"));
    }

    @Test
    void userBootstrapGeneratesStrongRandomPasswordWhenUnset() {
        Optional<String> generated = userBootstrap.ensureAdminUser("boot_admin", Optional.empty());
        assertTrue(generated.isPresent(), "Expected one-time random password to be generated");
        assertTrue(generated.get().length() >= 20);
        assertNotEquals("admin", generated.get());

        GnmUser created = GnmUser.findByUsername("boot_admin");
        assertNotNull(created);
        assertTrue(created.mustChangePassword);
        assertTrue(passwordService.verifyPassword(generated.get(), created.passwordHash));
    }
}

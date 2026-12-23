package com.gnm.service;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

@QuarkusTest
class Step12InfraAndIndexTest {

    @Inject EntityManager em;

    @Test
    void v36PerformanceIndexesExistInPostgreSql() {
        List<?> raw =
                em.createNativeQuery("SELECT indexname FROM pg_indexes WHERE schemaname = 'public'")
                        .getResultList();
        Set<String> indexes = raw.stream().map(Object::toString).collect(Collectors.toSet());

        assertTrue(
                indexes.contains("idx_credential_physical_device_id"),
                "Missing idx_credential_physical_device_id; found: " + indexes);
        assertTrue(
                indexes.contains("idx_network_identity_mac_address"),
                "Missing idx_network_identity_mac_address");
        assertTrue(
                indexes.contains("idx_threat_event_resolved_detected_at"),
                "Missing idx_threat_event_resolved_detected_at");
        assertTrue(
                indexes.contains("idx_network_service_physical_device_id"),
                "Missing idx_network_service_physical_device_id");
    }

    @Test
    void redisRemovedJndiDisabledAndJvmMemoryFlagsConfigured() throws Exception {
        Path repoRoot = Path.of("..").toAbsolutePath().normalize();
        if (!Files.exists(repoRoot.resolve("docker-entrypoint.sh"))) {
            repoRoot = Path.of(".").toAbsolutePath().normalize();
        }

        String gradle = Files.readString(repoRoot.resolve("gnm-app/build.gradle.kts"));
        assertFalse(
                gradle.contains("quarkus-redis-client"), "Redis client dependency must be removed");

        String props =
                Files.readString(
                        repoRoot.resolve("gnm-app/src/main/resources/application.properties"));
        assertFalse(props.contains("quarkus.redis."), "quarkus.redis.* config must be removed");
        assertFalse(
                props.contains("quarkus.naming.enable-jndi=true"),
                "quarkus.naming.enable-jndi=true must be disabled");

        String prodCompose = Files.readString(repoRoot.resolve("docker-compose.prod.yml"));
        assertFalse(
                prodCompose.contains("lanalmanac_redis"),
                "Redis service must be removed from prod compose");
        assertFalse(
                prodCompose.contains("QUARKUS_REDIS_HOSTS"), "QUARKUS_REDIS_HOSTS must be removed");
        assertTrue(
                prodCompose.contains("mem_limit:"),
                "Prod compose must declare container mem_limit");

        String entrypoint = Files.readString(repoRoot.resolve("docker-entrypoint.sh"));
        assertTrue(
                entrypoint.contains("-XX:MaxRAMPercentage"),
                "Entrypoint must configure MaxRAMPercentage");
        assertTrue(
                entrypoint.contains("-XX:+ExitOnOutOfMemoryError"),
                "Entrypoint must configure ExitOnOutOfMemoryError");
    }
}

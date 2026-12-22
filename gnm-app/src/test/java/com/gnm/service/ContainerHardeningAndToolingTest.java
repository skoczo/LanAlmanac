package com.gnm.service;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

class ContainerHardeningAndToolingTest {

    private static Path resolveRepoRoot() {
        Path repoRoot = Path.of("..").toAbsolutePath().normalize();
        if (!Files.exists(repoRoot.resolve("docker-entrypoint.sh"))) {
            repoRoot = Path.of(".").toAbsolutePath().normalize();
        }
        return repoRoot;
    }

    @Test
    void dockerfilesAndProdComposePinImagesWithSha256DigestsAndSupportSecretFiles()
            throws Exception {
        Path root = resolveRepoRoot();

        String mainDockerfile = Files.readString(root.resolve("Dockerfile"));
        assertTrue(
                mainDockerfile.contains("node:22-alpine@sha256:"),
                "Main Dockerfile must pin node:22-alpine by @sha256 digest");
        assertTrue(
                mainDockerfile.contains("eclipse-temurin:21-jdk-alpine@sha256:"),
                "Main Dockerfile must pin 21-jdk-alpine by @sha256 digest");
        assertTrue(
                mainDockerfile.contains("eclipse-temurin:21-jre-alpine@sha256:"),
                "Main Dockerfile must pin 21-jre-alpine by @sha256 digest");
        assertTrue(
                mainDockerfile.contains("setcap cap_net_raw,cap_net_admin+eip"),
                "Non-root runtime must get raw-socket file capabilities on the java binary");
        assertTrue(
                mainDockerfile.contains("/etc/ld-musl-"),
                "File-capability java ignores LD_LIBRARY_PATH; musl library path file is required");
        assertTrue(
                mainDockerfile.contains("USER 10001:10001"),
                "Main container must keep running as non-root");
        String prodComposeText = Files.readString(root.resolve("docker-compose.prod.yml"));
        int appIdx = prodComposeText.indexOf("lanalmanac-app:");
        assertTrue(appIdx > 0, "prod compose must define lanalmanac-app");
        int appEnd = prodComposeText.indexOf("\nvolumes:", appIdx);
        String appService = prodComposeText.substring(appIdx, appEnd);
        assertFalse(
                appService.contains("no-new-privileges:true"),
                "App service must not set no-new-privileges (blocks file capabilities)");
        assertTrue(appService.contains("cap_drop:") && appService.contains("- ALL"));
        assertTrue(appService.contains("NET_RAW") && appService.contains("NET_ADMIN"));
        assertTrue(
                mainDockerfile.contains("COPY config/ config/"),
                "Main Dockerfile must copy config/ for Checkstyle and PMD during Gradle build");

        String workerDockerfile = Files.readString(root.resolve("gnm-pkg-worker/Dockerfile"));
        assertTrue(
                workerDockerfile.contains("golang:1.23-bookworm@sha256:"),
                "Worker Dockerfile must pin golang:1.23-bookworm by @sha256 digest");
        assertTrue(
                workerDockerfile.contains("gcr.io/distroless/static-debian12:nonroot@sha256:"),
                "Worker Dockerfile must pin distroless runtime by @sha256 digest");

        String prodCompose = Files.readString(root.resolve("docker-compose.prod.yml"));
        assertTrue(
                prodCompose.contains("timescale/timescaledb:2.17.2-pg16@sha256:"),
                "docker-compose.prod.yml must pin timescaledb by @sha256 digest");
        assertTrue(
                prodCompose.contains("QUARKUS_DATASOURCE_PASSWORD_FILE"),
                "docker-compose.prod.yml must pass *_FILE Docker secret variables");

        String entrypoint = Files.readString(root.resolve("docker-entrypoint.sh"));
        assertTrue(entrypoint.contains("file_env()"), "Entrypoint must define file_env()");
        assertTrue(entrypoint.contains("QUARKUS_DATASOURCE_PASSWORD"));
        assertTrue(entrypoint.contains("GNM_PKG_WORKER_AUTH_SECRET"));
        assertTrue(entrypoint.contains("GNM_VAULT_PASSWORD"));
        assertTrue(entrypoint.contains("GNM_BACKUP_KEY"));

        assertFalse(
                entrypoint.contains("chmod 777"), "Entrypoint must never use insecure permissions");
        assertTrue(
                entrypoint.contains("2>/dev/null || true"),
                "Entrypoint should suppress noisy chmod stderr on legacy volumes");
        assertTrue(
                entrypoint.contains("[ ! -w \"${KEYS_DIR}\" ]"),
                "Entrypoint must fail fast with actionable guidance if keys dir is not writable");

        String appProps =
                Files.readString(root.resolve("gnm-app/src/main/resources/application.properties"));
        assertTrue(
                appProps.contains("quarkus.log.file.enabled=false"),
                "File logging must default to disabled outside %dev for read-only containers");
        assertTrue(
                appProps.contains("%prod.quarkus.log.console.json.enabled=true"),
                "Production JSON console logging must use non-deprecated .enabled key");
        assertFalse(
                appProps.contains("quarkus.log.file.enable=true"),
                "Deprecated quarkus.log.file.enable=true must not be present");
        assertFalse(
                appProps.contains("%prod.quarkus.log.console.json=true"),
                "Deprecated %prod.quarkus.log.console.json=true must not be present");
    }

    @Test
    void staticAnalysisFormattingAndPitestConfigsExist() throws Exception {
        Path root = resolveRepoRoot();
        assertTrue(
                Files.exists(root.resolve("config/checkstyle/checkstyle.xml")),
                "config/checkstyle/checkstyle.xml must exist");
        assertTrue(
                Files.exists(root.resolve("config/pmd/ruleset.xml")),
                "config/pmd/ruleset.xml must exist");
        assertTrue(
                Files.exists(root.resolve("frontend/.prettierrc.json")),
                "frontend/.prettierrc.json must exist");

        String rootGradle = Files.readString(root.resolve("build.gradle.kts"));
        assertTrue(
                rootGradle.contains("googleJavaFormat"), "Spotless must enable googleJavaFormat");

        String appGradle = Files.readString(root.resolve("gnm-app/build.gradle.kts"));
        assertTrue(appGradle.contains("pitest"), "gnm-app/build.gradle.kts must configure pitest");
        assertTrue(
                appGradle.contains("checkstyle"),
                "gnm-app/build.gradle.kts must configure checkstyle");
        assertTrue(appGradle.contains("pmd"), "gnm-app/build.gradle.kts must configure pmd");
    }
}

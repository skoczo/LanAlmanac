package com.gnm.containers;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

import com.gnm.containers.changelog.ChangelogService;
import com.gnm.containers.model.ContainerAvailableUpdate;
import com.gnm.containers.model.ContainerEnvironment;
import com.gnm.containers.model.ContainerImageRepoOverride;
import com.gnm.containers.model.ContainerRegistryCredential;
import com.gnm.containers.model.ContainerReleaseNotesCache;
import com.gnm.containers.model.ContainerSource;
import com.gnm.containers.model.ContainerWorkload;
import com.gnm.containers.model.TrustedTlsCertificate;
import com.gnm.containers.service.ContainerUpdateOrchestrator;
import com.gnm.containers.service.ContainerUpdateScheduler;
import com.gnm.model.NetworkIdentity;
import com.gnm.model.NetworkService;
import com.gnm.model.PhysicalDevice;
import com.gnm.pkgmgmt.client.PkgWorkerClient;
import com.gnm.pkgmgmt.client.dto.OciWorkerDtos;
import com.gnm.service.VaultEngine;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import io.quarkus.test.InjectMock;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.security.TestSecurity;
import io.restassured.http.ContentType;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

@QuarkusTest
class ContainerUpdatesIntegrationTest {

    @TempDir static Path tempDir;

    private static HttpServer mockPortainerHttp;
    private static int httpPort;
    private static HttpsServer mockSelfSignedHttps;
    private static int httpsPort;

    @Inject VaultEngine vaultEngine;
    @Inject ContainerUpdateOrchestrator orchestrator;
    @Inject ContainerUpdateScheduler scheduler;
    @Inject ChangelogService changelogService;
    @Inject com.gnm.containers.tls.TlsTrustService tlsTrustService;
    @Inject com.gnm.containers.provider.PortainerSourceProvider portainerSourceProvider;
    @Inject com.gnm.containers.provider.PortainerDiscoveryService portainerDiscoveryService;
    @InjectMock PkgWorkerClient pkgWorkerClient;

    @BeforeAll
    static void startMockServers() throws Exception {
        mockPortainerHttp = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockPortainerHttp.createContext(
                "/api/status",
                ex -> {
                    byte[] body =
                            "{\"Version\":\"2.21.4\",\"InstanceID\":\"inst-123\"}"
                                    .getBytes(StandardCharsets.UTF_8);
                    ex.getResponseHeaders().add("Content-Type", "application/json");
                    ex.sendResponseHeaders(200, body.length);
                    try (OutputStream os = ex.getResponseBody()) {
                        os.write(body);
                    }
                });
        mockPortainerHttp.createContext(
                "/api/endpoints",
                ex -> {
                    String path = ex.getRequestURI().getPath();
                    String json =
                            path.endsWith("/docker/containers/json")
                                    ? """
                                      [
                                        {
                                          "Id": "cont-traefik-1",
                                          "Names": ["/traefik"],
                                          "Image": "traefik:v3.1.2",
                                          "ImageID": "sha256:1111",
                                          "State": "running",
                                          "Labels": {
                                            "com.docker.compose.project": "proxy",
                                            "org.opencontainers.image.source": "https://github.com/traefik/traefik",
                                            "org.opencontainers.image.version": "3.1.2"
                                          }
                                        }
                                      ]
                                      """
                                    : """
                                      [
                                        {"Id": 1, "Name": "local-docker", "Type": 1, "URL": "unix:///var/run/docker.sock"}
                                      ]
                                      """;
                    byte[] body = json.getBytes(StandardCharsets.UTF_8);
                    ex.getResponseHeaders().add("Content-Type", "application/json");
                    ex.sendResponseHeaders(200, body.length);
                    try (OutputStream os = ex.getResponseBody()) {
                        os.write(body);
                    }
                });
        mockPortainerHttp.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        mockPortainerHttp.start();
        httpPort = mockPortainerHttp.getAddress().getPort();

        // Self-signed HTTPS server
        Path keystorePath = tempDir.resolve("portainer-selfsigned.p12");
        char[] pw = "changeit".toCharArray();
        Process proc =
                new ProcessBuilder(
                                List.of(
                                        "keytool",
                                        "-genkeypair",
                                        "-alias",
                                        "portainer",
                                        "-keyalg",
                                        "RSA",
                                        "-keysize",
                                        "2048",
                                        "-storetype",
                                        "PKCS12",
                                        "-keystore",
                                        keystorePath.toString(),
                                        "-storepass",
                                        new String(pw),
                                        "-dname",
                                        "CN=localhost, O=Portainer-Test",
                                        "-ext",
                                        "SAN=DNS:localhost,IP:127.0.0.1",
                                        "-validity",
                                        "7"))
                        .redirectErrorStream(true)
                        .start();
        assertEquals(0, proc.waitFor());
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream is = Files.newInputStream(keystorePath)) {
            ks.load(is, pw);
        }
        KeyManagerFactory kmf =
                KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, pw);
        SSLContext sslCtx = SSLContext.getInstance("TLS");
        sslCtx.init(kmf.getKeyManagers(), null, null);

        mockSelfSignedHttps = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockSelfSignedHttps.setHttpsConfigurator(new HttpsConfigurator(sslCtx));
        mockSelfSignedHttps.createContext(
                "/api/endpoints",
                ex -> {
                    byte[] body =
                            "[{\"Id\":1,\"Name\":\"secure-docker\",\"Type\":1}]"
                                    .getBytes(StandardCharsets.UTF_8);
                    ex.getResponseHeaders().add("Content-Type", "application/json");
                    ex.sendResponseHeaders(200, body.length);
                    try (OutputStream os = ex.getResponseBody()) {
                        os.write(body);
                    }
                });
        mockSelfSignedHttps.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        mockSelfSignedHttps.start();
        httpsPort = mockSelfSignedHttps.getAddress().getPort();
    }

    @AfterAll
    static void stopMockServers() {
        if (mockPortainerHttp != null) {
            mockPortainerHttp.stop(0);
        }
        if (mockSelfSignedHttps != null) {
            mockSelfSignedHttps.stop(0);
        }
    }

    @BeforeEach
    @Transactional
    void cleanDbAndUnsealVault() {
        ContainerAvailableUpdate.deleteAll();
        ContainerWorkload.deleteAll();
        ContainerEnvironment.deleteAll();
        ContainerSource.deleteAll();
        ContainerRegistryCredential.deleteAll();
        ContainerImageRepoOverride.deleteAll();
        ContainerReleaseNotesCache.deleteAll();
        TrustedTlsCertificate.deleteAll();

        if (!vaultEngine.isInitialized()) {
            vaultEngine.initializeVault("TestVaultPassphrase123!".toCharArray());
        } else if (!vaultEngine.isUnsealed()
                && !vaultEngine.unsealVault("TestVaultPassphrase123!".toCharArray())) {
            try {
                Files.deleteIfExists(Path.of("keys/.vault_master"));
            } catch (Exception ignored) {
                // Best-effort cleanup of stale test key file
            }
            vaultEngine.initializeVault("TestVaultPassphrase123!".toCharArray());
        }
    }

    @Test
    @TestSecurity(user = "viewer", roles = "gnm-viewer")
    void regularUserCannotTrustTlsCertsOrMutateSources() {
        given().when().get("/api/tls/trusted-certs").then().statusCode(403);
        given().contentType(ContentType.JSON)
                .body(Map.of("url", "https://127.0.0.1:" + httpsPort))
                .when()
                .post("/api/tls/trusted-certs/inspect")
                .then()
                .statusCode(403);
        given().contentType(ContentType.JSON)
                .body(
                        Map.of(
                                "url",
                                "https://127.0.0.1:" + httpsPort,
                                "expectedSha256Fingerprint",
                                "AA:BB"))
                .when()
                .post("/api/tls/trusted-certs")
                .then()
                .statusCode(403);
        given().contentType(ContentType.JSON)
                .body(Map.of("name", "X", "baseUrl", "http://127.0.0.1:" + httpPort))
                .when()
                .post("/api/containers/sources")
                .then()
                .statusCode(403);
        given().contentType(ContentType.JSON)
                .body(Map.of("registryHost", "docker.io", "passwordOrToken", "secret"))
                .when()
                .post("/api/containers/registries")
                .then()
                .statusCode(403);
        given().when().get("/api/containers/workloads").then().statusCode(200);
    }

    @Test
    @TestSecurity(user = "operator", roles = "gnm-operator")
    void operatorCannotTrustTlsCertificates() {
        given().contentType(ContentType.JSON)
                .body(Map.of("expectedSha256Fingerprint", "AA:BB"))
                .when()
                .post("/api/containers/sources/" + UUID.randomUUID() + "/trust-tls")
                .then()
                .statusCode(403);
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void adminSelfSignedTlsInspectTrustAndRevokeLifecycle() {
        String httpsUrl = "https://127.0.0.1:" + httpsPort;

        // 1. Inspect peer cert without credentials
        String fingerprint =
                given().contentType(ContentType.JSON)
                        .body(Map.of("url", httpsUrl))
                        .when()
                        .post("/api/tls/trusted-certs/inspect")
                        .then()
                        .statusCode(200)
                        .body("trustedBySystemCa", equalTo(false))
                        .body("trustedByPin", equalTo(false))
                        .extract()
                        .path("sha256Fingerprint");
        assertNotNull(fingerprint);

        // 2. Create source pointing to self-signed HTTPS -> test must block with UNTRUSTED_CERT
        String sourceId =
                given().contentType(ContentType.JSON)
                        .body(
                                Map.of(
                                        "name",
                                        "Secure Portainer",
                                        "sourceType",
                                        "PORTAINER",
                                        "baseUrl",
                                        httpsUrl))
                        .when()
                        .post("/api/containers/sources")
                        .then()
                        .statusCode(201)
                        .extract()
                        .path("id");

        given().when()
                .post("/api/containers/sources/" + sourceId + "/test")
                .then()
                .statusCode(200)
                .body("ok", equalTo(false))
                .body("tlsStatus", equalTo("UNTRUSTED_CERT"))
                .body("untrustedCertificate.sha256Fingerprint", equalTo(fingerprint));

        // 3. Mismatched fingerprint is rejected
        given().contentType(ContentType.JSON)
                .body(Map.of("expectedSha256Fingerprint", "00:11:22:33"))
                .when()
                .post("/api/containers/sources/" + sourceId + "/trust-tls")
                .then()
                .statusCode(400);

        // 4. Exact fingerprint trusted by admin -> test now succeeds
        given().contentType(ContentType.JSON)
                .body(Map.of("expectedSha256Fingerprint", fingerprint))
                .when()
                .post("/api/containers/sources/" + sourceId + "/trust-tls")
                .then()
                .statusCode(200)
                .body("tlsStatus", equalTo("TRUSTED"));

        given().when()
                .post("/api/containers/sources/" + sourceId + "/test")
                .then()
                .statusCode(200)
                .body("ok", equalTo(true))
                .body("environmentCount", equalTo(1));

        // 5. List & revoke trusted cert
        String certId =
                given().when()
                        .get("/api/tls/trusted-certs")
                        .then()
                        .statusCode(200)
                        .body("size()", equalTo(1))
                        .extract()
                        .path("[0].id");

        given().when().delete("/api/tls/trusted-certs/" + certId).then().statusCode(204);
        given().when().delete("/api/tls/trusted-certs/" + certId).then().statusCode(404);
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void fullPortainerScanUpdatesPolicyDeviceLinkRegistriesAndOverridesFlow() {
        when(pkgWorkerClient.checkOciUpdates(any()))
                .thenReturn(
                        new OciWorkerDtos.OciCheckUpdatesResponse(
                                "traefik:v3.1.2",
                                true,
                                "MINOR",
                                "v3.1.2",
                                "3.1.2",
                                "sha256:1111",
                                "v3.2.0",
                                "3.2.0",
                                "sha256:2222",
                                "https://github.com/traefik/traefik",
                                null));

        // Create source with API key encrypted in Vault
        String sourceId =
                given().contentType(ContentType.JSON)
                        .body(
                                Map.of(
                                        "name",
                                        "Local Portainer",
                                        "sourceType",
                                        "PORTAINER",
                                        "baseUrl",
                                        "http://127.0.0.1:" + httpPort,
                                        "apiKey",
                                        "ptr_secret_token",
                                        "cronSchedule",
                                        "0 */6 * * *"))
                        .when()
                        .post("/api/containers/sources")
                        .then()
                        .statusCode(201)
                        .body("hasSecret", equalTo(true))
                        .extract()
                        .path("id");

        // Update source
        given().contentType(ContentType.JSON)
                .body(Map.of("name", "Homelab Portainer", "includeStopped", true))
                .when()
                .put("/api/containers/sources/" + sourceId)
                .then()
                .statusCode(200)
                .body("name", equalTo("Homelab Portainer"))
                .body("includeStopped", equalTo(true));

        // Trigger scan #1 -> discovers 1 env, 1 workload, 1 new update
        given().when()
                .post("/api/containers/sources/" + sourceId + "/scan")
                .then()
                .statusCode(200)
                .body("environmentsDiscovered", equalTo(1))
                .body("workloadsScanned", equalTo(1))
                .body("updatesFound", equalTo(1))
                .body("newlyNotifiedUpdates", equalTo(1));

        // Trigger scan #2 -> deduplicates notification
        given().when()
                .post("/api/containers/sources/" + sourceId + "/scan")
                .then()
                .statusCode(200)
                .body("updatesFound", equalTo(1))
                .body("newlyNotifiedUpdates", equalTo(0));

        // List workloads & filter
        String workloadId =
                given().queryParam("updatesOnly", true)
                        .queryParam("updateType", "MINOR")
                        .when()
                        .get("/api/containers/workloads")
                        .then()
                        .statusCode(200)
                        .body("size()", equalTo(1))
                        .body("[0].name", equalTo("traefik"))
                        .body("[0].availableUpdate.targetTag", equalTo("v3.2.0"))
                        .extract()
                        .path("[0].id");

        // Link environment to a PhysicalDevice and verify /devices/{deviceId}
        UUID deviceId = createTestDeviceWithPort();
        String envId =
                given().when()
                        .get("/api/containers/sources")
                        .then()
                        .statusCode(200)
                        .extract()
                        .path("[0].environments[0].id");

        given().contentType(ContentType.JSON)
                .body(Map.of("physicalDeviceId", deviceId.toString()))
                .when()
                .put("/api/containers/sources/" + sourceId + "/environments/" + envId + "/device")
                .then()
                .statusCode(200)
                .body("physicalDeviceId", equalTo(deviceId.toString()));

        given().when()
                .get("/api/containers/devices/" + deviceId)
                .then()
                .statusCode(200)
                .body("size()", equalTo(1))
                .body("[0].name", equalTo("traefik"));

        // Update workload pin policy -> ignoredTargetVersion, IGNORED, 404, unlink device
        given().contentType(ContentType.JSON)
                .body(Map.of("ignoredTargetVersion", "3.2.0"))
                .when()
                .put("/api/containers/workloads/" + workloadId + "/policy")
                .then()
                .statusCode(200)
                .body("ignoredTargetVersion", equalTo("3.2.0"));

        given().when()
                .post("/api/containers/sources/" + sourceId + "/scan")
                .then()
                .statusCode(200)
                .body("updatesFound", equalTo(0));

        given().contentType(ContentType.JSON)
                .body(Map.of("pinPolicy", "IGNORED", "ignoredTargetVersion", ""))
                .when()
                .put("/api/containers/workloads/" + workloadId + "/policy")
                .then()
                .statusCode(200)
                .body("pinPolicy", equalTo("IGNORED"));

        given().when()
                .post("/api/containers/sources/" + sourceId + "/scan")
                .then()
                .statusCode(200)
                .body("updatesFound", equalTo(0));

        given().contentType(ContentType.JSON)
                .body(Map.of("pinPolicy", "ALL_STABLE"))
                .when()
                .put("/api/containers/workloads/" + UUID.randomUUID() + "/policy")
                .then()
                .statusCode(404);

        given().contentType(ContentType.JSON)
                .body(Map.of())
                .when()
                .put("/api/containers/sources/" + sourceId + "/environments/" + envId + "/device")
                .then()
                .statusCode(200);

        given().contentType(ContentType.JSON)
                .body(Map.of("physicalDeviceId", UUID.randomUUID().toString()))
                .when()
                .put("/api/containers/sources/" + sourceId + "/environments/" + envId + "/device")
                .then()
                .statusCode(404);

        // Scan when OCI worker returns no update & when OCI worker throws
        given().contentType(ContentType.JSON)
                .body(Map.of("pinPolicy", "ALL_STABLE"))
                .when()
                .put("/api/containers/workloads/" + workloadId + "/policy")
                .then()
                .statusCode(200);

        when(pkgWorkerClient.checkOciUpdates(any()))
                .thenReturn(
                        new OciWorkerDtos.OciCheckUpdatesResponse(
                                "traefik:v3.1.2",
                                false,
                                null,
                                "v3.1.2",
                                "3.1.2",
                                "sha256:1111",
                                null,
                                null,
                                null,
                                null,
                                null));
        given().when()
                .post("/api/containers/sources/" + sourceId + "/scan")
                .then()
                .statusCode(200)
                .body("updatesFound", equalTo(0));

        when(pkgWorkerClient.checkOciUpdates(any())).thenThrow(new RuntimeException("worker down"));
        given().when()
                .post("/api/containers/sources/" + sourceId + "/scan")
                .then()
                .statusCode(200)
                .body("updatesFound", equalTo(0));

        // Update source URL, cron, enabled, apiKey
        given().contentType(ContentType.JSON)
                .body(
                        Map.of(
                                "baseUrl",
                                "http://127.0.0.1:" + httpPort + "/",
                                "cronSchedule",
                                "0 3 * * *",
                                "enabled",
                                false,
                                "apiKey",
                                "ptr_rotated"))
                .when()
                .put("/api/containers/sources/" + sourceId)
                .then()
                .statusCode(200)
                .body("enabled", equalTo(false));

        // Registry credentials CRUD (including 400, upsert update, 404)
        given().contentType(ContentType.JSON)
                .body(Map.of("registryHost", ""))
                .when()
                .post("/api/containers/registries")
                .then()
                .statusCode(400);

        String regId =
                given().contentType(ContentType.JSON)
                        .body(
                                Map.of(
                                        "registryHost",
                                        "ghcr.io",
                                        "username",
                                        "myuser",
                                        "passwordOrToken",
                                        "ghp_secret"))
                        .when()
                        .post("/api/containers/registries")
                        .then()
                        .statusCode(201)
                        .body("registryHost", equalTo("ghcr.io"))
                        .extract()
                        .path("id");

        given().contentType(ContentType.JSON)
                .body(
                        Map.of(
                                "registryHost",
                                "ghcr.io",
                                "username",
                                "myuser2",
                                "passwordOrToken",
                                "ghp_secret2"))
                .when()
                .post("/api/containers/registries")
                .then()
                .statusCode(200);

        given().when()
                .get("/api/containers/registries")
                .then()
                .statusCode(200)
                .body("size()", equalTo(1));

        given().when().delete("/api/containers/registries/" + regId).then().statusCode(204);
        given().when().delete("/api/containers/registries/" + regId).then().statusCode(404);

        // Repo override CRUD + invalid URL validation
        given().contentType(ContentType.JSON)
                .body(Map.of("imageRepository", "library/nginx", "repoUrl", "not-a-valid-url"))
                .when()
                .post("/api/containers/repo-overrides")
                .then()
                .statusCode(400);

        String overrideId =
                given().contentType(ContentType.JSON)
                        .body(
                                Map.of(
                                        "imageRepository",
                                        "library/nginx",
                                        "repoUrl",
                                        "https://github.com/nginx/nginx"))
                        .when()
                        .post("/api/containers/repo-overrides")
                        .then()
                        .statusCode(201)
                        .body("vcsProvider", equalTo("GITHUB"))
                        .extract()
                        .path("id");

        given().when()
                .get("/api/containers/repo-overrides")
                .then()
                .statusCode(200)
                .body("size()", equalTo(1));

        given().when()
                .delete("/api/containers/repo-overrides/" + overrideId)
                .then()
                .statusCode(204);

        // Auto-discovery endpoint returns 200
        given().when()
                .get("/api/containers/sources/discovered")
                .then()
                .statusCode(200)
                .body("size()", greaterThanOrEqualTo(0));

        // Delete source
        given().when().delete("/api/containers/sources/" + sourceId).then().statusCode(204);
        given().when().delete("/api/containers/sources/" + sourceId).then().statusCode(404);
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void coversDirectTlsTrustOrchestratorFailurePathsSchedulerAndChangelogCache() {
        String httpsUrl = "https://127.0.0.1:" + httpsPort;

        // 1. Direct /api/tls/trusted-certs trust & validation paths
        String fp =
                given().contentType(ContentType.JSON)
                        .body(Map.of("url", httpsUrl))
                        .when()
                        .post("/api/tls/trusted-certs/inspect")
                        .then()
                        .statusCode(200)
                        .extract()
                        .path("sha256Fingerprint");

        given().contentType(ContentType.JSON)
                .body(Map.of("url", httpsUrl, "expectedSha256Fingerprint", ""))
                .when()
                .post("/api/tls/trusted-certs")
                .then()
                .statusCode(400);

        given().contentType(ContentType.JSON)
                .body(Map.of("url", httpsUrl, "expectedSha256Fingerprint", "FF:EE:DD"))
                .when()
                .post("/api/tls/trusted-certs")
                .then()
                .statusCode(400);

        String directCertId =
                given().contentType(ContentType.JSON)
                        .body(Map.of("url", httpsUrl, "expectedSha256Fingerprint", fp))
                        .when()
                        .post("/api/tls/trusted-certs")
                        .then()
                        .statusCode(201)
                        .extract()
                        .path("id");

        // Revoke so subsequent scanSource hits UNTRUSTED_CERT failure path
        given().when().delete("/api/tls/trusted-certs/" + directCertId).then().statusCode(204);

        // 2. Orchestrator UNTRUSTED_CERT & ERROR & KUBERNETES paths
        String untrustedSourceId =
                given().contentType(ContentType.JSON)
                        .body(
                                Map.of(
                                        "name",
                                        "Untrusted HTTPS",
                                        "sourceType",
                                        "PORTAINER",
                                        "baseUrl",
                                        httpsUrl))
                        .when()
                        .post("/api/containers/sources")
                        .then()
                        .statusCode(201)
                        .extract()
                        .path("id");

        given().when()
                .post("/api/containers/sources/" + untrustedSourceId + "/scan")
                .then()
                .statusCode(200)
                .body("tlsStatus", equalTo("UNTRUSTED_CERT"));

        String badPortSourceId =
                given().contentType(ContentType.JSON)
                        .body(
                                Map.of(
                                        "name",
                                        "Dead Portainer",
                                        "sourceType",
                                        "PORTAINER",
                                        "baseUrl",
                                        "http://127.0.0.1:1"))
                        .when()
                        .post("/api/containers/sources")
                        .then()
                        .statusCode(201)
                        .extract()
                        .path("id");

        given().when()
                .post("/api/containers/sources/" + badPortSourceId + "/scan")
                .then()
                .statusCode(200)
                .body("tlsStatus", equalTo("ERROR"));

        String k8sSourceId =
                given().contentType(ContentType.JSON)
                        .body(
                                Map.of(
                                        "name",
                                        "Future K8s",
                                        "sourceType",
                                        "KUBERNETES",
                                        "baseUrl",
                                        "https://k8s.local:6443"))
                        .when()
                        .post("/api/containers/sources")
                        .then()
                        .statusCode(201)
                        .extract()
                        .path("id");

        given().when()
                .post("/api/containers/sources/" + k8sSourceId + "/test")
                .then()
                .statusCode(501);
        given().when()
                .post("/api/containers/sources/" + k8sSourceId + "/scan")
                .then()
                .statusCode(200)
                .body("error", notNullValue());

        // 3. Validation 400/404 paths on ContainerSourceResource
        UUID missing = UUID.randomUUID();
        given().contentType(ContentType.JSON)
                .body(Map.of("name", ""))
                .when()
                .post("/api/containers/sources")
                .then()
                .statusCode(400);
        given().contentType(ContentType.JSON)
                .body(Map.of("name", "X"))
                .when()
                .put("/api/containers/sources/" + missing)
                .then()
                .statusCode(404);
        given().when().post("/api/containers/sources/" + missing + "/test").then().statusCode(404);
        given().when().post("/api/containers/sources/" + missing + "/scan").then().statusCode(404);
        given().contentType(ContentType.JSON)
                .body(Map.of("expectedSha256Fingerprint", "AA"))
                .when()
                .post("/api/containers/sources/" + missing + "/trust-tls")
                .then()
                .statusCode(404);
        given().contentType(ContentType.JSON)
                .body(Map.of("physicalDeviceId", missing.toString()))
                .when()
                .put("/api/containers/sources/" + missing + "/environments/" + missing + "/device")
                .then()
                .statusCode(404);

        // 4. PortainerDiscoveryService self-signed HTTPS detection branch
        var candidate =
                portainerDiscoveryService.probeTarget(
                        UUID.randomUUID(), "https-host", "127.0.0.1", httpsPort, httpsUrl, false);
        assertEquals(
                com.gnm.containers.model.TlsVerificationStatus.UNTRUSTED_CERT,
                candidate.orElseThrow().tlsStatus());

        // 5. ChangelogService PostgreSQL cache + repo override + persistCache round-trip
        ChangelogService.ResolvedRepo cachedRepo =
                new ChangelogService.ResolvedRepo(
                        com.gnm.containers.model.VcsProvider.GITHUB,
                        "traefik/traefik",
                        "https://github.com/traefik/traefik");
        persistCachedRelease(cachedRepo, "v3.2.0", "Release 3.2.0", "- Fixed bug");
        ChangelogService.ChangelogResult cachedResult =
                changelogService.fetchChangelog(
                        "library/traefik", "https://github.com/traefik/traefik", "3.1.2", "3.2.0");
        assertNotNull(cachedResult.releaseNotesMarkdown());

        // Repo override resolution from DB
        given().contentType(ContentType.JSON)
                .body(
                        Map.of(
                                "imageRepository",
                                "custom/app",
                                "repoUrl",
                                "https://github.com/traefik/traefik"))
                .when()
                .post("/api/containers/repo-overrides")
                .then()
                .statusCode(201);
        ChangelogService.ChangelogResult overrideResult =
                changelogService.fetchChangelog("custom/app", null, "3.1.2", "3.2.0");
        assertNotNull(overrideResult.releaseNotesMarkdown());

        // Exercise fetchRemoteReleases + loadVcsToken path (with github.com PAT in Vault)
        given().contentType(ContentType.JSON)
                .body(
                        Map.of(
                                "registryHost",
                                "github.com",
                                "username",
                                "bot",
                                "passwordOrToken",
                                "ghp_dummy_token"))
                .when()
                .post("/api/containers/registries")
                .then()
                .statusCode(201);
        changelogService.fetchChangelog(
                "ghcr.io/nonexistent-owner-gnm/nonexistent-repo-gnm", null, "1.0.0", "1.1.0");

        // 6. Scheduler pollDueSources with a due TRUSTED source
        String dueSourceId =
                given().contentType(ContentType.JSON)
                        .body(
                                Map.of(
                                        "name",
                                        "Due Portainer",
                                        "sourceType",
                                        "PORTAINER",
                                        "baseUrl",
                                        "http://127.0.0.1:" + httpPort))
                        .when()
                        .post("/api/containers/sources")
                        .then()
                        .statusCode(201)
                        .extract()
                        .path("id");
        markSourceDue(UUID.fromString(dueSourceId));
        scheduler.pollDueSources();
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void coversPkgWorkerTlsFallbackForPortainerEmptyIssuerCerts() {
        var workerCert =
                new OciWorkerDtos.WorkerPeerCertDto(
                        "192.168.1.177",
                        9443,
                        "AA:BB:CC:DD",
                        "(empty)",
                        "(empty)",
                        "192.168.1.177",
                        Instant.now().minusSeconds(3600),
                        Instant.now().plusSeconds(3600),
                        "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
                        false);

        // 1. TlsTrustService.inspectViaPkgWorker + getPinnedFingerprints
        when(pkgWorkerClient.inspectTlsCertificate("192.168.1.177", 9443)).thenReturn(workerCert);
        var inspected = tlsTrustService.inspectViaPkgWorker("192.168.1.177", 9443);
        assertEquals("AA:BB:CC:DD", inspected.orElseThrow().sha256Fingerprint());
        assertEquals(0, tlsTrustService.getPinnedFingerprints("192.168.1.177", 9443).size());

        // 2. PortainerSourceProvider.executeGetViaPkgWorker: ENDPOINTS & CONTAINERS success
        when(pkgWorkerClient.queryPortainer(any()))
                .thenReturn(new OciWorkerDtos.PortainerQueryResponse(200, "[]", null, null));
        String endpointsJson =
                portainerSourceProvider.executeGetViaPkgWorker(
                        "https://192.168.1.177:9443",
                        java.net.URI.create("https://192.168.1.177:9443/api/endpoints"),
                        "/api/endpoints",
                        "ptr_key".getBytes(StandardCharsets.UTF_8));
        assertEquals("[]", endpointsJson);

        String containersJson =
                portainerSourceProvider.executeGetViaPkgWorker(
                        "https://192.168.1.177:9443",
                        java.net.URI.create(
                                "https://192.168.1.177:9443/api/endpoints/1/docker/containers/json?all=true"),
                        "/api/endpoints/1/docker/containers/json?all=true",
                        null);
        assertEquals("[]", containersJson);

        // 3. PortainerSourceProvider.executeGetViaPkgWorker: untrusted cert, error, and HTTP 500
        when(pkgWorkerClient.queryPortainer(any()))
                .thenReturn(
                        new OciWorkerDtos.PortainerQueryResponse(0, null, workerCert, "untrusted"));
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalStateException.class,
                () ->
                        portainerSourceProvider.executeGetViaPkgWorker(
                                "https://192.168.1.177:9443",
                                java.net.URI.create("https://192.168.1.177:9443/api/endpoints"),
                                "/api/endpoints",
                                null));

        when(pkgWorkerClient.queryPortainer(any()))
                .thenReturn(
                        new OciWorkerDtos.PortainerQueryResponse(0, null, null, "dial timeout"));
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalStateException.class,
                () ->
                        portainerSourceProvider.executeGetViaPkgWorker(
                                "https://192.168.1.177:9443",
                                java.net.URI.create("https://192.168.1.177:9443/api/endpoints"),
                                "/api/endpoints",
                                null));

        when(pkgWorkerClient.queryPortainer(any()))
                .thenReturn(new OciWorkerDtos.PortainerQueryResponse(500, "err", null, null));
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalStateException.class,
                () ->
                        portainerSourceProvider.executeGetViaPkgWorker(
                                "https://192.168.1.177:9443",
                                java.net.URI.create("https://192.168.1.177:9443/api/endpoints"),
                                "/api/endpoints",
                                null));

        // 4. PortainerDiscoveryService.probeViaPkgWorker: untrusted cert & confirmed Portainer
        when(pkgWorkerClient.queryPortainer(any()))
                .thenReturn(
                        new OciWorkerDtos.PortainerQueryResponse(0, null, workerCert, "untrusted"));
        var untrustedCand =
                portainerDiscoveryService.probeViaPkgWorker(
                        UUID.randomUUID(),
                        "bl3-portainer",
                        "192.168.1.177",
                        9443,
                        "https://192.168.1.177:9443",
                        false);
        assertEquals(
                com.gnm.containers.model.TlsVerificationStatus.UNTRUSTED_CERT,
                untrustedCand.orElseThrow().tlsStatus());

        when(pkgWorkerClient.queryPortainer(any()))
                .thenReturn(
                        new OciWorkerDtos.PortainerQueryResponse(
                                200,
                                "{\"Version\":\"2.21.4\",\"InstanceID\":\"inst-99\"}",
                                null,
                                null));
        var trustedCand =
                portainerDiscoveryService.probeViaPkgWorker(
                        UUID.randomUUID(),
                        "bl3-portainer",
                        "192.168.1.177",
                        9443,
                        "https://192.168.1.177:9443",
                        false);
        assertEquals("2.21.4", trustedCand.orElseThrow().portainerVersion());
        assertEquals(
                com.gnm.containers.model.TlsVerificationStatus.TRUSTED,
                trustedCand.orElseThrow().tlsStatus());
    }

    @Transactional
    void markSourceDue(UUID sourceId) {
        ContainerSource s = ContainerSource.findById(sourceId);
        if (s != null) {
            s.tlsStatus = com.gnm.containers.model.TlsVerificationStatus.TRUSTED;
            s.nextRunAt = Instant.now().minusSeconds(60);
            s.persist();
        }
    }

    @Transactional
    void persistCachedRelease(
            ChangelogService.ResolvedRepo repo, String tag, String name, String body) {
        ContainerReleaseNotesCache c = new ContainerReleaseNotesCache();
        c.vcsProvider = repo.provider();
        c.repoSlug = repo.repoSlug();
        c.tagName = tag;
        c.releaseName = name;
        c.bodyMarkdown = body;
        c.htmlUrl = repo.repoUrl() + "/releases/tag/" + tag;
        c.publishedAt = Instant.now();
        c.fetchedAt = Instant.now();
        c.persist();
    }

    @Transactional
    UUID createTestDeviceWithPort() {
        PhysicalDevice dev = new PhysicalDevice();
        dev.displayName = "docker-host-1";
        dev.firstSeen = Instant.now();
        dev.lastSeen = Instant.now();
        dev.persist();

        NetworkIdentity id = new NetworkIdentity();
        id.physicalDevice = dev;
        id.ipAddress = "127.0.0.1";
        id.macAddress = "AA:BB:CC:DD:EE:FF";
        id.firstSeen = Instant.now();
        id.lastSeen = Instant.now();
        id.persist();

        NetworkService svc = new NetworkService();
        svc.physicalDevice = dev;
        svc.port = 9000;
        svc.serviceType = "HTTP";
        svc.protocol = "TCP";
        svc.label = "Web UI";
        svc.firstSeen = Instant.now();
        svc.lastSeen = Instant.now();
        svc.persist();

        return dev.id;
    }
}

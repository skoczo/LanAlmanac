package com.gnm.containers.provider;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.gnm.containers.model.ContainerEnvironment;
import com.gnm.containers.model.ContainerSource;
import com.gnm.containers.model.ContainerSourceType;
import com.gnm.containers.tls.TlsTrustService;
import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class PortainerSourceProviderTest {

    private static HttpServer server;
    private static int port;

    @BeforeAll
    static void startMockPortainer() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext(
                "/api/endpoints",
                exchange -> {
                    String path = exchange.getRequestURI().getPath();
                    String json;
                    if (path.endsWith("/docker/containers/json")) {
                        json =
                                """
                                [
                                  {
                                    "Id": "abc1234567890",
                                    "Names": ["/traefik"],
                                    "Image": "traefik:v3.1.2",
                                    "ImageID": "sha256:deadbeef",
                                    "State": "running",
                                    "Labels": {
                                      "com.docker.compose.project": "proxy",
                                      "org.opencontainers.image.source": "https://github.com/traefik/traefik",
                                      "org.opencontainers.image.version": "3.1.2"
                                    }
                                  },
                                  {
                                    "Id": "def9876543210",
                                    "Names": ["/postgres-db"],
                                    "Image": "postgres:16-alpine",
                                    "ImageID": "sha256:cafebabe",
                                    "State": "running",
                                    "Labels": {}
                                  }
                                ]
                                """;
                    } else {
                        json =
                                """
                                [
                                  {"Id": 1, "Name": "local-docker", "Type": 1, "URL": "unix:///var/run/docker.sock"},
                                  {"Id": 2, "Name": "k8s-cluster", "Type": 5, "URL": "https://k8s.local:6443"}
                                ]
                                """;
                    }
                    byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().add("Content-Type", "application/json");
                    exchange.sendResponseHeaders(200, bytes.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(bytes);
                    }
                });
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.start();
        port = server.getAddress().getPort();
    }

    @AfterAll
    static void stopMockPortainer() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void discoversEnvironmentsAndContainersFromPortainerApi() {
        PortainerSourceProvider provider =
                new PortainerSourceProvider(new TlsTrustService(), null, new ObjectMapper());
        ContainerSource source = new ContainerSource();
        source.name = "Homelab Portainer";
        source.sourceType = ContainerSourceType.PORTAINER;
        source.baseUrl = "http://127.0.0.1:" + port;

        ContainerSourceProvider.ConnectionTestResult test = provider.testConnection(source);
        assertTrue(test.ok());
        assertEquals(2, test.environmentCount());

        List<ContainerSourceProvider.DiscoveredEnvironment> envs =
                provider.discoverEnvironments(source);
        assertEquals(2, envs.size());
        assertEquals("DOCKER", envs.get(0).environmentType());
        assertEquals("KUBERNETES", envs.get(1).environmentType());

        ContainerEnvironment dockerEnv = new ContainerEnvironment();
        dockerEnv.externalId = "1";
        dockerEnv.environmentType = "DOCKER";

        List<ContainerSourceProvider.DiscoveredWorkload> workloads =
                provider.discoverWorkloads(source, dockerEnv);
        assertEquals(2, workloads.size());

        ContainerSourceProvider.DiscoveredWorkload traefik = workloads.get(0);
        assertEquals("traefik", traefik.name());
        assertEquals("proxy", traefik.namespace());
        assertEquals("library/traefik", traefik.imageRepository());
        assertEquals("v3.1.2", traefik.imageTag());
        assertEquals("3.1.2", traefik.currentVersion());
        assertEquals("https://github.com/traefik/traefik", traefik.ociSourceUrl());

        ContainerSourceProvider.DiscoveredWorkload pg = workloads.get(1);
        assertEquals("postgres-db", pg.name());
        assertEquals("library/postgres", pg.imageRepository());
        assertEquals("16-alpine", pg.imageTag());
        assertNull(pg.ociSourceUrl());
    }

    @Test
    void parsesImageReferencesAcrossRegistries() {
        ImageReferenceParser.ParsedImage p1 =
                ImageReferenceParser.parse("ghcr.io/linuxserver/sonarr:4.0.9-ls250");
        assertEquals("ghcr.io", p1.registryHost());
        assertEquals("ghcr.io/linuxserver/sonarr", p1.repository());
        assertEquals("4.0.9-ls250", p1.tag());
        assertNull(p1.digest());

        ImageReferenceParser.ParsedImage p2 =
                ImageReferenceParser.parse("registry.local:5000/team/app:latest@sha256:12345");
        assertEquals("registry.local:5000", p2.registryHost());
        assertEquals("registry.local:5000/team/app", p2.repository());
        assertEquals("latest", p2.tag());
        assertNotNull(p2.digest());

        ImageReferenceParser.ParsedImage p3 = ImageReferenceParser.parse("redis");
        assertEquals("docker.io", p3.registryHost());
        assertEquals("library/redis", p3.repository());
        assertEquals("latest", p3.tag());

        ImageReferenceParser.ParsedImage p4 = ImageReferenceParser.parse(null);
        assertEquals("unknown", p4.repository());
        ImageReferenceParser.ParsedImage p5 = ImageReferenceParser.parse("nginx:");
        assertEquals("latest", p5.tag());
        ImageReferenceParser.ParsedImage p6 = ImageReferenceParser.parse("localhost/myorg/app:1.0");
        assertEquals("localhost", p6.registryHost());

        PortainerSourceProvider provider =
                new PortainerSourceProvider(new TlsTrustService(), null, new ObjectMapper());
        assertEquals(ContainerSourceType.PORTAINER, provider.supportedType());
        assertTrue(provider.parseDockerContainersJson("{}").isEmpty());
        List<ContainerSourceProvider.DiscoveredWorkload> fallbackWorkloads =
                provider.parseDockerContainersJson(
                        """
                        [
                          {"Id": "", "Image": "nginx"},
                          {"Id": "shortid", "Names": [], "Image": "", "State": "exited"},
                          {
                            "Id": "abcdef1234567890",
                            "Names": [],
                            "Image": "org/app:1.0",
                            "State": "exited",
                            "Labels": {
                              "com.docker.stack.namespace": "swarm-stack",
                              "org.label-schema.vcs-url": "https://github.com/org/app",
                              "org.label-schema.version": "1.0"
                            }
                          }
                        ]
                        """);
        assertEquals(1, fallbackWorkloads.size());
        assertEquals("abcdef123456", fallbackWorkloads.get(0).name());
        assertEquals("swarm-stack", fallbackWorkloads.get(0).namespace());

        ContainerEnvironment k8sEnv = new ContainerEnvironment();
        k8sEnv.environmentType = "KUBERNETES";
        assertTrue(provider.discoverWorkloads(new ContainerSource(), k8sEnv).isEmpty());
    }
}

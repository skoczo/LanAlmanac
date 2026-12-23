package com.gnm.pkgmgmt.client;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.HexFormat;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

final class PkgWorkerTlsTestSupport {

    @FunctionalInterface
    interface ExchangeHandler {
        void handle(HttpExchange exchange, String certSha256Hex) throws IOException;
    }

    static final class RunningTlsServer implements AutoCloseable {
        private final HttpsServer server;
        private final Path keystorePath;

        RunningTlsServer(HttpsServer server, Path keystorePath) {
            this.server = server;
            this.keystorePath = keystorePath;
        }

        int port() {
            return server.getAddress().getPort();
        }

        @Override
        public void close() throws IOException {
            server.stop(0);
            Files.deleteIfExists(keystorePath);
        }
    }

    static RunningTlsServer startTlsServer(ExchangeHandler handler) throws Exception {
        Path ksPath = Files.createTempFile("pkg_worker_tls_test_", ".p12");
        Files.deleteIfExists(ksPath);

        char[] storePass = "changeit".toCharArray();
        Process proc =
                new ProcessBuilder(
                                "keytool",
                                "-genkeypair",
                                "-alias",
                                "worker",
                                "-keyalg",
                                "EC",
                                "-groupname",
                                "secp256r1",
                                "-sigalg",
                                "SHA256withECDSA",
                                "-dname",
                                "CN=127.0.0.1",
                                "-ext",
                                "SAN=IP:127.0.0.1,DNS:localhost",
                                "-validity",
                                "2",
                                "-storetype",
                                "PKCS12",
                                "-keystore",
                                ksPath.toAbsolutePath().toString(),
                                "-storepass",
                                "changeit")
                        .redirectErrorStream(true)
                        .start();
        if (!proc.waitFor(15, TimeUnit.SECONDS) || proc.exitValue() != 0) {
            throw new IllegalStateException("keytool failed generating test TLS cert");
        }

        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream is = Files.newInputStream(ksPath)) {
            ks.load(is, storePass);
        }
        X509Certificate cert = (X509Certificate) ks.getCertificate("worker");
        String certSha256Hex =
                HexFormat.of()
                        .formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));

        KeyManagerFactory kmf =
                KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, storePass);
        SSLContext ssl = SSLContext.getInstance("TLSv1.3");
        ssl.init(kmf.getKeyManagers(), null, null);

        HttpsServer server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(ssl));
        server.createContext(
                "/",
                exchange -> {
                    handler.handle(exchange, certSha256Hex);
                });
        server.start();
        return new RunningTlsServer(server, ksPath);
    }

    private PkgWorkerTlsTestSupport() {}
}

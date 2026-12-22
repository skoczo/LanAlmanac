package com.gnm.ports;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.keyprovider.SimpleGeneratorHostKeyProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SshKeyLoaderAndTerminalKeyAuthTest {

    @TempDir Path tempDir;

    @Test
    void loadsPkcs8PemKeyPairAuthenticatesAgainstSshServerAndRedactsInvalidInput()
            throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair generated = kpg.generateKeyPair();

        String b64 =
                Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8))
                        .encodeToString(generated.getPrivate().getEncoded());
        String pem = "-----BEGIN PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----\n";

        List<KeyPair> loaded = SshKeyLoader.loadKeyPairs(pem.getBytes(StandardCharsets.UTF_8));
        assertEquals(1, loaded.size());
        assertEquals(generated.getPublic(), loaded.getFirst().getPublic());

        IllegalArgumentException invalidEx =
                assertThrows(
                        IllegalArgumentException.class,
                        () ->
                                SshKeyLoader.loadKeyPairs(
                                        "not-a-valid-key-SECRET-XYZ"
                                                .getBytes(StandardCharsets.UTF_8)));
        assertFalse(
                invalidEx.getMessage().contains("SECRET-XYZ"),
                "Invalid key exception must never leak key material");

        SshServer server = SshServer.setUpDefaultServer();
        server.setHost("127.0.0.1");
        server.setPort(0);
        server.setKeyPairProvider(
                new SimpleGeneratorHostKeyProvider(tempDir.resolve("hostkey.ser")));
        server.setPublickeyAuthenticator(
                (username, key, session) ->
                        "ops".equals(username) && generated.getPublic().equals(key));
        server.start();
        try (SshClient client = SshClient.setUpDefaultClient()) {
            client.setServerKeyVerifier((s, addr, k) -> true);
            client.start();
            try (ClientSession session =
                    client.connect("ops", "127.0.0.1", server.getPort())
                            .verify(5, TimeUnit.SECONDS)
                            .getSession()) {
                for (KeyPair kp : loaded) {
                    session.addPublicKeyIdentity(kp);
                }
                assertTrue(session.auth().verify(5, TimeUnit.SECONDS).isSuccess());
            }
        } finally {
            server.stop(true);
        }

        Path repoRoot = Path.of("..").toAbsolutePath().normalize();
        if (!Files.exists(repoRoot.resolve("gnm-app"))) {
            repoRoot = Path.of(".").toAbsolutePath().normalize();
        }
        String terminalWsSource =
                Files.readString(
                        repoRoot.resolve(
                                "gnm-app/src/main/java/com/gnm/resource/TerminalWebSocket.java"));
        assertFalse(
                terminalWsSource.contains("Trying password authentication fallback"),
                "SSH_KEY must use real public-key authentication instead of password fallback");
    }
}

package com.gnm.ports;

import java.io.ByteArrayInputStream;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.List;
import org.apache.sshd.common.NamedResource;
import org.apache.sshd.common.util.security.SecurityUtils;

/**
 * Loads SSH key pairs (PKCS#8, PKCS#1, or OpenSSH private key PEM bytes) without leaking key
 * material into exception messages.
 */
public final class SshKeyLoader {

    private SshKeyLoader() {}

    public static List<KeyPair> loadKeyPairs(byte[] pemBytes) {
        if (pemBytes == null || pemBytes.length == 0) {
            throw new IllegalArgumentException("SSH private key payload is empty");
        }
        try (var stream = new ByteArrayInputStream(pemBytes)) {
            Iterable<KeyPair> loaded =
                    SecurityUtils.loadKeyPairIdentities(
                            null, NamedResource.ofName("ssh-credential"), stream, null);
            List<KeyPair> pairs = new ArrayList<>();
            if (loaded != null) {
                loaded.forEach(pairs::add);
            }
            if (pairs.isEmpty()) {
                throw new IllegalArgumentException("Invalid or unsupported SSH private key format");
            }
            return List.copyOf(pairs);
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid or unsupported SSH private key format");
        }
    }
}

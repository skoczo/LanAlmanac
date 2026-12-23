package com.gnm.pkgmgmt.client;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Computes and verifies HMAC-SHA256 signatures and certificate-binding proofs matching {@code
 * gnm-pkg-worker/internal/auth/hmac.go}.
 */
public final class PkgWorkerHmacSigner {

    public static final String HEADER_SIGNATURE = "X-GNM-Signature";
    public static final String HEADER_TIMESTAMP = "X-GNM-Timestamp";
    public static final String HEADER_NONCE = "X-GNM-Nonce";
    public static final String HEADER_CHALLENGE = "X-GNM-Challenge";
    public static final String HEADER_CERT_PROOF = "X-GNM-Cert-Proof";

    private static final int MIN_SECRET_BYTES = 32;
    private static final SecureRandom RANDOM = new SecureRandom();

    private PkgWorkerHmacSigner() {}

    public static String generateNonce() {
        byte[] bytes = new byte[16];
        RANDOM.nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }

    public static String computeSignature(
            byte[] secret, String method, String path, String timestamp, byte[] body) {
        return computeSignature(secret, method, path, timestamp, "", body);
    }

    public static String computeSignature(
            byte[] secret,
            String method,
            String path,
            String timestamp,
            String nonce,
            byte[] body) {
        validateSecret(secret);
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            byte[] bodyHash = sha256.digest(body == null ? new byte[0] : body);
            String bodyHashHex = HexFormat.of().formatHex(bodyHash);

            String canonical =
                    method.toUpperCase()
                            + "\n"
                            + path
                            + "\n"
                            + timestamp
                            + "\n"
                            + (nonce == null ? "" : nonce)
                            + "\n"
                            + bodyHashHex;

            return hmacHex(secret, canonical);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("JVM missing SHA-256 support", e);
        }
    }

    public static String computeCertProof(byte[] secret, String certSha256Hex, String challenge) {
        validateSecret(secret);
        String normalizedCert = certSha256Hex == null ? "" : certSha256Hex.trim().toLowerCase();
        String canonical = normalizedCert + "\n" + (challenge == null ? "" : challenge);
        return hmacHex(secret, canonical);
    }

    public static boolean verifyCertProof(
            byte[] secret, String certSha256Hex, String challenge, String providedProof) {
        if (providedProof == null || providedProof.isBlank()) {
            return false;
        }
        String expected = computeCertProof(secret, certSha256Hex, challenge);
        return MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                providedProof.trim().toLowerCase().getBytes(StandardCharsets.UTF_8));
    }

    private static void validateSecret(byte[] secret) {
        if (secret == null || secret.length < MIN_SECRET_BYTES) {
            throw new IllegalArgumentException(
                    "gnm.pkg-worker.auth-secret must be at least 32 bytes");
        }
    }

    private static String hmacHex(byte[] secret, String payload) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            byte[] sigBytes = mac.doFinal(payload.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(sigBytes);
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException("JVM missing HmacSHA256 support", e);
        }
    }
}

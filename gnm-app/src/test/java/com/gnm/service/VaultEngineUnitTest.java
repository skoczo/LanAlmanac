package com.gnm.service;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class VaultEngineUnitTest {

    @TempDir Path tempDir;

    private static final class MutableClock extends Clock {
        private Instant current;

        MutableClock(Instant initial) {
            this.current = initial;
        }

        void advanceMinutes(long minutes) {
            this.current = this.current.plusSeconds(minutes * 60);
        }

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return current;
        }
    }

    @Test
    void fullLifecycleZeroizationPermissionsAndAutoLockWithoutCdi() throws Exception {
        VaultEngine engine = new VaultEngine();
        Path vaultFile = tempDir.resolve(".vault_master");
        MutableClock clock = new MutableClock(Instant.parse("2026-11-27T10:00:00Z"));
        engine.setVaultPathForTest(vaultFile);
        engine.setClockForTest(clock);
        engine.setAutoLockMinutesForTest(5);

        assertFalse(engine.isInitialized());
        assertFalse(engine.isUnsealed());
        assertThrows(
                IllegalStateException.class,
                () -> engine.encrypt("x".getBytes(StandardCharsets.UTF_8)));
        assertThrows(IllegalStateException.class, () -> engine.decrypt(new byte[16], new byte[12]));
        assertThrows(IllegalArgumentException.class, () -> engine.initializeVault(""));

        char[] pass = "StrongVaultPass_99!".toCharArray();
        engine.initializeVault(pass);
        assertTrue(engine.isInitialized());
        assertTrue(engine.isUnsealed());
        assertTrue(Files.exists(vaultFile));

        Set<PosixFilePermission> perms = Files.getPosixFilePermissions(vaultFile);
        assertFalse(perms.contains(PosixFilePermission.GROUP_READ));
        assertFalse(perms.contains(PosixFilePermission.OTHERS_READ));

        assertThrows(
                IllegalStateException.class,
                () -> engine.initializeVault("anotherPass".toCharArray()));

        byte[] plaintext = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5".getBytes(StandardCharsets.UTF_8);
        VaultEngine.EncryptedRecord rec1 = engine.encrypt(plaintext);
        VaultEngine.EncryptedRecord rec2 = engine.encrypt(plaintext);
        assertFalse(Arrays.equals(rec1.iv, rec2.iv));
        assertArrayEquals(plaintext, engine.decrypt(rec1.ciphertext, rec1.iv));

        VaultEngine.EncryptedRecord emptyRec = engine.encrypt(new byte[0]);
        assertArrayEquals(new byte[0], engine.decrypt(emptyRec.ciphertext, emptyRec.iv));

        byte[] tampered = rec1.ciphertext.clone();
        tampered[0] ^= 0x7F;
        assertThrows(RuntimeException.class, () -> engine.decrypt(tampered, rec1.iv));

        byte[] rawKeyRef = engine.rawMasterKeyRefForTest();
        assertNotNull(rawKeyRef);
        engine.lockVault();
        assertFalse(engine.isUnsealed());
        assertNull(engine.rawMasterKeyRefForTest());
        for (byte b : rawKeyRef) {
            assertTrue(b == 0, "Locked master key array must be zeroized");
        }
        assertThrows(IllegalStateException.class, () -> engine.encrypt(plaintext));

        assertFalse(engine.unsealVault("wrong-passcode".toCharArray()));
        assertFalse(engine.isUnsealed());
        assertTrue(engine.unsealVault("StrongVaultPass_99!".toCharArray()));
        assertTrue(engine.isUnsealed());

        // Auto-lock does not trigger before idle deadline
        clock.advanceMinutes(4);
        engine.checkAutoLock();
        assertTrue(engine.isUnsealed());

        // Auto-lock triggers after > 5 idle minutes
        clock.advanceMinutes(2);
        engine.checkAutoLock();
        assertFalse(engine.isUnsealed());
    }
}

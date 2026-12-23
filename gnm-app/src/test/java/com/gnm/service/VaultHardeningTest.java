package com.gnm.service;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.quarkus.runtime.ShutdownEvent;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

@QuarkusTest
class VaultHardeningTest {

    @Inject VaultEngine vaultEngine;

    @TempDir Path tempDir;

    private Path vaultFile;

    @BeforeEach
    void setup() {
        vaultFile = tempDir.resolve("keys/.vault_master");
        vaultEngine.resetForTest();
        vaultEngine.setVaultPathForTest(vaultFile);
    }

    @AfterEach
    void teardown() {
        vaultEngine.resetForTest();
    }

    @Test
    void initializeAndLockZeroesPasscodeAndMasterKeyAndSetsStrictFilePermissions()
            throws Exception {
        char[] passcode = "MyStrongVaultPass!".toCharArray();
        vaultEngine.initializeVault(passcode);

        // Passcode char[] must be zeroized by VaultEngine
        assertArrayEquals(new char[passcode.length], passcode);
        assertTrue(vaultEngine.isInitialized());
        assertTrue(vaultEngine.isUnsealed());

        Set<PosixFilePermission> dirPerms = Files.getPosixFilePermissions(vaultFile.getParent());
        assertFalse(dirPerms.contains(PosixFilePermission.GROUP_READ));
        assertFalse(dirPerms.contains(PosixFilePermission.OTHERS_EXECUTE));

        Set<PosixFilePermission> filePerms = Files.getPosixFilePermissions(vaultFile);
        assertFalse(filePerms.contains(PosixFilePermission.GROUP_READ));
        assertFalse(filePerms.contains(PosixFilePermission.OTHERS_READ));

        byte[] rawKeyRef = vaultEngine.rawMasterKeyRefForTest();
        assertNotNull(rawKeyRef);
        assertEquals(32, rawKeyRef.length);

        VaultEngine.EncryptedRecord rec =
                vaultEngine.encrypt("secret-payload".getBytes(StandardCharsets.UTF_8));
        assertEquals(
                "secret-payload",
                new String(vaultEngine.decrypt(rec.ciphertext, rec.iv), StandardCharsets.UTF_8));

        vaultEngine.lockVault();
        assertFalse(vaultEngine.isUnsealed());
        assertArrayEquals(
                new byte[32], rawKeyRef, "lockVault() must zeroize raw master key bytes in memory");
        assertThrows(
                IllegalStateException.class,
                () -> vaultEngine.encrypt("test".getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void concurrentInitializeProducesSingleWinner() throws Exception {
        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch start = new CountDownLatch(1);
        AtomicInteger successes = new AtomicInteger(0);
        AtomicInteger failures = new AtomicInteger(0);

        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            for (int i = 0; i < 2; i++) {
                executor.submit(
                        () -> {
                            ready.countDown();
                            try {
                                start.await();
                                vaultEngine.initializeVault("Passcode123!".toCharArray());
                                successes.incrementAndGet();
                            } catch (IllegalStateException e) {
                                failures.incrementAndGet();
                            } catch (Exception e) {
                                // Unexpected
                            }
                        });
            }
            ready.await();
            start.countDown();
        }

        assertEquals(1, successes.get(), "Exactly one concurrent init may succeed");
        assertEquals(1, failures.get());
    }

    @Test
    void truncatedOrCorruptedVaultFileFailsCleanly() throws Exception {
        Files.createDirectories(vaultFile.getParent());
        Files.write(vaultFile, new byte[] {1, 2, 3, 4});
        assertFalse(vaultEngine.unsealVault("anything".toCharArray()));
        assertFalse(vaultEngine.isUnsealed());
    }

    @Test
    void autoLockAndShutdownWipeMasterKeyMaterial() throws Exception {
        AtomicReference<Instant> nowRef =
                new AtomicReference<>(Instant.parse("2026-11-26T10:00:00Z"));
        Clock mutableClock =
                new Clock() {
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
                        return nowRef.get();
                    }
                };

        vaultEngine.setClockForTest(mutableClock);
        vaultEngine.setAutoLockMinutesForTest(15);
        vaultEngine.initializeVault("AutoLockPass123!".toCharArray());
        byte[] keyRef1 = vaultEngine.rawMasterKeyRefForTest();

        nowRef.set(Instant.parse("2026-11-26T10:10:00Z"));
        vaultEngine.checkAutoLock();
        assertTrue(vaultEngine.isUnsealed());

        nowRef.set(Instant.parse("2026-11-26T10:16:00Z"));
        vaultEngine.checkAutoLock();
        assertFalse(vaultEngine.isUnsealed(), "Vault must auto-lock past idle window");
        assertArrayEquals(new byte[32], keyRef1);

        assertTrue(vaultEngine.unsealVault("AutoLockPass123!".toCharArray()));
        byte[] keyRef2 = vaultEngine.rawMasterKeyRefForTest();
        vaultEngine.onShutdown(new ShutdownEvent());
        assertFalse(vaultEngine.isUnsealed());
        assertArrayEquals(new byte[32], keyRef2);
    }
}

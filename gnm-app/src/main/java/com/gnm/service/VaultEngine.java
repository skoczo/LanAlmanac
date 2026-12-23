package com.gnm.service;

import com.gnm.audit.AuditService;
import com.gnm.metrics.GnmMetrics;
import com.gnm.ports.PosixFileVaultStorage;
import com.gnm.ports.VaultStorage;
import io.quarkus.runtime.ShutdownEvent;
import io.quarkus.runtime.StartupEvent;
import io.quarkus.scheduler.Scheduled;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import jakarta.interceptor.Interceptor;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

/**
 * Envelope encryption vault using Argon2id KEK derivation and AES-256-GCM master key sealing.
 * Master key bytes are held only in memory, protected by {@link ReentrantLock}, zeroized on lock,
 * auto-lock timeout, and application shutdown, and persisted via {@link VaultStorage} (0700/0600).
 */
@ApplicationScoped
public class VaultEngine {

    private static final Logger LOG = Logger.getLogger(VaultEngine.class);
    private static final String DEFAULT_VAULT_FILE_PATH = "keys/.vault_master";
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH = 128; // bits
    private static final int MASTER_KEY_BYTES = 32;
    private static final int SALT_LENGTH = 16;
    private static final int MIN_VAULT_FILE_LEN =
            SALT_LENGTH + GCM_IV_LENGTH + MASTER_KEY_BYTES + (GCM_TAG_LENGTH / 8);

    private final ReentrantLock vaultLock = new ReentrantLock();
    private final SecureRandom secureRandom = new SecureRandom();

    private byte[] unsealedMasterKeyBytes;
    private Instant lastActivityAt;

    @ConfigProperty(name = "gnm.vault.auto-lock-minutes", defaultValue = "30")
    long configuredAutoLockMinutes = 30L;

    @Inject GnmMetrics metrics;
    @Inject VaultStorage vaultStorage;
    @Inject Clock clock;
    @Inject AuditService auditService;

    private final java.util.concurrent.atomic.AtomicReference<Path> vaultPathOverride =
            new java.util.concurrent.atomic.AtomicReference<>();
    private final java.util.concurrent.atomic.AtomicReference<Clock> clockOverride =
            new java.util.concurrent.atomic.AtomicReference<>();
    private volatile Long autoLockMinutesOverride;

    @PostConstruct
    void initMetrics() {
        if (metrics != null) {
            metrics.registerVaultUnsealedGauge(this::isUnsealed);
        }
    }

    void onStart(@Observes @Priority(Interceptor.Priority.PLATFORM_BEFORE) StartupEvent ev) {
        String envPassword = System.getenv("GNM_VAULT_PASSWORD");
        if (envPassword != null && !envPassword.trim().isEmpty()) {
            char[] envChars = envPassword.toCharArray();
            try {
                if (!isInitialized()) {
                    LOG.info(
                            "GNM_VAULT_PASSWORD is set and vault is not yet initialized. Auto-initializing vault...");
                    initializeVault(envChars);
                    LOG.info(
                            "Vault automatically initialized and unsealed using GNM_VAULT_PASSWORD.");
                } else if (unsealVault(envChars)) {
                    LOG.info(
                            "Vault automatically unsealed using GNM_VAULT_PASSWORD environment variable.");
                } else {
                    LOG.error(
                            "Failed to unseal vault using GNM_VAULT_PASSWORD: password may be incorrect.");
                }
            } catch (Exception e) {
                LOG.error("Failed to initialize/unseal vault using GNM_VAULT_PASSWORD.", e);
            } finally {
                Arrays.fill(envChars, '\0');
            }
        }
    }

    void onShutdown(@Observes ShutdownEvent ev) {
        lockVault();
    }

    @Scheduled(
            every = "60s",
            identity = "vault-auto-lock-job",
            concurrentExecution = Scheduled.ConcurrentExecution.SKIP)
    void scheduledAutoLockCheck() {
        checkAutoLock();
    }

    public void checkAutoLock() {
        long minutes =
                autoLockMinutesOverride != null
                        ? autoLockMinutesOverride
                        : configuredAutoLockMinutes;
        if (minutes <= 0) {
            return;
        }
        boolean lockedNow = false;
        vaultLock.lock();
        try {
            if (unsealedMasterKeyBytes != null && lastActivityAt != null) {
                Instant now = effectiveClock().instant();
                if (now.isAfter(lastActivityAt.plus(Duration.ofMinutes(minutes)))) {
                    wipeActiveKeyLocked();
                    lockedNow = true;
                }
            }
        } finally {
            vaultLock.unlock();
        }
        if (lockedNow) {
            LOG.info("CredentialVault automatically locked after inactivity timeout.");
            if (auditService != null) {
                auditService.recordSystem(
                        "system",
                        "VAULT_AUTO_LOCK",
                        "VAULT",
                        "master",
                        "SUCCESS",
                        null,
                        Map.of("reason", "idle_timeout_minutes", "minutes", minutes));
            }
        }
    }

    public void setVaultPathForTest(Path vaultPath) {
        this.vaultPathOverride.set(vaultPath);
    }

    void setClockForTest(Clock testClock) {
        this.clockOverride.set(testClock);
    }

    void setAutoLockMinutesForTest(long minutes) {
        this.autoLockMinutesOverride = minutes;
    }

    byte[] rawMasterKeyRefForTest() {
        vaultLock.lock();
        try {
            return unsealedMasterKeyBytes;
        } finally {
            vaultLock.unlock();
        }
    }

    public void resetForTest() {
        lockVault();
        this.vaultPathOverride.set(null);
        this.clockOverride.set(null);
        this.autoLockMinutesOverride = null;
    }

    private VaultStorage storage() {
        return vaultStorage != null ? vaultStorage : new PosixFileVaultStorage();
    }

    private Clock effectiveClock() {
        Clock override = clockOverride.get();
        if (override != null) {
            return override;
        }
        return clock != null ? clock : Clock.systemUTC();
    }

    private Path vaultFilePath() {
        Path override = vaultPathOverride.get();
        return override != null ? override : Path.of(DEFAULT_VAULT_FILE_PATH);
    }

    public boolean isInitialized() {
        return storage().exists(vaultFilePath());
    }

    public boolean isUnsealed() {
        vaultLock.lock();
        try {
            return unsealedMasterKeyBytes != null;
        } finally {
            vaultLock.unlock();
        }
    }

    public void initializeVault(String passcode) {
        if (passcode == null) {
            throw new IllegalArgumentException("Vault passcode is required");
        }
        char[] chars = passcode.toCharArray();
        try {
            initializeVault(chars);
        } finally {
            Arrays.fill(chars, '\0');
        }
    }

    public void initializeVault(char[] passcode) {
        if (passcode == null || passcode.length == 0) {
            throw new IllegalArgumentException("Vault passcode is required");
        }
        vaultLock.lock();
        byte[] masterRaw = null;
        byte[] kekBytes = null;
        byte[] serialized = null;
        try {
            if (isInitialized()) {
                throw new IllegalStateException("Vault is already initialized");
            }
            KeyGenerator keyGen = KeyGenerator.getInstance("AES");
            keyGen.init(256);
            SecretKey masterKey = keyGen.generateKey();
            masterRaw = masterKey.getEncoded();

            byte[] salt = new byte[SALT_LENGTH];
            secureRandom.nextBytes(salt);

            kekBytes = deriveKek(passcode, salt);
            SecretKey kek = new SecretKeySpec(kekBytes, "AES");

            byte[] iv = new byte[GCM_IV_LENGTH];
            secureRandom.nextBytes(iv);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.ENCRYPT_MODE, kek, spec);

            byte[] encryptedMasterKey = cipher.doFinal(masterRaw);

            serialized = new byte[salt.length + iv.length + encryptedMasterKey.length];
            ByteBuffer buffer = ByteBuffer.wrap(serialized);
            buffer.put(salt);
            buffer.put(iv);
            buffer.put(encryptedMasterKey);

            storage().writeSecure(vaultFilePath(), serialized);

            wipeActiveKeyLocked();
            this.unsealedMasterKeyBytes = Arrays.copyOf(masterRaw, masterRaw.length);
            this.lastActivityAt = effectiveClock().instant();
        } catch (IllegalStateException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("Failed to initialize vault", e);
        } finally {
            Arrays.fill(passcode, '\0');
            if (masterRaw != null) {
                Arrays.fill(masterRaw, (byte) 0);
            }
            if (kekBytes != null) {
                Arrays.fill(kekBytes, (byte) 0);
            }
            if (serialized != null) {
                Arrays.fill(serialized, (byte) 0);
            }
            vaultLock.unlock();
        }
    }

    public boolean unsealVault(String passcode) {
        if (passcode == null) {
            return false;
        }
        char[] chars = passcode.toCharArray();
        try {
            return unsealVault(chars);
        } finally {
            Arrays.fill(chars, '\0');
        }
    }

    public boolean unsealVault(char[] passcode) {
        if (passcode == null || passcode.length == 0) {
            return false;
        }
        vaultLock.lock();
        byte[] kekBytes = null;
        byte[] masterRaw = null;
        try {
            if (!isInitialized()) {
                throw new IllegalStateException("Vault is not initialized");
            }
            byte[] fileData = storage().readAllBytes(vaultFilePath());
            if (fileData.length < MIN_VAULT_FILE_LEN) {
                return false;
            }

            ByteBuffer buffer = ByteBuffer.wrap(fileData);
            byte[] salt = new byte[SALT_LENGTH];
            buffer.get(salt);

            byte[] iv = new byte[GCM_IV_LENGTH];
            buffer.get(iv);

            byte[] encryptedMasterKey = new byte[buffer.remaining()];
            buffer.get(encryptedMasterKey);

            kekBytes = deriveKek(passcode, salt);
            SecretKey kek = new SecretKeySpec(kekBytes, "AES");

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.DECRYPT_MODE, kek, spec);

            masterRaw = cipher.doFinal(encryptedMasterKey);
            if (masterRaw.length != MASTER_KEY_BYTES) {
                return false;
            }
            wipeActiveKeyLocked();
            this.unsealedMasterKeyBytes = Arrays.copyOf(masterRaw, masterRaw.length);
            this.lastActivityAt = effectiveClock().instant();
            return true;
        } catch (AEADBadTagException e) {
            return false;
        } catch (IllegalStateException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("Failed to unseal vault", e);
        } finally {
            Arrays.fill(passcode, '\0');
            if (kekBytes != null) {
                Arrays.fill(kekBytes, (byte) 0);
            }
            if (masterRaw != null) {
                Arrays.fill(masterRaw, (byte) 0);
            }
            vaultLock.unlock();
        }
    }

    public void lockVault() {
        vaultLock.lock();
        try {
            wipeActiveKeyLocked();
        } finally {
            vaultLock.unlock();
        }
    }

    private void wipeActiveKeyLocked() {
        if (unsealedMasterKeyBytes != null) {
            Arrays.fill(unsealedMasterKeyBytes, (byte) 0);
            unsealedMasterKeyBytes = null;
        }
        lastActivityAt = null;
    }

    private byte[] deriveKek(char[] passcode, byte[] salt) {
        ByteBuffer encoded = StandardCharsets.UTF_8.encode(CharBuffer.wrap(passcode));
        byte[] passBytes = new byte[encoded.remaining()];
        encoded.get(passBytes);
        try {
            Argon2Parameters.Builder builder =
                    new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                            .withIterations(3)
                            .withMemoryAsKB(65536)
                            .withParallelism(4)
                            .withSalt(salt);

            Argon2BytesGenerator gen = new Argon2BytesGenerator();
            gen.init(builder.build());

            byte[] result = new byte[32];
            gen.generateBytes(passBytes, result, 0, result.length);
            return result;
        } finally {
            Arrays.fill(passBytes, (byte) 0);
            if (encoded.hasArray()) {
                Arrays.fill(encoded.array(), (byte) 0);
            }
        }
    }

    public EncryptedRecord encrypt(byte[] plaintext) {
        if (plaintext == null || plaintext.length == 0) {
            vaultLock.lock();
            try {
                if (unsealedMasterKeyBytes == null) {
                    throw new IllegalStateException("Vault is sealed");
                }
                lastActivityAt = effectiveClock().instant();
                return new EncryptedRecord(new byte[0], new byte[0]);
            } finally {
                vaultLock.unlock();
            }
        }
        vaultLock.lock();
        try {
            if (unsealedMasterKeyBytes == null) {
                throw new IllegalStateException("Vault is sealed");
            }
            byte[] iv = new byte[GCM_IV_LENGTH];
            secureRandom.nextBytes(iv);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(
                    Cipher.ENCRYPT_MODE, new SecretKeySpec(unsealedMasterKeyBytes, "AES"), spec);

            byte[] ciphertext = cipher.doFinal(plaintext);
            lastActivityAt = effectiveClock().instant();
            return new EncryptedRecord(ciphertext, iv);
        } catch (IllegalStateException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("Encryption failed", e);
        } finally {
            vaultLock.unlock();
        }
    }

    public byte[] decrypt(byte[] ciphertext, byte[] iv) {
        vaultLock.lock();
        try {
            if (unsealedMasterKeyBytes == null) {
                throw new IllegalStateException("Vault is sealed");
            }
            if (ciphertext == null || ciphertext.length == 0) {
                lastActivityAt = effectiveClock().instant();
                return new byte[0];
            }
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(
                    Cipher.DECRYPT_MODE, new SecretKeySpec(unsealedMasterKeyBytes, "AES"), spec);

            byte[] plain = cipher.doFinal(ciphertext);
            lastActivityAt = effectiveClock().instant();
            return plain;
        } catch (IllegalStateException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("Decryption failed", e);
        } finally {
            vaultLock.unlock();
        }
    }

    public static class EncryptedRecord {
        public final byte[] ciphertext;
        public final byte[] iv;

        public EncryptedRecord(byte[] ciphertext, byte[] iv) {
            this.ciphertext = ciphertext;
            this.iv = iv;
        }
    }
}

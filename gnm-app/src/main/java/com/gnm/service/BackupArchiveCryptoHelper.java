package com.gnm.service;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.CipherOutputStream;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.jboss.logging.Logger;

/** Handles backup archive packaging, ZIP safety validation, AES-256-GCM crypto, and file ops. */
public class BackupArchiveCryptoHelper {

    public static final int DEFAULT_MAX_ZIP_ENTRIES = 10_000;

    private static final Logger LOG = Logger.getLogger(BackupArchiveCryptoHelper.class);
    private static final int SALT_LENGTH = 16;
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH = 128;

    private final SecureRandom secureRandom = new SecureRandom();

    public String sha256Hex(Path file) throws IOException, NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] bytes = Files.readAllBytes(file);
        return HexFormat.of().formatHex(digest.digest(bytes));
    }

    public void atomicMoveOrCopy(Path source, Path target) throws IOException {
        try {
            if (Files.exists(target)) {
                deleteDirectory(target);
            }
            Files.move(
                    source,
                    target,
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException atomicUnsupported) {
            copyDirectoryRecursively(source, target);
        }
    }

    public void copyDirectoryRecursively(Path src, Path dest) throws IOException {
        Files.createDirectories(dest);
        try (Stream<Path> stream = Files.walk(src)) {
            for (Path p : stream.toList()) {
                Path rel = src.relativize(p);
                Path target = dest.resolve(rel);
                if (Files.isDirectory(p)) {
                    Files.createDirectories(target);
                } else {
                    Files.copy(p, target, StandardCopyOption.REPLACE_EXISTING);
                }
            }
        }
    }

    public void deleteDirectory(Path path) {
        if (!Files.exists(path)) {
            return;
        }
        try {
            Files.walkFileTree(
                    path,
                    new SimpleFileVisitor<>() {
                        @Override
                        public FileVisitResult visitFile(Path file, BasicFileAttributes attrs)
                                throws IOException {
                            Files.delete(file);
                            return FileVisitResult.CONTINUE;
                        }

                        @Override
                        public FileVisitResult postVisitDirectory(Path dir, IOException exc)
                                throws IOException {
                            Files.delete(dir);
                            return FileVisitResult.CONTINUE;
                        }
                    });
        } catch (IOException e) {
            LOG.warn("Failed to cleanup temp directory: " + path, e);
        }
    }

    public void createZip(
            Path dumpFile,
            String dumpEntryName,
            Path manifestFile,
            String manifestEntryName,
            Path keysDir,
            String keysPrefix,
            Path zipFile)
            throws IOException {
        try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(zipFile.toFile()))) {
            addFileToZip(dumpFile, dumpEntryName, zos);
            addFileToZip(manifestFile, manifestEntryName, zos);
            if (keysDir != null && Files.exists(keysDir)) {
                List<Path> keyFiles;
                try (Stream<Path> stream = Files.walk(keysDir)) {
                    keyFiles = stream.filter(path -> !Files.isDirectory(path)).toList();
                }
                for (Path path : keyFiles) {
                    String rel = keysDir.relativize(path).toString().replace('\\', '/');
                    String zipEntryName = keysPrefix + "/" + rel;
                    addFileToZip(path, zipEntryName, zos);
                }
            }
        }
    }

    private void addFileToZip(Path file, String zipEntryName, ZipOutputStream zos)
            throws IOException {
        ZipEntry zipEntry = new ZipEntry(zipEntryName);
        zos.putNextEntry(zipEntry);
        Files.copy(file, zos);
        zos.closeEntry();
    }

    public void unzip(Path zipFile, Path destDir, long maxUncompressedBytes, int maxZipEntries)
            throws IOException {
        Path normalizedDest = destDir.toAbsolutePath().normalize();
        long totalUncompressed = 0L;
        int entryCount = 0;
        byte[] buffer = new byte[8192];
        try (ZipInputStream zis = new ZipInputStream(new FileInputStream(zipFile.toFile()))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                entryCount++;
                if (entryCount > maxZipEntries) {
                    throw new BackupService.BackupOperationException(
                            "ZIP_INVALID", "Backup archive exceeds maximum entry count");
                }
                Path resolvedPath = normalizedDest.resolve(entry.getName()).normalize();
                if (!resolvedPath.startsWith(normalizedDest)) {
                    throw new BackupService.BackupOperationException(
                            "ZIP_INVALID", "Zip slip vulnerability detected: " + entry.getName());
                }
                if (entry.isDirectory()) {
                    Files.createDirectories(resolvedPath);
                } else {
                    Files.createDirectories(resolvedPath.getParent());
                    try (OutputStream out = Files.newOutputStream(resolvedPath)) {
                        int read;
                        while ((read = zis.read(buffer)) != -1) {
                            totalUncompressed += read;
                            if (totalUncompressed > maxUncompressedBytes) {
                                throw new BackupService.BackupOperationException(
                                        "ZIP_INVALID",
                                        "Backup archive exceeds uncompressed size limit");
                            }
                            out.write(buffer, 0, read);
                        }
                    }
                }
            }
        }
    }

    public void encryptFile(Path inputFile, Path outputFile, char[] password)
            throws GeneralSecurityException, IOException {
        byte[] salt = new byte[SALT_LENGTH];
        secureRandom.nextBytes(salt);
        byte[] kekBytes = deriveKek(password, salt);
        try {
            SecretKey kek = new SecretKeySpec(kekBytes, "AES");
            byte[] iv = new byte[GCM_IV_LENGTH];
            secureRandom.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.ENCRYPT_MODE, kek, spec);
            try (OutputStream fos = new FileOutputStream(outputFile.toFile());
                    CipherOutputStream cos = new CipherOutputStream(fos, cipher)) {
                fos.write(salt);
                fos.write(iv);
                Files.copy(inputFile, cos);
            }
        } finally {
            Arrays.fill(kekBytes, (byte) 0);
        }
    }

    public void decryptFile(Path inputFile, Path outputFile, char[] password)
            throws GeneralSecurityException, IOException {
        byte[] kekBytes = null;
        try (InputStream fis = new FileInputStream(inputFile.toFile())) {
            byte[] salt = new byte[SALT_LENGTH];
            if (fis.readNBytes(salt, 0, SALT_LENGTH) != SALT_LENGTH) {
                throw new IllegalArgumentException("Invalid backup file: missing salt");
            }
            // Decryption must reuse the per-archive IV written by encryptFile, not generate one.
            byte[] iv = fis.readNBytes(GCM_IV_LENGTH);
            if (iv.length != GCM_IV_LENGTH) {
                throw new IllegalArgumentException("Invalid backup file: missing IV");
            }
            kekBytes = deriveKek(password, salt);
            SecretKey kek = new SecretKeySpec(kekBytes, "AES");
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.DECRYPT_MODE, kek, spec);
            try (CipherInputStream cis = new CipherInputStream(fis, cipher)) {
                Files.copy(cis, outputFile, StandardCopyOption.REPLACE_EXISTING);
            } catch (IOException e) {
                Files.deleteIfExists(outputFile);
                if (e.getCause() instanceof AEADBadTagException) {
                    throw new IllegalArgumentException("Incorrect backup password", e);
                }
                throw e;
            }
        } catch (GeneralSecurityException | IOException | RuntimeException e) {
            Files.deleteIfExists(outputFile);
            throw e;
        } finally {
            if (kekBytes != null) {
                Arrays.fill(kekBytes, (byte) 0);
            }
        }
    }

    private byte[] deriveKek(char[] passcodeChars, byte[] salt) {
        ByteBuffer encoded = StandardCharsets.UTF_8.encode(CharBuffer.wrap(passcodeChars));
        byte[] passBytes = new byte[encoded.remaining()];
        encoded.get(passBytes);
        if (encoded.hasArray()) {
            Arrays.fill(encoded.array(), (byte) 0);
        }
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
        }
    }
}

package com.gnm.service;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class BackupArchiveCryptoHelperTest {

    private final BackupArchiveCryptoHelper helper = new BackupArchiveCryptoHelper();

    @TempDir Path tempDir;

    @Test
    void encryptAndDecryptRoundTripPreservesBinaryPayload() throws Exception {
        Path plain = tempDir.resolve("payload.bin");
        Path encrypted = tempDir.resolve("payload.gnmbak");
        Path decrypted = tempDir.resolve("payload.dec");

        byte[] expected =
                "binary-backup-data-0123456789\u0000\u0001\u00ff"
                        .getBytes(StandardCharsets.ISO_8859_1);
        Files.write(plain, expected);

        helper.encryptFile(plain, encrypted, "StrongSecret!123".toCharArray());
        helper.decryptFile(encrypted, decrypted, "StrongSecret!123".toCharArray());

        assertArrayEquals(expected, Files.readAllBytes(decrypted));
    }

    @Test
    void decryptWithWrongPasswordThrowsAndDeletesOutput() throws Exception {
        Path plain = tempDir.resolve("plain.txt");
        Path encrypted = tempDir.resolve("enc.gnmbak");
        Path decrypted = tempDir.resolve("dec.txt");

        Files.writeString(plain, "sensitive backup dump content", StandardCharsets.UTF_8);
        helper.encryptFile(plain, encrypted, "CorrectPass!1".toCharArray());

        IllegalArgumentException ex =
                assertThrows(
                        IllegalArgumentException.class,
                        () ->
                                helper.decryptFile(
                                        encrypted, decrypted, "WrongPass!1".toCharArray()));
        assertTrue(ex.getMessage().contains("Incorrect backup password"));
        assertFalse(Files.exists(decrypted), "Partial output must be deleted on auth failure");
    }

    @Test
    void decryptTruncatedFilesThrowIllegalArgumentException() throws Exception {
        Path missingSalt = tempDir.resolve("short_salt.gnmbak");
        Path missingIv = tempDir.resolve("short_iv.gnmbak");
        Path out = tempDir.resolve("out.zip");

        Files.write(missingSalt, new byte[8]);
        Files.write(missingIv, new byte[20]);

        IllegalArgumentException saltEx =
                assertThrows(
                        IllegalArgumentException.class,
                        () -> helper.decryptFile(missingSalt, out, "Pass!1".toCharArray()));
        assertTrue(saltEx.getMessage().contains("missing salt"));

        IllegalArgumentException ivEx =
                assertThrows(
                        IllegalArgumentException.class,
                        () -> helper.decryptFile(missingIv, out, "Pass!1".toCharArray()));
        assertTrue(ivEx.getMessage().contains("missing IV"));
    }

    @Test
    void createZipAndUnzipRoundTripPreservesDumpManifestAndNestedKeys() throws Exception {
        Path dump = tempDir.resolve("database_dump.sql");
        Path manifest = tempDir.resolve("manifest.json");
        Path keysDir = tempDir.resolve("keys");
        Path nestedKeysDir = keysDir.resolve("sub");
        Files.createDirectories(nestedKeysDir);

        Files.writeString(dump, "SELECT 1;", StandardCharsets.UTF_8);
        Files.writeString(manifest, "{\"formatVersion\":2}", StandardCharsets.UTF_8);
        Files.writeString(keysDir.resolve(".vault_master"), "master-key", StandardCharsets.UTF_8);
        Files.writeString(nestedKeysDir.resolve("extra.pem"), "pem-data", StandardCharsets.UTF_8);

        Path zipFile = tempDir.resolve("backup.zip");
        helper.createZip(
                dump, "database_dump.sql", manifest, "manifest.json", keysDir, "keys", zipFile);

        Path extracted = tempDir.resolve("extracted");
        Files.createDirectories(extracted);
        helper.unzip(zipFile, extracted, 1024L * 1024L, 100);

        assertEquals("SELECT 1;", Files.readString(extracted.resolve("database_dump.sql")));
        assertEquals("{\"formatVersion\":2}", Files.readString(extracted.resolve("manifest.json")));
        assertEquals("master-key", Files.readString(extracted.resolve("keys/.vault_master")));
        assertEquals("pem-data", Files.readString(extracted.resolve("keys/sub/extra.pem")));
    }

    @Test
    void unzipRejectsZipSlipEntry() throws Exception {
        Path evilZip = tempDir.resolve("evil.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(evilZip))) {
            zos.putNextEntry(new ZipEntry("../evil.txt"));
            zos.write("bad".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }

        Path extracted = tempDir.resolve("out_slip");
        Files.createDirectories(extracted);
        BackupService.BackupOperationException ex =
                assertThrows(
                        BackupService.BackupOperationException.class,
                        () -> helper.unzip(evilZip, extracted, 1024L * 1024L, 100));
        assertEquals("ZIP_INVALID", ex.errorCode());
    }

    @Test
    void unzipRejectsSizeAndEntryCountLimits() throws Exception {
        Path oversizedZip = tempDir.resolve("big.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(oversizedZip))) {
            zos.putNextEntry(new ZipEntry("a.txt"));
            zos.write(new byte[64]);
            zos.closeEntry();
        }
        Path outSize = tempDir.resolve("out_size");
        Files.createDirectories(outSize);
        BackupService.BackupOperationException sizeEx =
                assertThrows(
                        BackupService.BackupOperationException.class,
                        () -> helper.unzip(oversizedZip, outSize, 16L, 100));
        assertEquals("ZIP_INVALID", sizeEx.errorCode());

        Path manyZip = tempDir.resolve("many.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(manyZip))) {
            for (int i = 0; i < 4; i++) {
                zos.putNextEntry(new ZipEntry("f" + i + ".txt"));
                zos.write("x".getBytes(StandardCharsets.UTF_8));
                zos.closeEntry();
            }
        }
        Path outEntries = tempDir.resolve("out_entries");
        Files.createDirectories(outEntries);
        BackupService.BackupOperationException countEx =
                assertThrows(
                        BackupService.BackupOperationException.class,
                        () -> helper.unzip(manyZip, outEntries, 1024L * 1024L, 2));
        assertEquals("ZIP_INVALID", countEx.errorCode());
    }

    @Test
    void sha256HexAndDirectoryHelpersWork() throws Exception {
        Path src = tempDir.resolve("src_dir");
        Files.createDirectories(src.resolve("nested"));
        Path f = src.resolve("nested/hello.txt");
        Files.writeString(f, "abc", StandardCharsets.UTF_8);

        assertEquals(
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                helper.sha256Hex(f));

        Path copied = tempDir.resolve("copied_dir");
        helper.copyDirectoryRecursively(src, copied);
        assertEquals("abc", Files.readString(copied.resolve("nested/hello.txt")));

        Path moved = tempDir.resolve("moved_dir");
        helper.atomicMoveOrCopy(copied, moved);
        assertEquals("abc", Files.readString(moved.resolve("nested/hello.txt")));

        helper.deleteDirectory(moved);
        assertFalse(Files.exists(moved));
    }
}

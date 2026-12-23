package com.gnm.resource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.gnm.resource.BackupResource.BackupDownloadRequest;
import com.gnm.service.BackupService;
import com.gnm.service.BackupService.BackupOperationException;
import jakarta.ws.rs.core.Response;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.jboss.resteasy.reactive.multipart.FileUpload;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class BackupResourceUnitTest {

    @TempDir Path tempDir;

    @Test
    void backupDownloadRequestImplementsContentEqualityAndRedactsToString() {
        BackupDownloadRequest a = new BackupDownloadRequest("secret123".toCharArray());
        BackupDownloadRequest b = new BackupDownloadRequest("secret123".toCharArray());
        BackupDownloadRequest c = new BackupDownloadRequest("other".toCharArray());

        assertEquals(a, a);
        assertEquals(a, b);
        assertEquals(a.hashCode(), b.hashCode());
        assertNotEquals(a, c);
        assertFalse(a.equals("not-a-record"));
        assertTrue(a.toString().contains("REDACTED"));
        assertFalse(a.toString().contains("secret123"));
    }

    @Test
    void downloadBackupHandlesSuccessAndErrorBranchesAndZerosPassword() throws Exception {
        BackupService svc = mock(BackupService.class);
        BackupResource res = new BackupResource(svc);

        assertEquals(400, res.downloadBackup(null).getStatus());
        assertEquals(
                400,
                res.downloadBackup(new BackupDownloadRequest("   ".toCharArray())).getStatus());

        Path archive = tempDir.resolve("out.gnmbak");
        Files.write(archive, "encrypted-bytes".getBytes(StandardCharsets.UTF_8));
        when(svc.createBackup(any(char[].class))).thenReturn(archive);

        char[] pw = "strongPass123!".toCharArray();
        Response ok = res.downloadBackup(new BackupDownloadRequest(pw));
        assertEquals(200, ok.getStatus());
        assertEquals('\0', pw[0]);
        assertFalse(Files.exists(archive));

        when(svc.createBackup(any(char[].class))).thenThrow(new IllegalArgumentException("bad"));
        assertEquals(
                400,
                res.downloadBackup(new BackupDownloadRequest("strongPass123!".toCharArray()))
                        .getStatus());

        when(svc.createBackup(any(char[].class)))
                .thenThrow(new BackupOperationException("BACKUP_TOOL_MISSING", "missing"));
        assertEquals(
                500,
                res.downloadBackup(new BackupDownloadRequest("strongPass123!".toCharArray()))
                        .getStatus());

        when(svc.createBackup(any(char[].class))).thenThrow(new RuntimeException("boom"));
        assertEquals(
                500,
                res.downloadBackup(new BackupDownloadRequest("strongPass123!".toCharArray()))
                        .getStatus());
    }

    @Test
    void restoreBackupValidatesUploadBoundsAndMapsDomainErrors() throws Exception {
        BackupService svc = mock(BackupService.class);
        BackupResource res = new BackupResource(svc);
        res.maxUploadBytes = 16L;

        assertEquals(400, res.restoreBackup(null, "pass").getStatus());

        FileUpload emptyUpload = mock(FileUpload.class);
        Path emptyFile = tempDir.resolve("empty.gnmbak");
        Files.write(emptyFile, new byte[0]);
        when(emptyUpload.uploadedFile()).thenReturn(emptyFile);

        assertEquals(400, res.restoreBackup(emptyUpload, "   ").getStatus());
        assertEquals(400, res.restoreBackup(emptyUpload, "validPass").getStatus());

        FileUpload largeUpload = mock(FileUpload.class);
        Path largeFile = tempDir.resolve("large.gnmbak");
        Files.write(largeFile, new byte[32]);
        when(largeUpload.uploadedFile()).thenReturn(largeFile);
        assertEquals(413, res.restoreBackup(largeUpload, "validPass").getStatus());

        FileUpload validUpload = mock(FileUpload.class);
        Path validFile = tempDir.resolve("valid.gnmbak");
        Files.write(validFile, new byte[] {1, 2, 3, 4});
        when(validUpload.uploadedFile()).thenReturn(validFile);

        assertEquals(202, res.restoreBackup(validUpload, "validPass").getStatus());

        doThrow(new IllegalArgumentException("wrong password"))
                .when(svc)
                .restoreBackup(any(Path.class), any(char[].class));
        assertEquals(400, res.restoreBackup(validUpload, "validPass").getStatus());

        doThrow(new BackupOperationException("SCHEMA_INCOMPATIBLE", "future schema"))
                .when(svc)
                .restoreBackup(any(Path.class), any(char[].class));
        assertEquals(400, res.restoreBackup(validUpload, "validPass").getStatus());

        doThrow(new BackupOperationException("PSQL_FAILED", "db error"))
                .when(svc)
                .restoreBackup(any(Path.class), any(char[].class));
        assertEquals(500, res.restoreBackup(validUpload, "validPass").getStatus());

        doThrow(new IOException("disk read error"))
                .when(svc)
                .restoreBackup(any(Path.class), any(char[].class));
        assertEquals(500, res.restoreBackup(validUpload, "validPass").getStatus());

        doThrow(new RuntimeException("unexpected"))
                .when(svc)
                .restoreBackup(any(Path.class), any(char[].class));
        assertEquals(500, res.restoreBackup(validUpload, "validPass").getStatus());
    }
}

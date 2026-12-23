package com.gnm.resource;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.gnm.auth.Permissions;
import com.gnm.service.BackupService;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.io.IOException;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Map;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;
import org.jboss.resteasy.reactive.RestForm;
import org.jboss.resteasy.reactive.multipart.FileUpload;

@Path("/api/backup")
@RolesAllowed(Permissions.ROLE_ADMIN)
public class BackupResource {

    private static final Logger LOG = Logger.getLogger(BackupResource.class);

    private final BackupService backupService;

    @ConfigProperty(name = "gnm.backup.max-upload-bytes", defaultValue = "268435456")
    long maxUploadBytes;

    @jakarta.inject.Inject com.gnm.audit.AuditService auditService;

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record BackupDownloadRequest(char[] password) {
        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof BackupDownloadRequest that)) {
                return false;
            }
            return Arrays.equals(this.password, that.password);
        }

        @Override
        public int hashCode() {
            return Arrays.hashCode(this.password);
        }

        @Override
        public String toString() {
            return "BackupDownloadRequest[password=REDACTED]";
        }
    }

    @POST
    @Path("/download")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_OCTET_STREAM)
    public Response downloadBackup(BackupDownloadRequest request) {
        char[] password = request != null ? request.password() : null;
        if (password == null || password.length == 0 || isBlank(password)) {
            if (password != null) {
                Arrays.fill(password, '\0');
            }
            return errorResponse(
                    Response.Status.BAD_REQUEST,
                    "BACKUP_PASSWORD_REQUIRED",
                    "Backup password is required");
        }

        try {
            java.nio.file.Path backupFile = backupService.createBackup(password);
            byte[] data = Files.readAllBytes(backupFile);
            Files.deleteIfExists(backupFile);

            return Response.ok(data)
                    .header(
                            "Content-Disposition",
                            "attachment; filename=\"gnm_backup_"
                                    + System.currentTimeMillis()
                                    + ".gnmbak\"")
                    .build();
        } catch (IllegalArgumentException e) {
            return errorResponse(
                    Response.Status.BAD_REQUEST,
                    "BACKUP_INVALID_REQUEST",
                    "Invalid backup request");
        } catch (BackupService.BackupOperationException e) {
            LOG.error("Backup creation failed: " + e.errorCode(), e);
            return errorResponse(
                    Response.Status.INTERNAL_SERVER_ERROR,
                    e.errorCode(),
                    "Failed to generate encrypted backup");
        } catch (Exception e) {
            LOG.error("Failed to generate backup", e);
            return errorResponse(
                    Response.Status.INTERNAL_SERVER_ERROR,
                    "BACKUP_FAILED",
                    "Failed to generate encrypted backup");
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    @POST
    @Path("/restore")
    @Consumes(MediaType.MULTIPART_FORM_DATA)
    @Produces(MediaType.APPLICATION_JSON)
    public Response restoreBackup(
            @RestForm("file") FileUpload file, @RestForm("password") String passwordStr) {
        if (file == null || file.uploadedFile() == null) {
            return errorResponse(
                    Response.Status.BAD_REQUEST, "BACKUP_FILE_REQUIRED", "Backup file is required");
        }
        char[] password = passwordStr != null ? passwordStr.toCharArray() : new char[0];
        if (password.length == 0 || isBlank(password)) {
            Arrays.fill(password, '\0');
            return errorResponse(
                    Response.Status.BAD_REQUEST,
                    "BACKUP_PASSWORD_REQUIRED",
                    "Backup password is required");
        }

        try {
            long size = Files.size(file.uploadedFile());
            if (size <= 0) {
                return errorResponse(
                        Response.Status.BAD_REQUEST,
                        "BACKUP_EMPTY_FILE",
                        "Backup file must not be empty");
            }
            if (size > maxUploadBytes) {
                return errorResponse(
                        Response.Status.REQUEST_ENTITY_TOO_LARGE,
                        "BACKUP_TOO_LARGE",
                        "Backup archive exceeds maximum allowed upload size");
            }

            backupService.restoreBackup(file.uploadedFile(), password);
            return Response.accepted(
                            Map.of(
                                    "message",
                                    "Restore validated and applied. Application restart has been scheduled."))
                    .build();
        } catch (IllegalArgumentException e) {
            return errorResponse(
                    Response.Status.BAD_REQUEST,
                    "BACKUP_INVALID",
                    "Invalid backup file or incorrect password");
        } catch (BackupService.BackupOperationException e) {
            LOG.error("Restore failed: " + e.errorCode(), e);
            Response.Status status =
                    "SCHEMA_INCOMPATIBLE".equals(e.errorCode())
                                    || "ZIP_INVALID".equals(e.errorCode())
                                    || "BACKUP_INVALID".equals(e.errorCode())
                            ? Response.Status.BAD_REQUEST
                            : Response.Status.INTERNAL_SERVER_ERROR;
            return errorResponse(status, e.errorCode(), "Restore operation failed");
        } catch (IOException e) {
            LOG.error("Failed reading uploaded backup file", e);
            return errorResponse(
                    Response.Status.INTERNAL_SERVER_ERROR,
                    "RESTORE_IO_ERROR",
                    "Failed to process uploaded backup file");
        } catch (Exception e) {
            LOG.error("Unexpected restore failure", e);
            return errorResponse(
                    Response.Status.INTERNAL_SERVER_ERROR,
                    "RESTORE_FAILED",
                    "Restore operation failed");
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private static boolean isBlank(char[] chars) {
        for (char c : chars) {
            if (!Character.isWhitespace(c)) {
                return false;
            }
        }
        return true;
    }

    private static Response errorResponse(
            Response.Status status, String errorCode, String message) {
        return Response.status(status)
                .type(MediaType.APPLICATION_JSON)
                .entity(Map.of("errorCode", errorCode, "message", message))
                .build();
    }

    @Inject
    public BackupResource(BackupService backupService) {
        this.backupService = backupService;
    }
}

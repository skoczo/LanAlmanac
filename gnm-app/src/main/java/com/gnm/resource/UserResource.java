package com.gnm.resource;

import com.gnm.audit.AuditService;
import com.gnm.auth.PasswordService;
import com.gnm.auth.Permissions;
import com.gnm.model.GnmUser;
import io.vertx.core.http.HttpServerRequest;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.util.List;
import java.util.UUID;

@Path("/api/users")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
@RolesAllowed(Permissions.ROLE_ADMIN)
public class UserResource {

    private static final String ERR_USER_NOT_FOUND = "{\"error\":\"User not found\"}";
    private static final String ERR_INVALID_ROLE =
            "{\"error\":\"Invalid role. Must be gnm-admin, gnm-operator, or gnm-viewer\"}";
    private static final String ERR_PASSWORD_MIN_LENGTH =
            "{\"error\":\"Password must be at least 8 characters\"}";
    private static final String ROLE_ADMIN = "gnm-admin";
    private static final String ROLE_OPERATOR = "gnm-operator";
    private static final String ROLE_VIEWER = "gnm-viewer";

    private final PasswordService passwordService;
    private final AuditService auditService;

    // --- DTOs ---

    public static class UserDto {
        public UUID id;
        public String username;
        public String displayName;
        public String role;
        public boolean mustChangePassword;
        public boolean enabled;
        public String createdAt;
        public String updatedAt;

        public static UserDto from(GnmUser user) {
            UserDto dto = new UserDto();
            dto.id = user.id;
            dto.username = user.username;
            dto.displayName = user.displayName;
            dto.role = user.role;
            dto.mustChangePassword = user.mustChangePassword;
            dto.enabled = user.enabled;
            dto.createdAt = user.createdAt != null ? user.createdAt.toString() : null;
            dto.updatedAt = user.updatedAt != null ? user.updatedAt.toString() : null;
            return dto;
        }
    }

    public static class CreateUserRequest {
        @NotBlank(message = "Username is required")
        @Size(max = 128, message = "Username must be at most 128 characters")
        public String username;

        @NotBlank(message = "Password is required")
        @Size(min = 8, max = 128, message = "Password must be between 8 and 128 characters")
        public String password;

        @Size(max = 128, message = "Display name must be at most 128 characters")
        public String displayName;

        public String role;
    }

    public static class UpdateUserRequest {
        @Size(max = 128, message = "Display name must be at most 128 characters")
        public String displayName;

        public String role;
        public Boolean enabled;
    }

    public static class ResetPasswordRequest {
        @NotBlank(message = "New password is required")
        @Size(min = 8, max = 128, message = "Password must be between 8 and 128 characters")
        public String newPassword;
    }

    // --- Endpoints ---

    @GET
    public List<UserDto> listUsers() {
        return GnmUser.<GnmUser>listAll().stream().map(UserDto::from).toList();
    }

    @POST
    @Transactional
    public Response createUser(
            @Valid CreateUserRequest request, @Context HttpServerRequest httpRequest) {
        if (request == null
                || request.username == null
                || request.username.isBlank()
                || request.password == null
                || request.password.isBlank()) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity("{\"error\":\"Username and password are required\"}")
                    .build();
        }

        if (request.password.length() < 8 || request.password.length() > 128) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(ERR_PASSWORD_MIN_LENGTH)
                    .build();
        }

        if (GnmUser.findByUsername(request.username) != null) {
            return Response.status(Response.Status.CONFLICT)
                    .entity("{\"error\":\"Username already exists\"}")
                    .build();
        }

        String role = request.role != null ? request.role : ROLE_VIEWER;
        if (!isValidRole(role)) {
            return Response.status(Response.Status.BAD_REQUEST).entity(ERR_INVALID_ROLE).build();
        }

        GnmUser user = new GnmUser();
        user.username = request.username.trim();
        user.passwordHash = passwordService.hashPassword(request.password);
        user.displayName = request.displayName;
        user.role = role;
        user.mustChangePassword = true;
        user.enabled = true;
        user.persist();

        auditService.recordSuccess(
                "USER_CREATE",
                "USER",
                user.id != null ? user.id.toString() : user.username,
                java.util.Map.of("username", user.username, "role", user.role),
                httpRequest);

        return Response.status(Response.Status.CREATED).entity(UserDto.from(user)).build();
    }

    @PUT
    @Path("/{id}")
    @Transactional
    public Response updateUser(
            @PathParam("id") UUID id,
            @Valid UpdateUserRequest request,
            @Context HttpServerRequest httpRequest) {
        GnmUser user = GnmUser.findById(id);
        if (user == null) {
            return Response.status(Response.Status.NOT_FOUND).entity(ERR_USER_NOT_FOUND).build();
        }

        if (request.displayName != null) {
            user.displayName = request.displayName;
        }

        if (request.role != null) {
            if (!isValidRole(request.role)) {
                return Response.status(Response.Status.BAD_REQUEST)
                        .entity(ERR_INVALID_ROLE)
                        .build();
            }
            if (!request.role.equals(user.role)) {
                user.role = request.role;
                user.tokenVersion++;
            }
        }

        if (request.enabled != null) {
            if (Boolean.FALSE.equals(request.enabled) && user.enabled) {
                user.tokenVersion++;
            }
            user.enabled = request.enabled;
        }

        user.persist();
        auditService.recordSuccess(
                "USER_UPDATE",
                "USER",
                user.id.toString(),
                java.util.Map.of(
                        "username", user.username,
                        "role", user.role,
                        "enabled", user.enabled),
                httpRequest);
        return Response.ok(UserDto.from(user)).build();
    }

    @DELETE
    @Path("/{id}")
    @Transactional
    public Response deleteUser(
            @PathParam("id") UUID id,
            @HeaderParam("Authorization") String authHeader,
            @Context HttpServerRequest httpRequest) {
        GnmUser user = GnmUser.findById(id);
        if (user == null) {
            return Response.status(Response.Status.NOT_FOUND).entity(ERR_USER_NOT_FOUND).build();
        }

        // Prevent deleting the last admin
        long adminCount = GnmUser.count("role", ROLE_ADMIN);
        if (ROLE_ADMIN.equals(user.role) && adminCount <= 1) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity("{\"error\":\"Cannot delete the last admin user\"}")
                    .build();
        }

        String deletedUsername = user.username;
        user.delete();
        auditService.recordSuccess(
                "USER_DELETE",
                "USER",
                id.toString(),
                java.util.Map.of("username", deletedUsername),
                httpRequest);
        return Response.noContent().build();
    }

    @PUT
    @Path("/{id}/reset-password")
    @Transactional
    public Response resetPassword(
            @PathParam("id") UUID id,
            @Valid ResetPasswordRequest request,
            @Context HttpServerRequest httpRequest) {
        GnmUser user = GnmUser.findById(id);
        if (user == null) {
            return Response.status(Response.Status.NOT_FOUND).entity(ERR_USER_NOT_FOUND).build();
        }

        if (request == null || request.newPassword == null || request.newPassword.isBlank()) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity("{\"error\":\"New password is required\"}")
                    .build();
        }

        if (request.newPassword.length() < 8 || request.newPassword.length() > 128) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(ERR_PASSWORD_MIN_LENGTH)
                    .build();
        }

        user.passwordHash = passwordService.hashPassword(request.newPassword);
        user.mustChangePassword = true;
        user.tokenVersion++;
        user.persist();

        auditService.recordSuccess(
                "USER_RESET_PASSWORD",
                "USER",
                user.id.toString(),
                java.util.Map.of("username", user.username, "tokenVersion", user.tokenVersion),
                httpRequest);

        return Response.ok(UserDto.from(user)).build();
    }

    private boolean isValidRole(String role) {
        return ROLE_ADMIN.equals(role) || ROLE_OPERATOR.equals(role) || ROLE_VIEWER.equals(role);
    }

    @Inject
    public UserResource(PasswordService passwordService, AuditService auditService) {
        this.passwordService = passwordService;
        this.auditService = auditService;
    }
}

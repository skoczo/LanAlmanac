package com.gnm.resource;

import com.gnm.audit.AuditService;
import com.gnm.auth.LoginThrottle;
import com.gnm.auth.PasswordService;
import com.gnm.model.GnmUser;
import com.gnm.validation.ProblemDetail;
import io.quarkus.security.Authenticated;
import io.quarkus.security.identity.SecurityIdentity;
import io.smallrye.jwt.build.Jwt;
import io.vertx.core.http.HttpServerRequest;
import jakarta.annotation.security.PermitAll;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.eclipse.microprofile.config.inject.ConfigProperty;

@Path("/api/auth")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
@Authenticated
public class LocalAuthResource {

    private static final String KEY_ERROR = "error";
    private static final String MSG_INVALID_CREDS = "Invalid username or password";
    private static final int MIN_PASSWORD_LEN = 8;
    private static final int MAX_PASSWORD_LEN = 128;

    private final PasswordService passwordService;
    private final LoginThrottle loginThrottle;
    private final SecurityIdentity securityIdentity;
    private final AuditService auditService;

    @ConfigProperty(name = "gnm.auth.token-ttl-hours", defaultValue = "24")
    long tokenTtlHours;

    @Inject
    public LocalAuthResource(
            PasswordService passwordService,
            LoginThrottle loginThrottle,
            SecurityIdentity securityIdentity,
            AuditService auditService) {
        this.passwordService = passwordService;
        this.loginThrottle = loginThrottle;
        this.securityIdentity = securityIdentity;
        this.auditService = auditService;
    }

    public static class LoginRequest {
        @NotBlank(message = "Username is required")
        @Size(max = 128, message = "Username must be at most 128 characters")
        public String username;

        @NotBlank(message = "Password is required")
        @Size(max = 128, message = "Password must be at most 128 characters")
        public String password;
    }

    public static class LoginResponse {
        public String token;
        public String username;
        public List<String> roles;
        public boolean mustChangePassword;

        public LoginResponse(
                String token, String username, List<String> roles, boolean mustChangePassword) {
            this.token = token;
            this.username = username;
            this.roles = roles;
            this.mustChangePassword = mustChangePassword;
        }
    }

    public static class ChangePasswordRequest {
        @NotBlank(message = "Current password is required")
        @Size(max = 128, message = "Current password must be at most 128 characters")
        public String currentPassword;

        @NotBlank(message = "New password is required")
        @Size(min = 8, max = 128, message = "New password must be between 8 and 128 characters")
        public String newPassword;
    }

    @POST
    @Path("/login")
    @PermitAll
    @Transactional
    public Response login(@Valid LoginRequest request, @Context HttpServerRequest httpRequest) {
        if (request == null || request.username == null || request.password == null) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .type(MediaType.valueOf(ProblemDetail.PROBLEM_MEDIA_TYPE))
                    .entity(
                            ProblemDetail.of(
                                    400, "Invalid Request", "Missing username or password"))
                    .build();
        }

        String clientIp = extractClientIp(httpRequest);
        if (loginThrottle.isLoginBlocked(request.username, clientIp)) {
            auditService.recordFailure(
                    request.username.trim(),
                    "LOGIN_BLOCKED",
                    "USER",
                    request.username.trim(),
                    "DENIED",
                    "RATE_LIMITED",
                    null,
                    httpRequest);
            return Response.status(429)
                    .entity(Map.of(KEY_ERROR, "Too many failed login attempts. Try again later."))
                    .build();
        }

        GnmUser user = GnmUser.findByUsername(request.username.trim());
        if (user == null || !user.enabled) {
            passwordService.verifyDummy(request.password);
            loginThrottle.recordLoginFailure(request.username, clientIp);
            auditService.recordFailure(
                    request.username.trim(),
                    "LOGIN_FAILURE",
                    "USER",
                    request.username.trim(),
                    "DENIED",
                    "INVALID_CREDENTIALS",
                    null,
                    httpRequest);
            return Response.status(Response.Status.UNAUTHORIZED)
                    .entity(Map.of(KEY_ERROR, MSG_INVALID_CREDS))
                    .build();
        }

        if (!passwordService.verifyPassword(request.password, user.passwordHash)) {
            loginThrottle.recordLoginFailure(request.username, clientIp);
            auditService.recordFailure(
                    user.username,
                    "LOGIN_FAILURE",
                    "USER",
                    user.id != null ? user.id.toString() : user.username,
                    "DENIED",
                    "INVALID_CREDENTIALS",
                    null,
                    httpRequest);
            return Response.status(Response.Status.UNAUTHORIZED)
                    .entity(Map.of(KEY_ERROR, MSG_INVALID_CREDS))
                    .build();
        }

        loginThrottle.recordLoginSuccess(request.username, clientIp);
        auditService.recordFromHttp(
                user.username,
                "LOGIN_SUCCESS",
                "USER",
                user.id != null ? user.id.toString() : user.username,
                "SUCCESS",
                null,
                Map.of("role", user.role != null ? user.role : ""),
                httpRequest);
        String token = mintToken(user);

        return Response.ok(
                        new LoginResponse(
                                token, user.username, List.of(user.role), user.mustChangePassword))
                .build();
    }

    @POST
    @Path("/change-password")
    @Transactional
    public Response changePassword(
            @Valid ChangePasswordRequest request, @Context HttpServerRequest httpRequest) {
        if (request == null || request.currentPassword == null || request.newPassword == null) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of(KEY_ERROR, "Missing current or new password"))
                    .build();
        }

        if (request.newPassword.length() < MIN_PASSWORD_LEN
                || request.newPassword.length() > MAX_PASSWORD_LEN) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of(KEY_ERROR, "New password must be between 8 and 128 characters"))
                    .build();
        }

        if (securityIdentity == null
                || securityIdentity.isAnonymous()
                || securityIdentity.getPrincipal() == null) {
            return Response.status(Response.Status.UNAUTHORIZED)
                    .entity(Map.of(KEY_ERROR, "Authentication required"))
                    .build();
        }

        String username = securityIdentity.getPrincipal().getName();
        GnmUser user = GnmUser.findByUsername(username);
        if (user == null || !user.enabled) {
            return Response.status(Response.Status.UNAUTHORIZED)
                    .entity(Map.of(KEY_ERROR, "User not found or disabled"))
                    .build();
        }

        if (!passwordService.verifyPassword(request.currentPassword, user.passwordHash)) {
            auditService.recordFailure(
                    username,
                    "PASSWORD_CHANGE",
                    "USER",
                    user.id != null ? user.id.toString() : username,
                    "DENIED",
                    "INVALID_CURRENT_PASSWORD",
                    null,
                    httpRequest);
            return Response.status(Response.Status.UNAUTHORIZED)
                    .entity(Map.of(KEY_ERROR, "Current password is incorrect"))
                    .build();
        }

        user.passwordHash = passwordService.hashPassword(request.newPassword);
        user.mustChangePassword = false;
        user.tokenVersion++;
        user.persist();

        auditService.recordSuccess(
                "PASSWORD_CHANGE",
                "USER",
                user.id != null ? user.id.toString() : username,
                Map.of("tokenVersion", user.tokenVersion),
                httpRequest);

        String newToken = mintToken(user);
        return Response.ok(new LoginResponse(newToken, user.username, List.of(user.role), false))
                .build();
    }

    private String mintToken(GnmUser user) {
        long ttlHours = tokenTtlHours > 0 ? tokenTtlHours : 24L;
        return Jwt.issuer("https://gnm.local")
                .audience("gnm-app")
                .subject(user.username)
                .upn(user.username)
                .claim("jti", UUID.randomUUID().toString())
                .claim("tokenVersion", user.tokenVersion)
                .groups(new HashSet<>(List.of(user.role)))
                .expiresIn(Duration.ofHours(ttlHours))
                .sign();
    }

    private static String extractClientIp(HttpServerRequest request) {
        if (request == null || request.remoteAddress() == null) {
            return "unknown";
        }
        return request.remoteAddress().hostAddress();
    }
}

package com.gnm.auth;

import com.gnm.model.GnmUser;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.security.identity.SecurityIdentity;
import jakarta.annotation.Priority;
import jakarta.inject.Inject;
import jakarta.json.JsonNumber;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;
import java.util.Map;
import org.eclipse.microprofile.jwt.JsonWebToken;

/**
 * Rejects local JWTs whose {@code tokenVersion} has been revoked (e.g. after password change, admin
 * reset, role change, or user disablement).
 */
@Provider
@Priority(Priorities.AUTHORIZATION - 10)
public class TokenVersionFilter implements ContainerRequestFilter {

    private static final String LOCAL_ISSUER = "https://gnm.local";

    private final SecurityIdentity securityIdentity;

    @Inject
    public TokenVersionFilter(SecurityIdentity securityIdentity) {
        this.securityIdentity = securityIdentity;
    }

    @Override
    public void filter(ContainerRequestContext requestContext) {
        if (securityIdentity == null || securityIdentity.isAnonymous()) {
            return;
        }
        if (!(securityIdentity.getPrincipal() instanceof JsonWebToken jwtPrincipal)) {
            return;
        }
        if (!LOCAL_ISSUER.equals(jwtPrincipal.getIssuer())) {
            return;
        }

        String username = jwtPrincipal.getName();
        Long expectedVersion = extractLongClaim(jwtPrincipal.getClaim("tokenVersion"));
        if (username == null || expectedVersion == null) {
            abortUnauthorized(requestContext);
            return;
        }

        Boolean valid =
                QuarkusTransaction.requiringNew()
                        .call(
                                () -> {
                                    GnmUser user = GnmUser.findByUsername(username);
                                    return user != null
                                            && user.enabled
                                            && user.tokenVersion == expectedVersion;
                                });

        if (!Boolean.TRUE.equals(valid)) {
            abortUnauthorized(requestContext);
        }
    }

    private static Long extractLongClaim(Object claim) {
        if (claim instanceof Number n) {
            return n.longValue();
        }
        if (claim instanceof JsonNumber jn) {
            return jn.longValue();
        }
        return null;
    }

    private static void abortUnauthorized(ContainerRequestContext requestContext) {
        requestContext.abortWith(
                Response.status(Response.Status.UNAUTHORIZED)
                        .entity(Map.of("error", "Session has been invalidated"))
                        .build());
    }
}

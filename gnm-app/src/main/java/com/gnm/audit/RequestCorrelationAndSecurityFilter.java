package com.gnm.audit;

import io.quarkus.security.identity.SecurityIdentity;
import jakarta.annotation.Priority;
import jakarta.inject.Inject;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.container.ContainerResponseFilter;
import jakarta.ws.rs.ext.Provider;
import java.util.UUID;
import java.util.regex.Pattern;
import org.jboss.logging.MDC;

/**
 * Propagates/generates validated {@code X-Request-ID} correlation headers into JBoss Logging MDC
 * and attaches defense-in-depth HTTP security headers (§10.4 / P1-6).
 */
@Provider
@Priority(Priorities.AUTHENTICATION + 10)
public class RequestCorrelationAndSecurityFilter
        implements ContainerRequestFilter, ContainerResponseFilter {

    public static final String HEADER_REQUEST_ID = "X-Request-ID";
    private static final Pattern SAFE_REQUEST_ID = Pattern.compile("^[a-zA-Z0-9._:-]{1,64}$");
    private static final String CSP_POLICY =
            "default-src 'self'; "
                    + "script-src 'self'; "
                    + "style-src 'self' 'unsafe-inline'; "
                    + "img-src 'self' data:; "
                    + "font-src 'self' data:; "
                    + "connect-src 'self' ws: wss: https:; "
                    + "frame-ancestors 'none'; "
                    + "object-src 'none'; "
                    + "base-uri 'self'";

    private static final String PROP_REQUEST_ID = "gnm.requestId";

    @Inject SecurityIdentity securityIdentity;

    @Override
    public void filter(ContainerRequestContext requestContext) {
        String incoming = requestContext.getHeaderString(HEADER_REQUEST_ID);
        String requestId =
                incoming != null && SAFE_REQUEST_ID.matcher(incoming.trim()).matches()
                        ? incoming.trim()
                        : UUID.randomUUID().toString();
        requestContext.setProperty(PROP_REQUEST_ID, requestId);

        MDC.put("requestId", requestId);
        if (securityIdentity != null
                && !securityIdentity.isAnonymous()
                && securityIdentity.getPrincipal() != null) {
            MDC.put("actor", securityIdentity.getPrincipal().getName());
        } else {
            MDC.put("actor", "anonymous");
        }
    }

    @Override
    public void filter(
            ContainerRequestContext requestContext, ContainerResponseContext responseContext) {
        try {
            Object reqId = requestContext.getProperty(PROP_REQUEST_ID);
            if (reqId instanceof String s && !s.isBlank()) {
                responseContext.getHeaders().putSingle(HEADER_REQUEST_ID, s);
            }
            responseContext.getHeaders().putSingle("Content-Security-Policy", CSP_POLICY);
            responseContext.getHeaders().putSingle("X-Content-Type-Options", "nosniff");
            responseContext.getHeaders().putSingle("Referrer-Policy", "no-referrer");
            responseContext.getHeaders().putSingle("X-Frame-Options", "DENY");
            responseContext
                    .getHeaders()
                    .putSingle("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
        } finally {
            MDC.remove("requestId");
            MDC.remove("actor");
        }
    }
}

package com.gnm.resource;

import com.gnm.analytics.NetworkHealthAnalyticsService;
import com.gnm.analytics.NetworkHealthDtos.NetworkHealthSummaryDto;
import com.gnm.auth.Permissions;
import io.quarkus.security.identity.SecurityIdentity;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.transaction.Transactional.TxType;
import jakarta.ws.rs.DefaultValue;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;

/** Exposes scope-filtered fleet uptime, flapping devices, and subsystem readiness (P2-11). */
@Path("/api/analytics")
@Produces(MediaType.APPLICATION_JSON)
@RolesAllowed({Permissions.ROLE_ADMIN, Permissions.ROLE_OPERATOR, Permissions.ROLE_VIEWER})
public class NetworkHealthResource {

    private final NetworkHealthAnalyticsService analyticsService;
    private final SecurityIdentity securityIdentity;

    @Inject
    public NetworkHealthResource(
            NetworkHealthAnalyticsService analyticsService, SecurityIdentity securityIdentity) {
        this.analyticsService = analyticsService;
        this.securityIdentity = securityIdentity;
    }

    @GET
    @Path("/health")
    @Transactional(TxType.SUPPORTS)
    public NetworkHealthSummaryDto getHealthSummary(
            @QueryParam("flapThreshold") @DefaultValue("6") int flapThreshold) {
        return analyticsService.getHealthSummary(securityIdentity, flapThreshold);
    }
}

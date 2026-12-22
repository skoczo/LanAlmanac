package com.gnm.resource;

import com.gnm.dto.TerminalSessionDto;
import com.gnm.service.TerminalSessionManager;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.util.List;
import java.util.UUID;

@Path("/api/devices/{deviceId}/terminal/sessions")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
@RolesAllowed({"gnm-admin", "gnm-operator"})
public class TerminalResource {

    private final TerminalSessionManager sessionManager;

    @Inject com.gnm.auth.AccessPolicy accessPolicy;
    @Inject io.quarkus.security.identity.SecurityIdentity securityIdentity;

    @Inject
    public TerminalResource(TerminalSessionManager sessionManager) {
        this.sessionManager = sessionManager;
    }

    @GET
    public List<TerminalSessionDto> listSessions(@PathParam("deviceId") UUID deviceId) {
        if (accessPolicy != null) {
            accessPolicy.requireCan(
                    securityIdentity, com.gnm.auth.Permissions.DEVICE_TERMINAL, deviceId);
        }
        return sessionManager.listSessions(deviceId);
    }

    @DELETE
    @Path("/{sessionId}")
    public Response terminateSession(
            @PathParam("deviceId") UUID deviceId, @PathParam("sessionId") String sessionId) {
        if (accessPolicy != null) {
            accessPolicy.requireCan(
                    securityIdentity, com.gnm.auth.Permissions.DEVICE_TERMINAL, deviceId);
        }
        boolean terminated = sessionManager.terminateSession(sessionId);
        if (terminated) {
            return Response.noContent().build();
        }
        return Response.status(Response.Status.NOT_FOUND).build();
    }
}

package com.gnm.resource;

import com.gnm.auth.Permissions;
import com.gnm.dto.ScanProgress;
import com.gnm.model.PhysicalDevice;
import com.gnm.service.scanner.BackgroundScannerService;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.util.List;
import java.util.UUID;

@Path("/api/scanner")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
@RolesAllowed({Permissions.ROLE_ADMIN, Permissions.ROLE_OPERATOR, Permissions.ROLE_VIEWER})
public class ScannerResource {

    private final BackgroundScannerService scannerService;

    @GET
    @Path("/progress")
    public ScanProgress getProgress() {
        return scannerService.getProgress();
    }

    @POST
    @Path("/scan/{deviceId}")
    @RolesAllowed({Permissions.ROLE_ADMIN, Permissions.ROLE_OPERATOR})
    @Transactional
    public Response scanDevice(@PathParam("deviceId") UUID deviceId) {
        PhysicalDevice device = PhysicalDevice.findById(deviceId);
        if (device == null) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }

        scannerService.enqueueDevice(deviceId);
        return Response.accepted().build();
    }

    @POST
    @Path("/scan-all")
    @RolesAllowed({Permissions.ROLE_ADMIN, Permissions.ROLE_OPERATOR})
    @Transactional
    public Response scanAllPending() {
        List<PhysicalDevice> devices =
                PhysicalDevice.find("portScanState = 'PENDING' and status = 'ONLINE'").list();
        for (PhysicalDevice device : devices) {
            scannerService.enqueueDevice(device.id);
        }
        return Response.accepted().entity(devices.size() + " devices queued for scanning").build();
    }

    @Inject
    public ScannerResource(BackgroundScannerService scannerService) {
        this.scannerService = scannerService;
    }
}

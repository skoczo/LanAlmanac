package com.gnm.resource;

import com.gnm.auth.Permissions;
import com.gnm.discovery.NetworkSightingQueue;
import com.gnm.dto.DeviceDtos.DeviceStatusHistoryDto;
import com.gnm.dto.DeviceDtos.FingerprintCorrelationEventDto;
import com.gnm.dto.DeviceDtos.NetworkLinkDto;
import com.gnm.dto.DeviceDtos.NetworkServiceDto;
import com.gnm.dto.DeviceDtos.OutOfScopePurgeRequest;
import com.gnm.dto.DeviceDtos.PhysicalDeviceDto;
import com.gnm.dto.DeviceDtos.PurgeResultDto;
import com.gnm.dto.DeviceDtos.ServiceUpsertRequest;
import com.gnm.fingerprint.FingerprintEngine;
import com.gnm.model.Credential;
import com.gnm.model.DeviceStatusHistory;
import com.gnm.model.FingerprintCorrelationEvent;
import com.gnm.model.NetworkIdentity;
import com.gnm.model.NetworkLink;
import com.gnm.model.NetworkService;
import com.gnm.model.NetworkSighting;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import com.gnm.model.enums.DiscoveryProtocol;
import com.gnm.model.enums.ManagementState;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.jboss.logging.Logger;

@Path("/api/devices")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
@RolesAllowed({Permissions.ROLE_ADMIN, Permissions.ROLE_OPERATOR, Permissions.ROLE_VIEWER})
public class DeviceResource {

    private static final Logger LOG = Logger.getLogger(DeviceResource.class);

    private final NetworkSightingQueue sightingQueue;

    private final FingerprintEngine fingerprintEngine;

    @Inject com.gnm.fingerprint.DeviceLivenessManager livenessManager;

    @Inject com.gnm.service.SubnetFilter subnetFilter;

    @Inject com.gnm.discovery.IcmpSweeper icmpSweeper;

    @Inject java.time.Clock clock;

    @org.eclipse.microprofile.config.inject.ConfigProperty(
            name = "gnm.discovery.assume-manual-reachable",
            defaultValue = "false")
    boolean assumeManualReachable;

    @org.eclipse.microprofile.config.inject.ConfigProperty(
            name = "gnm.discovery.enforce-subnet-on-manual",
            defaultValue = "true")
    boolean enforceSubnetOnManual;

    @Inject com.gnm.audit.AuditService auditService;
    @Inject com.gnm.auth.AccessPolicy accessPolicy;
    @Inject io.quarkus.security.identity.SecurityIdentity securityIdentity;

    private void requireDevicePermission(UUID deviceId, String permission) {
        if (accessPolicy != null) {
            accessPolicy.requireCan(securityIdentity, permission, deviceId);
        }
    }

    private void requireUnrestrictedScope(String permission) {
        if (accessPolicy != null
                && accessPolicy.visibleDeviceIds(securityIdentity, permission).isPresent()) {
            throw new io.quarkus.security.ForbiddenException(
                    "Unrestricted ALL scope required for " + permission);
        }
    }

    public record DiscoverDeviceRequest(
            @jakarta.validation.constraints.NotBlank(message = "IP address is required")
                    @jakarta.validation.constraints.Size(max = 64)
                    String ipAddress) {}

    @GET
    @Path("/out-of-scope")
    @RolesAllowed(Permissions.ROLE_ADMIN)
    @Transactional
    public List<PhysicalDeviceDto> getOutOfScopeDevices() {
        List<PhysicalDevice> devices =
                PhysicalDevice.list(
                        "select distinct d from PhysicalDevice d "
                                + "left join fetch d.identities "
                                + "left join fetch d.fingerprints "
                                + "left join fetch d.services "
                                + "order by d.displayName");
        return devices.stream()
                .filter(this::isDeviceOutOfScope)
                .peek(this::initializeLazyCollections)
                .map(PhysicalDeviceDto::fromEntity)
                .toList();
    }

    @POST
    @Path("/out-of-scope/purge")
    @RolesAllowed(Permissions.ROLE_ADMIN)
    @Transactional
    public Response purgeOutOfScopeDevices(OutOfScopePurgeRequest request) {
        if (request == null
                || !request.confirm()
                || request.deviceIds() == null
                || request.deviceIds().isEmpty()) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(
                            Map.of(
                                    "error",
                                    "Explicit confirm=true and non-empty deviceIds are required"))
                    .build();
        }
        int deleted = 0;
        for (UUID deviceId : request.deviceIds()) {
            PhysicalDevice device = PhysicalDevice.findById(deviceId);
            if (isDeviceOutOfScope(device)) {
                device.delete();
                deleted++;
            }
        }
        return Response.ok(new PurgeResultDto(deleted)).build();
    }

    private boolean isDeviceOutOfScope(PhysicalDevice device) {
        return device != null
                && device.identities != null
                && !device.identities.isEmpty()
                && device.identities.stream()
                        .noneMatch(
                                id ->
                                        id.ipAddress != null
                                                && subnetFilter.isIpInSubnet(id.ipAddress));
    }

    @GET
    @Transactional(Transactional.TxType.SUPPORTS)
    public Response getAllDevices(
            @QueryParam("page") Integer page, @QueryParam("size") Integer size) {
        int safePage = page != null ? Math.max(0, page) : 0;
        int safeSize = size != null ? Math.clamp(size, 1, 200) : 200;

        var visible =
                accessPolicy.visibleDeviceIds(
                        securityIdentity, com.gnm.auth.Permissions.DEVICE_VIEW);
        io.quarkus.hibernate.orm.panache.PanacheQuery<PhysicalDevice> query;
        if (visible.isEmpty()) {
            query = PhysicalDevice.find("from PhysicalDevice d order by d.displayName");
        } else {
            java.util.Set<UUID> allowedIds = visible.get();
            if (allowedIds.isEmpty()) {
                return Response.ok(List.of())
                        .header("X-Total-Count", 0)
                        .header("X-Page", safePage)
                        .header("X-Page-Size", safeSize)
                        .build();
            }
            query =
                    PhysicalDevice.find(
                            "from PhysicalDevice d where d.id in ?1 order by d.displayName",
                            allowedIds);
        }
        long total = query.count();
        List<PhysicalDevice> devices =
                query.page(io.quarkus.panache.common.Page.of(safePage, safeSize)).list();

        for (PhysicalDevice d : devices) {
            initializeLazyCollections(d);
        }

        List<PhysicalDeviceDto> dtos = devices.stream().map(PhysicalDeviceDto::fromEntity).toList();
        return Response.ok(dtos)
                .header("X-Total-Count", total)
                .header("X-Page", safePage)
                .header("X-Page-Size", safeSize)
                .build();
    }

    @GET
    @Path("/{id}")
    @Transactional
    public Response getDeviceById(@PathParam("id") UUID id) {
        accessPolicy.requireCan(securityIdentity, com.gnm.auth.Permissions.DEVICE_VIEW, id);
        PhysicalDevice device = PhysicalDevice.findById(id);
        if (device == null) {
            return Response.status(Response.Status.NOT_FOUND).entity("Device not found").build();
        }
        // Force load lazy collections within transaction
        initializeLazyCollections(device);

        return Response.ok(PhysicalDeviceDto.fromEntity(device)).build();
    }

    private void initializeLazyCollections(PhysicalDevice device) {
        if (device != null) {
            if (device.identities != null) org.hibernate.Hibernate.initialize(device.identities);
            if (device.fingerprints != null)
                org.hibernate.Hibernate.initialize(device.fingerprints);
            if (device.credentials != null) org.hibernate.Hibernate.initialize(device.credentials);
            if (device.services != null) org.hibernate.Hibernate.initialize(device.services);
            if (device.labels != null) org.hibernate.Hibernate.initialize(device.labels);
        }
    }

    /**
     * Test/admin endpoint: directly triggers updateProbeCounters with a provided set of live IPs.
     * Devices whose current IP is NOT in liveIps will have their consecutiveMissedProbes
     * incremented. This allows E2E tests to verify offline detection without waiting for the ICMP
     * scheduler cycle.
     *
     * <p>Body: JSON array of IP address strings that responded in the probe cycle. Example: []
     * means all online devices are considered to have missed the cycle.
     */
    @POST
    @Path("/probe-update")
    @RolesAllowed({Permissions.ROLE_ADMIN, Permissions.ROLE_OPERATOR})
    public Response triggerProbeUpdate(java.util.List<String> liveIpList) {
        livenessManager.clearCache();
        if (liveIpList != null) {
            for (String ip : liveIpList) {
                livenessManager.recordActivity(ip);
            }
        }
        livenessManager.evaluatePresence();
        return Response.accepted(Map.of("message", "Smart presence evaluated")).build();
    }

    @GET
    @Path("/{id}/services")
    @Transactional
    public List<NetworkServiceDto> getDeviceServices(@PathParam("id") UUID id) {
        accessPolicy.requireCan(securityIdentity, com.gnm.auth.Permissions.DEVICE_VIEW, id);
        return NetworkService.<NetworkService>list("physicalDevice.id", id).stream()
                .map(NetworkServiceDto::fromEntity)
                .toList();
    }

    @POST
    @Path("/{id}/services")
    @RolesAllowed({Permissions.ROLE_ADMIN, Permissions.ROLE_OPERATOR})
    @Transactional
    public Response addService(@PathParam("id") UUID id, ServiceUpsertRequest payload) {
        accessPolicy.requireCan(securityIdentity, com.gnm.auth.Permissions.DEVICE_EDIT, id);
        if (payload == null
                || payload.serviceType() == null
                || payload.serviceType().isBlank()
                || payload.port() == null) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", "serviceType and port are required"))
                    .build();
        }
        PhysicalDevice device = PhysicalDevice.findById(id);
        if (device == null) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }

        NetworkService service = new NetworkService();
        service.label = payload.label();
        service.serviceType = payload.serviceType();
        service.protocol = payload.protocol();
        service.port = payload.port();
        service.manageable = payload.manageable();
        service.sshHostKey = null;
        service.sshHostKeyTrusted = false;

        UUID credId = payload.resolvedCredentialId();
        if (credId != null) {
            Credential cred = Credential.findById(credId);
            if (cred != null && cred.physicalDevice.id.equals(id)) {
                service.credential = cred;
            }
        }

        service.physicalDevice = device;
        service.firstSeen = Instant.now();
        service.lastSeen = Instant.now();
        service.persist();
        return Response.ok(NetworkServiceDto.fromEntity(service)).build();
    }

    @PUT
    @Path("/{id}/services/{serviceId}")
    @RolesAllowed({Permissions.ROLE_ADMIN, Permissions.ROLE_OPERATOR})
    @Transactional
    public Response updateService(
            @PathParam("id") UUID id,
            @PathParam("serviceId") UUID serviceId,
            ServiceUpsertRequest payload) {
        requireDevicePermission(id, Permissions.DEVICE_EDIT);
        if (payload == null) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", "Request body is required"))
                    .build();
        }
        NetworkService service = NetworkService.findById(serviceId);
        if (service == null || !service.physicalDevice.id.equals(id)) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }

        if (payload.label() != null) service.label = payload.label();
        if (payload.serviceType() != null) service.serviceType = payload.serviceType();
        if (payload.protocol() != null) service.protocol = payload.protocol();
        if (payload.port() != null) service.port = payload.port();
        if (payload.manageable() != null) service.manageable = payload.manageable();

        UUID credId = payload.resolvedCredentialId();
        if (credId != null) {
            Credential cred = Credential.findById(credId);
            if (cred != null && cred.physicalDevice.id.equals(id)) {
                service.credential = cred;
            }
        } else {
            service.credential = null;
        }

        service.lastSeen = Instant.now();
        service.persist();
        return Response.ok(NetworkServiceDto.fromEntity(service)).build();
    }

    @DELETE
    @Path("/services/{serviceId}")
    @RolesAllowed({Permissions.ROLE_ADMIN, Permissions.ROLE_OPERATOR})
    @Transactional
    public Response deleteService(@PathParam("serviceId") UUID serviceId) {
        NetworkService service = NetworkService.findById(serviceId);
        if (service != null) {
            if (service.physicalDevice != null) {
                requireDevicePermission(service.physicalDevice.id, Permissions.DEVICE_EDIT);
            }
            service.delete();
        }
        return Response.noContent().build();
    }

    @DELETE
    @Path("/{id}")
    @RolesAllowed(Permissions.ROLE_ADMIN)
    @Transactional
    public Response deleteDevice(
            @PathParam("id") UUID id,
            @jakarta.ws.rs.core.Context io.vertx.core.http.HttpServerRequest httpRequest) {
        PhysicalDevice device = PhysicalDevice.findById(id);
        if (device != null) {
            String name = device.displayName;
            device.delete();
            auditService.recordSuccess(
                    "DEVICE_DELETE",
                    "DEVICE",
                    id.toString(),
                    Map.of("displayName", name != null ? name : ""),
                    httpRequest);
            return Response.noContent().build();
        }
        return Response.status(Response.Status.NOT_FOUND).build();
    }

    @PUT
    @Path("/{id}")
    @RolesAllowed({Permissions.ROLE_ADMIN, Permissions.ROLE_OPERATOR})
    @Transactional
    public Response updateDeviceDetails(
            @PathParam("id") UUID id,
            Map<String, String> payload,
            @jakarta.ws.rs.core.Context io.vertx.core.http.HttpServerRequest httpRequest) {
        requireDevicePermission(id, Permissions.DEVICE_EDIT);
        PhysicalDevice device = PhysicalDevice.findById(id);
        if (device == null) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }

        if (payload.containsKey("displayName")) device.displayName = payload.get("displayName");
        if (payload.containsKey("deviceType")) {
            try {
                device.deviceType =
                        com.gnm.model.enums.DeviceType.valueOf(
                                payload.get("deviceType").toUpperCase());
            } catch (IllegalArgumentException e) {
                LOG.debug("Invalid deviceType provided in payload, keeping existing type");
            }
        }
        if (payload.containsKey("manufacturer")) device.manufacturer = payload.get("manufacturer");
        if (payload.containsKey("model")) device.model = payload.get("model");
        if (payload.containsKey("locationNote")) device.locationNote = payload.get("locationNote");
        if (payload.containsKey("osFamily")) device.osFamily = payload.get("osFamily");
        if (payload.containsKey("osVersion")) device.osVersion = payload.get("osVersion");

        device.persist();
        initializeLazyCollections(device);
        auditService.recordSuccess(
                "DEVICE_UPDATE",
                "DEVICE",
                id.toString(),
                Map.of("displayName", device.displayName != null ? device.displayName : ""),
                httpRequest);
        return Response.ok(PhysicalDeviceDto.fromEntity(device)).build();
    }

    @PUT
    @Path("/{id}/state")
    @RolesAllowed({Permissions.ROLE_ADMIN, Permissions.ROLE_OPERATOR})
    @Transactional
    public Response updateDeviceState(
            @PathParam("id") UUID id,
            Map<String, String> payload,
            @jakarta.ws.rs.core.Context io.vertx.core.http.HttpServerRequest httpRequest) {
        requireDevicePermission(id, Permissions.DEVICE_EDIT);
        PhysicalDevice device = PhysicalDevice.findById(id);
        if (device == null) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }

        String stateStr = payload.get("managementState");
        if (stateStr != null) {
            try {
                device.managementState = ManagementState.valueOf(stateStr.toUpperCase());
                device.persist();
                initializeLazyCollections(device);
                auditService.recordSuccess(
                        "DEVICE_STATE_CHANGE",
                        "DEVICE",
                        id.toString(),
                        Map.of("managementState", device.managementState.name()),
                        httpRequest);
                return Response.ok(PhysicalDeviceDto.fromEntity(device)).build();
            } catch (IllegalArgumentException e) {
                return Response.status(Response.Status.BAD_REQUEST)
                        .entity("Invalid ManagementState")
                        .build();
            }
        }
        return Response.status(Response.Status.BAD_REQUEST).build();
    }

    @PUT
    @Path("/{id}/services/{serviceId}/trust-ssh-key")
    @RolesAllowed({Permissions.ROLE_ADMIN, Permissions.ROLE_OPERATOR})
    @Transactional
    public Response trustSshKey(
            @PathParam("id") UUID id,
            @PathParam("serviceId") UUID serviceId,
            @jakarta.ws.rs.core.Context io.vertx.core.http.HttpServerRequest httpRequest) {
        requireDevicePermission(id, Permissions.DEVICE_EDIT);
        NetworkService service = NetworkService.findById(serviceId);
        if (service == null || !service.physicalDevice.id.equals(id)) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }
        if (service.sshHostKey != null && !service.sshHostKey.isEmpty()) {
            service.sshHostKeyTrusted = true;
            service.persist();

            auditService.recordSuccess(
                    "SSH_HOST_KEY_TRUST",
                    "DEVICE",
                    id.toString(),
                    Map.of("serviceId", serviceId.toString()),
                    httpRequest);
            // Reload the device to return it
            PhysicalDevice device = PhysicalDevice.findById(id);
            initializeLazyCollections(device);
            return Response.ok(PhysicalDeviceDto.fromEntity(device)).build();
        }
        return Response.status(Response.Status.BAD_REQUEST).entity("No SSH key to trust").build();
    }

    @PUT
    @Path("/{id}/labels")
    @RolesAllowed({Permissions.ROLE_ADMIN, Permissions.ROLE_OPERATOR})
    @Transactional
    public Response updateDeviceLabels(@PathParam("id") UUID id, List<String> labels) {
        requireDevicePermission(id, Permissions.DEVICE_EDIT);
        PhysicalDevice device = PhysicalDevice.findById(id);
        if (device == null) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }
        device.labels.clear();
        if (labels != null) {
            device.labels.addAll(labels);
        }
        device.persist();
        initializeLazyCollections(device);
        return Response.ok(PhysicalDeviceDto.fromEntity(device)).build();
    }

    @POST
    @Path("/discover")
    @RolesAllowed({Permissions.ROLE_ADMIN, Permissions.ROLE_OPERATOR})
    @SuppressWarnings("java:S4036")
    public Response discoverDevice(
            @jakarta.validation.Valid DiscoverDeviceRequest request,
            @jakarta.ws.rs.core.Context io.vertx.core.http.HttpServerRequest httpRequest) {
        requireUnrestrictedScope(Permissions.DEVICE_EDIT);
        String rawIp = request != null ? request.ipAddress() : null;
        String ip =
                enforceSubnetOnManual
                        ? com.gnm.validation.NetworkValidators.requireIpInSubnet(
                                rawIp, subnetFilter)
                        : com.gnm.validation.NetworkValidators.requireValidIp(rawIp);

        auditService.recordSuccess(
                "DEVICE_DISCOVER", "DEVICE", ip, Map.of("ipAddress", ip), httpRequest);

        // Run reachability check in virtual thread to avoid blocking the REST worker
        Thread.startVirtualThread(
                () -> {
                    try {
                        boolean reachable =
                                assumeManualReachable || icmpSweeper.checkTargetReachable(ip);

                        if (reachable) {
                            NetworkSighting sighting = new NetworkSighting();
                            sighting.ipAddress = ip;
                            sighting.macAddress =
                                    "00:00:00:00:00:00"; // Will be updated by fingerprinting
                            sighting.source = "MANUAL_DISCOVERY";
                            sighting.observedAt = clock != null ? clock.instant() : Instant.now();
                            sighting.rawMetadata = "{}";
                            sightingQueue.offer(sighting);
                        }
                    } catch (Exception e) {
                        LOG.debugf(
                                "Manual discovery check for IP %s failed: %s", ip, e.getMessage());
                    }
                });

        return Response.accepted()
                .entity(Map.of("message", "Discovery initiated for " + ip))
                .build();
    }

    @POST
    @Path("/manual")
    @RolesAllowed({Permissions.ROLE_ADMIN, Permissions.ROLE_OPERATOR})
    @Transactional
    public Response addDeviceManually(Map<String, String> payload) {
        requireUnrestrictedScope(Permissions.DEVICE_EDIT);
        String ip = payload.get("ipAddress");
        String name = payload.get("displayName");

        if (ip == null || name == null || ip.isBlank() || name.isBlank()) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity("IP address and display name are required")
                    .build();
        }

        PhysicalDevice device = new PhysicalDevice();
        device.displayName = name;

        String typeStr = payload.get("deviceType");
        if (typeStr != null && !typeStr.isBlank()) {
            try {
                device.deviceType = DeviceType.valueOf(typeStr.toUpperCase());
            } catch (Exception e) {
                device.deviceType = DeviceType.UNKNOWN;
            }
        } else {
            device.deviceType = DeviceType.UNKNOWN;
        }

        device.locationNote = payload.get("locationNote");
        device.managementState = ManagementState.MANAGED;
        device.status = DeviceStatus.OFFLINE; // Initial state
        device.firstSeen = Instant.now();
        device.lastSeen = Instant.now();
        device.persist();

        NetworkIdentity identity = new NetworkIdentity();
        identity.physicalDevice = device;
        identity.ipAddress = ip;
        identity.macAddress = payload.getOrDefault("macAddress", "00:00:00:00:00:00");
        identity.firstSeen = Instant.now();
        identity.lastSeen = Instant.now();
        identity.current = true;
        identity.persist();

        return Response.status(Response.Status.CREATED)
                .entity(PhysicalDeviceDto.fromEntity(device))
                .build();
    }

    @GET
    @Path("/{id}/correlation-history")
    @Transactional
    public List<FingerprintCorrelationEventDto> getCorrelationHistory(
            @PathParam("id") UUID id, @QueryParam("limit") @DefaultValue("50") int limit) {
        requireDevicePermission(id, Permissions.DEVICE_VIEW);
        int maxLimit = Math.min(Math.max(limit, 1), 100);
        return FingerprintCorrelationEvent.<FingerprintCorrelationEvent>find(
                        "physicalDevice.id = ?1 order by timestamp desc", id)
                .page(0, maxLimit)
                .list()
                .stream()
                .map(FingerprintCorrelationEventDto::fromEntity)
                .toList();
    }

    @GET
    @Path("/{id}/status-history")
    @Transactional
    public List<DeviceStatusHistoryDto> getDeviceStatusHistory(
            @PathParam("id") UUID id, @QueryParam("limit") @DefaultValue("50") int limit) {
        requireDevicePermission(id, Permissions.DEVICE_VIEW);
        int maxLimit = Math.min(Math.max(limit, 1), 100);
        return DeviceStatusHistory.<DeviceStatusHistory>find(
                        "physicalDevice.id = ?1 order by timestamp desc", id)
                .page(0, maxLimit)
                .list()
                .stream()
                .map(DeviceStatusHistoryDto::fromEntity)
                .toList();
    }

    @GET
    @Path("/{id}/links")
    @Transactional
    public List<NetworkLinkDto> getDeviceLinks(@PathParam("id") UUID id) {
        requireDevicePermission(id, Permissions.DEVICE_VIEW);
        List<NetworkLink> links =
                NetworkLink.find("sourceDevice.id = ?1 or targetDevice.id = ?1", id).list();
        return links.stream().map(NetworkLinkDto::fromEntity).toList();
    }

    public static class NetworkLinkRequest {
        public UUID targetDeviceId;
        public String sourceInterface;
        public String targetInterface;
    }

    @POST
    @Path("/{id}/links")
    @RolesAllowed({Permissions.ROLE_ADMIN, Permissions.ROLE_OPERATOR})
    @Transactional
    public Response addDeviceLink(@PathParam("id") UUID id, NetworkLinkRequest payload) {
        requireDevicePermission(id, Permissions.DEVICE_EDIT);
        PhysicalDevice source = PhysicalDevice.findById(id);
        if (source == null) return Response.status(Response.Status.NOT_FOUND).build();

        if (payload.targetDeviceId == null) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity("Target device ID required")
                    .build();
        }
        requireDevicePermission(payload.targetDeviceId, Permissions.DEVICE_EDIT);

        PhysicalDevice target = PhysicalDevice.findById(payload.targetDeviceId);
        if (target == null)
            return Response.status(Response.Status.NOT_FOUND)
                    .entity("Target device not found")
                    .build();

        long existingCount =
                NetworkLink.count(
                        "(sourceDevice.id = ?1 and targetDevice.id = ?2) or (sourceDevice.id = ?2 and targetDevice.id = ?1)",
                        id,
                        payload.targetDeviceId);
        if (existingCount > 0) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity("Connection already exists between these devices")
                    .build();
        }

        NetworkLink link = new NetworkLink();
        link.sourceDevice = source;
        link.targetDevice = target;
        link.sourceInterface = payload.sourceInterface != null ? payload.sourceInterface : "N/A";
        link.targetInterface = payload.targetInterface != null ? payload.targetInterface : "N/A";
        link.discoveryProtocol = DiscoveryProtocol.MANUAL;
        link.lastVerified = Instant.now();
        link.persist();

        return Response.ok(NetworkLinkDto.fromEntity(link)).build();
    }

    @DELETE
    @Path("/links/{linkId}")
    @RolesAllowed({Permissions.ROLE_ADMIN, Permissions.ROLE_OPERATOR})
    @Transactional
    public Response deleteDeviceLink(@PathParam("linkId") UUID linkId) {
        NetworkLink link = NetworkLink.findById(linkId);
        if (link != null) {
            if (link.sourceDevice != null) {
                requireDevicePermission(link.sourceDevice.id, Permissions.DEVICE_EDIT);
            }
            link.delete();
        }
        return Response.noContent().build();
    }

    @Inject
    public DeviceResource(NetworkSightingQueue sightingQueue, FingerprintEngine fingerprintEngine) {
        this.sightingQueue = sightingQueue;
        this.fingerprintEngine = fingerprintEngine;
    }
}

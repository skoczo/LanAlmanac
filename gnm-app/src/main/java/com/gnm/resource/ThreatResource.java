package com.gnm.resource;

import com.gnm.audit.AuditService;
import com.gnm.discovery.IcmpSweeper;
import com.gnm.discovery.NetworkSightingQueue;
import com.gnm.dto.ThreatEventDto;
import com.gnm.fingerprint.MacVendorLookup;
import com.gnm.model.FingerprintVector;
import com.gnm.model.NetworkIdentity;
import com.gnm.model.NetworkService;
import com.gnm.model.NetworkSighting;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.ThreatEvent;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import com.gnm.service.SubnetFilter;
import io.quarkus.hibernate.orm.panache.PanacheQuery;
import io.quarkus.panache.common.Page;
import io.vertx.core.http.HttpServerRequest;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Path("/api/threats")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
@RolesAllowed({"gnm-admin", "gnm-operator", "gnm-viewer"})
public class ThreatResource {

    private static final String QUERY_MAC_ADDRESS = "macAddress = ?1";
    private static final String MARKER_FROM = "from ";
    private static final String UNKNOWN_HOST = "Unknown";
    private static final int MAX_PAGE_SIZE = 500;

    @Inject AuditService auditService;
    @Inject com.gnm.auth.AccessPolicy accessPolicy;
    @Inject io.quarkus.security.identity.SecurityIdentity securityIdentity;
    @Inject IcmpSweeper icmpSweeper;
    @Inject NetworkSightingQueue sightingQueue;
    @Inject SubnetFilter subnetFilter;

    public record ThreatCountsDto(long unresolved, long resolved, long total) {}

    public record ThreatProbeResultDto(
            boolean reachable,
            boolean queued,
            String ipAddress,
            Instant probedAt,
            String message) {}

    @GET
    @Transactional(Transactional.TxType.SUPPORTS)
    public Response getThreats(
            @QueryParam("resolved") Boolean resolved,
            @QueryParam("page") Integer page,
            @QueryParam("size") Integer size) {
        var visible =
                accessPolicy.visibleDeviceIds(
                        securityIdentity, com.gnm.auth.Permissions.DEVICE_VIEW);

        PanacheQuery<ThreatEvent> query;
        if (visible.isEmpty()) {
            if (resolved != null) {
                query = ThreatEvent.find("resolved = ?1 ORDER BY detectedAt DESC", resolved);
            } else {
                query = ThreatEvent.find("ORDER BY resolved ASC, detectedAt DESC");
            }
        } else {
            java.util.Set<UUID> allowed = visible.get();
            if (allowed.isEmpty()) {
                return Response.ok(List.of()).header("X-Total-Count", 0).build();
            }
            if (resolved != null) {
                query =
                        ThreatEvent.find(
                                "physicalDeviceId in ?1 and resolved = ?2 ORDER BY detectedAt DESC",
                                allowed,
                                resolved);
            } else {
                query =
                        ThreatEvent.find(
                                "physicalDeviceId in ?1 ORDER BY resolved ASC, detectedAt DESC",
                                allowed);
            }
        }

        long total = query.count();
        List<ThreatEvent> threats;
        if (page != null || size != null) {
            int safePage = page != null ? Math.max(0, page) : 0;
            int safeSize = size != null ? Math.clamp(size, 1, MAX_PAGE_SIZE) : 50;
            threats = query.page(Page.of(safePage, safeSize)).list();
            return Response.ok(threats.stream().map(ThreatEventDto::fromEntity).toList())
                    .header("X-Total-Count", total)
                    .header("X-Page", safePage)
                    .header("X-Page-Size", safeSize)
                    .build();
        }

        // Unpaginated fallback (kept for backward compatibility, capped at MAX_PAGE_SIZE when
        // resolved=true or unfiltered with large histories to prevent multi-MB responses).
        if (total > MAX_PAGE_SIZE) {
            threats = query.page(Page.of(0, MAX_PAGE_SIZE)).list();
        } else {
            threats = query.list();
        }
        return Response.ok(threats.stream().map(ThreatEventDto::fromEntity).toList())
                .header("X-Total-Count", total)
                .build();
    }

    @GET
    @Path("/counts")
    @Transactional(Transactional.TxType.SUPPORTS)
    public ThreatCountsDto getThreatCounts() {
        var visible =
                accessPolicy.visibleDeviceIds(
                        securityIdentity, com.gnm.auth.Permissions.DEVICE_VIEW);
        long unresolved;
        long resolved;
        if (visible.isEmpty()) {
            unresolved = ThreatEvent.count("resolved = false");
            resolved = ThreatEvent.count("resolved = true");
        } else {
            java.util.Set<UUID> allowed = visible.get();
            if (allowed.isEmpty()) {
                return new ThreatCountsDto(0, 0, 0);
            }
            unresolved = ThreatEvent.count("physicalDeviceId in ?1 and resolved = false", allowed);
            resolved = ThreatEvent.count("physicalDeviceId in ?1 and resolved = true", allowed);
        }
        return new ThreatCountsDto(unresolved, resolved, unresolved + resolved);
    }

    @POST
    @Path("/{id}/probe")
    @RolesAllowed({"gnm-admin", "gnm-operator"})
    public Response probeThreatDevice(
            @PathParam("id") UUID id, @Context HttpServerRequest httpRequest) {
        ThreatEvent threat =
                io.quarkus.narayana.jta.QuarkusTransaction.requiringNew()
                        .call(
                                () -> {
                                    ThreatEvent found = ThreatEvent.findById(id);
                                    if (found != null) {
                                        requireThreatResolveAccess(found);
                                    }
                                    return found;
                                });
        if (threat == null) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }

        String ip = threat.ipAddress;
        Instant now = Instant.now();
        if (ip == null || ip.isBlank()) {
            return Response.ok(
                            new ThreatProbeResultDto(
                                    false, false, null, now, "No IP address recorded on alert"))
                    .build();
        }
        if (subnetFilter != null && !subnetFilter.isIpInSubnet(ip)) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(
                            new ThreatProbeResultDto(
                                    false,
                                    false,
                                    ip,
                                    now,
                                    "Target IP is outside configured LAN subnet"))
                    .build();
        }

        boolean reachable = icmpSweeper != null && icmpSweeper.checkTargetReachable(ip);
        boolean queued = false;
        if (reachable && sightingQueue != null) {
            NetworkSighting sighting = new NetworkSighting();
            sighting.ipAddress = ip;
            sighting.macAddress =
                    (threat.macAddress != null && !threat.macAddress.isBlank())
                            ? threat.macAddress
                            : "00:00:00:00:00:00";
            sighting.source = "MANUAL_ALERT_PROBE";
            sighting.observedAt = now;
            queued = sightingQueue.offer(sighting);
        }

        auditService.recordSuccess(
                "THREAT_PROBE",
                "THREAT",
                id.toString(),
                Map.of("ip", ip, "reachable", reachable, "queued", queued),
                httpRequest);

        String message =
                reachable
                        ? "Host is reachable now — active fingerprint probe queued."
                        : "Host did not respond to probe (currently offline or lease expired).";
        return Response.ok(new ThreatProbeResultDto(reachable, queued, ip, now, message)).build();
    }

    @PUT
    @Path("/devices/{deviceId}/resolve")
    @RolesAllowed({"gnm-admin", "gnm-operator"})
    @Transactional
    public Map<String, Object> resolveDeviceThreats(
            @PathParam("deviceId") UUID deviceId, @Context HttpServerRequest httpRequest) {
        accessPolicy.requireCan(
                securityIdentity, com.gnm.auth.Permissions.THREAT_RESOLVE, deviceId);
        int updated =
                ThreatEvent.update(
                        "resolved = true where physicalDeviceId = ?1 and resolved = false",
                        deviceId);
        auditService.recordSuccess(
                "THREAT_RESOLVE_DEVICE",
                "DEVICE",
                deviceId != null ? deviceId.toString() : null,
                Map.of("resolvedCount", updated),
                httpRequest);
        return Map.of("resolvedCount", updated);
    }

    private void requireThreatResolveAccess(ThreatEvent threat) {
        if (threat == null || accessPolicy == null) {
            return;
        }
        if (threat.physicalDeviceId != null) {
            accessPolicy.requireCan(
                    securityIdentity,
                    com.gnm.auth.Permissions.THREAT_RESOLVE,
                    threat.physicalDeviceId);
        } else if (accessPolicy
                .visibleDeviceIds(securityIdentity, com.gnm.auth.Permissions.THREAT_RESOLVE)
                .isPresent()) {
            throw new io.quarkus.security.ForbiddenException(
                    "Unrestricted ALL scope required to manage unattached threats");
        }
    }

    @PUT
    @Path("/resolve-all")
    @RolesAllowed({"gnm-admin", "gnm-operator"})
    @Transactional
    public Map<String, Object> resolveAllThreats(@Context HttpServerRequest httpRequest) {
        var visible =
                accessPolicy.visibleDeviceIds(
                        securityIdentity, com.gnm.auth.Permissions.THREAT_RESOLVE);
        int updated;
        if (visible.isEmpty()) {
            updated = ThreatEvent.update("resolved = true where resolved = false");
        } else if (visible.get().isEmpty()) {
            updated = 0;
        } else {
            updated =
                    ThreatEvent.update(
                            "resolved = true where physicalDeviceId in ?1 and resolved = false",
                            visible.get());
        }
        auditService.recordSuccess(
                "THREAT_RESOLVE_ALL",
                "THREAT",
                "all",
                Map.of("resolvedCount", updated),
                httpRequest);
        return Map.of("resolvedCount", updated);
    }

    @PUT
    @Path("/{id}/resolve")
    @RolesAllowed({"gnm-admin", "gnm-operator"})
    @Transactional
    public ThreatEventDto resolveThreat(
            @PathParam("id") UUID id, @Context HttpServerRequest httpRequest) {
        ThreatEvent threat = ThreatEvent.findById(id);
        requireThreatResolveAccess(threat);
        if (threat != null) {
            threat.resolved = true;
            threat.persist();
            auditService.recordSuccess(
                    "THREAT_RESOLVE",
                    "THREAT",
                    id.toString(),
                    Map.of("resolved", true),
                    httpRequest);
        }
        return ThreatEventDto.fromEntity(threat);
    }

    @PUT
    @Path("/{id}/unresolve")
    @RolesAllowed({"gnm-admin", "gnm-operator"})
    @Transactional
    public ThreatEventDto unresolveThreat(
            @PathParam("id") UUID id, @Context HttpServerRequest httpRequest) {
        ThreatEvent threat = ThreatEvent.findById(id);
        requireThreatResolveAccess(threat);
        if (threat != null) {
            threat.resolved = false;
            threat.persist();
            auditService.recordSuccess(
                    "THREAT_UNRESOLVE",
                    "THREAT",
                    id.toString(),
                    Map.of("resolved", false),
                    httpRequest);
        }
        return ThreatEventDto.fromEntity(threat);
    }

    @PUT
    @Path("/{id}/note")
    @RolesAllowed({"gnm-admin", "gnm-operator"})
    @Transactional
    public ThreatEventDto updateNote(
            @PathParam("id") UUID id,
            Map<String, String> payload,
            @Context HttpServerRequest httpRequest) {
        ThreatEvent threat = ThreatEvent.findById(id);
        requireThreatResolveAccess(threat);
        if (threat != null && payload != null && payload.containsKey("notes")) {
            threat.notes = payload.get("notes");
            threat.persist();
            auditService.recordSuccess("THREAT_NOTE", "THREAT", id.toString(), null, httpRequest);
        }
        return ThreatEventDto.fromEntity(threat);
    }

    @PUT
    @Path("/{id}/accept-ssh-key")
    @RolesAllowed({"gnm-admin", "gnm-operator"})
    @Transactional
    public ThreatEventDto acceptSshKey(@PathParam("id") UUID id) {
        ThreatEvent threat = ThreatEvent.findById(id);
        requireThreatResolveAccess(threat);
        if (threat != null && !threat.resolved) {
            String desc = threat.description;
            String keyMarker = "Key: ";
            if (desc != null && desc.contains(keyMarker)) {
                String newKey =
                        desc.substring(desc.lastIndexOf(keyMarker) + keyMarker.length()).trim();
                if (threat.physicalDeviceId != null) {
                    // Find the primary fingerprint vector (version 1)
                    FingerprintVector fp =
                            FingerprintVector.find(
                                            "physicalDevice.id = ?1 and version = 1",
                                            threat.physicalDeviceId)
                                    .firstResult();
                    if (fp != null) {
                        if (fp.sshHostKeys == null) {
                            fp.sshHostKeys = new java.util.ArrayList<>();
                        }
                        if (!fp.sshHostKeys.contains(newKey)) {
                            fp.sshHostKeys.add(newKey);
                            fp.persist();
                        }
                    }
                    // Also update any NetworkService for this device that provides SSH
                    List<NetworkService> services =
                            NetworkService.list(
                                    "physicalDevice.id = ?1 and serviceType = 'SSH'",
                                    threat.physicalDeviceId);
                    for (NetworkService s : services) {
                        s.sshHostKey = newKey;
                        s.sshHostKeyTrusted = true;
                        s.persist();
                    }
                }
            }
            threat.resolved = true;
            threat.persist();
        }
        return ThreatEventDto.fromEntity(threat);
    }

    @POST
    @Path("/{id}/approve-device")
    @RolesAllowed({"gnm-admin", "gnm-operator"})
    @Transactional
    public ThreatEventDto approveDevice(@PathParam("id") UUID id, Map<String, String> payload) {
        ThreatEvent threat = ThreatEvent.findById(id);
        if (threat != null) {
            PhysicalDevice targetDevice = null;

            if (threat.physicalDeviceId != null) {
                targetDevice = PhysicalDevice.findById(threat.physicalDeviceId);
            }

            if (targetDevice == null && threat.macAddress != null && !threat.macAddress.isEmpty()) {
                NetworkIdentity existingId =
                        NetworkIdentity.find(QUERY_MAC_ADDRESS, threat.macAddress).firstResult();
                if (existingId != null) {
                    targetDevice = existingId.physicalDevice;
                }
            }

            String customName = payload != null ? payload.get("displayName") : null;

            if (targetDevice != null) {
                accessPolicy.requireCan(
                        securityIdentity, com.gnm.auth.Permissions.THREAT_RESOLVE, targetDevice.id);
                if (customName != null && !customName.trim().isEmpty()) {
                    targetDevice.displayName = customName.trim();
                    targetDevice.persist();
                }
            } else {
                if (accessPolicy
                        .visibleDeviceIds(securityIdentity, com.gnm.auth.Permissions.THREAT_RESOLVE)
                        .isPresent()) {
                    throw new io.quarkus.security.ForbiddenException(
                            "Unrestricted ALL scope required to approve unattached devices");
                }
                PhysicalDevice newDevice = new PhysicalDevice();
                newDevice.deviceType = DeviceType.UNKNOWN;
                newDevice.firstSeen =
                        threat.firstSeenAt != null
                                ? threat.firstSeenAt
                                : (threat.detectedAt != null ? threat.detectedAt : Instant.now());
                newDevice.lastSeen = threat.detectedAt != null ? threat.detectedAt : Instant.now();
                newDevice.status = DeviceStatus.ONLINE;
                newDevice.confidenceScore = 1.0;
                String vendor =
                        threat.macVendor != null
                                ? threat.macVendor
                                : MacVendorLookup.lookupVendor(threat.macAddress).orElse(null);
                if (vendor != null && !vendor.isBlank()) {
                    newDevice.manufacturer = vendor;
                }

                if (customName != null && !customName.trim().isEmpty()) {
                    newDevice.displayName = customName.trim();
                } else {
                    newDevice.displayName =
                            "Approved Device: "
                                    + (threat.ipAddress != null ? threat.ipAddress : UNKNOWN_HOST);
                }

                String desc = threat.description;
                if (desc != null && desc.contains(MARKER_FROM)) {
                    String hostname =
                            desc.substring(desc.indexOf(MARKER_FROM) + MARKER_FROM.length()).trim();
                    if (!hostname.equalsIgnoreCase(UNKNOWN_HOST)
                            && (customName == null || customName.trim().isEmpty())) {
                        newDevice.displayName = hostname;
                    }
                }
                newDevice.persistAndFlush();

                NetworkIdentity newId = new NetworkIdentity();
                newId.physicalDevice = newDevice;
                newId.ipAddress = threat.ipAddress;
                newId.macAddress = threat.macAddress;
                newId.firstSeen = newDevice.firstSeen;
                newId.lastSeen = newDevice.lastSeen;
                newId.current = true;

                if (desc != null && desc.contains(MARKER_FROM)) {
                    String hostname =
                            desc.substring(desc.indexOf(MARKER_FROM) + MARKER_FROM.length()).trim();
                    if (!hostname.equalsIgnoreCase(UNKNOWN_HOST)) {
                        newId.hostname = hostname;
                    }
                }

                newId.persistAndFlush();
                targetDevice = newDevice;
            }

            if (targetDevice != null) {
                threat.physicalDeviceId = targetDevice.id;
                threat.resolved = true;
                threat.persist();

                // Link and resolve all other threats matching this MAC address
                if (threat.macAddress != null && !threat.macAddress.isEmpty()) {
                    List<ThreatEvent> matching =
                            ThreatEvent.list(QUERY_MAC_ADDRESS, threat.macAddress);
                    for (ThreatEvent t : matching) {
                        t.physicalDeviceId = targetDevice.id;
                        t.resolved = true;
                        t.persist();
                    }
                }
            }
        }
        return ThreatEventDto.fromEntity(threat);
    }
}

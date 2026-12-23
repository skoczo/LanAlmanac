package com.gnm.resource;

import com.gnm.audit.AuditService;
import com.gnm.dto.ThreatEventDto;
import com.gnm.model.FingerprintVector;
import com.gnm.model.NetworkIdentity;
import com.gnm.model.NetworkService;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.ThreatEvent;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import io.vertx.core.http.HttpServerRequest;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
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

    @Inject AuditService auditService;
    @Inject com.gnm.auth.AccessPolicy accessPolicy;
    @Inject io.quarkus.security.identity.SecurityIdentity securityIdentity;

    @GET
    @Transactional(Transactional.TxType.SUPPORTS)
    public List<ThreatEventDto> getThreats() {
        var visible =
                accessPolicy.visibleDeviceIds(
                        securityIdentity, com.gnm.auth.Permissions.DEVICE_VIEW);
        List<ThreatEvent> threats;
        if (visible.isEmpty()) {
            threats = ThreatEvent.list("ORDER BY resolved ASC, detectedAt DESC");
        } else {
            java.util.Set<UUID> allowed = visible.get();
            if (allowed.isEmpty()) {
                return List.of();
            }
            threats =
                    ThreatEvent.list(
                            "physicalDeviceId in ?1 ORDER BY resolved ASC, detectedAt DESC",
                            allowed);
        }
        threats.sort(
                (t1, t2) -> {
                    int resComp = Boolean.compare(t1.resolved, t2.resolved);
                    if (resComp != 0) return resComp;
                    if (t1.detectedAt == null || t2.detectedAt == null) return 0;
                    return t2.detectedAt.compareTo(t1.detectedAt);
                });
        return threats.stream().map(ThreatEventDto::fromEntity).toList();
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
                newDevice.firstSeen = threat.detectedAt != null ? threat.detectedAt : Instant.now();
                newDevice.lastSeen = newDevice.firstSeen;
                newDevice.status = DeviceStatus.ONLINE;
                newDevice.confidenceScore = 1.0;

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

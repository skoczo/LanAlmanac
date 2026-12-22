package com.gnm.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.gnm.model.Credential;
import com.gnm.model.DeviceStatusHistory;
import com.gnm.model.FingerprintCorrelationEvent;
import com.gnm.model.FingerprintVector;
import com.gnm.model.NetworkIdentity;
import com.gnm.model.NetworkLink;
import com.gnm.model.NetworkService;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.CredentialCategory;
import com.gnm.model.enums.CredentialType;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import com.gnm.model.enums.DiscoveryProtocol;
import com.gnm.model.enums.ManagementState;
import com.gnm.model.enums.PortScanState;
import com.gnm.pkgmgmt.profile.OsProfile;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

public final class DeviceDtos {

    private DeviceDtos() {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record CredentialRef(UUID id) {}

    /**
     * Input DTO for creating/updating a {@link NetworkService}. Intentionally excludes {@code
     * sshHostKey} and {@code sshHostKeyTrusted} to prevent TOFU bypass via mass assignment.
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ServiceUpsertRequest(
            String label,
            String serviceType,
            String protocol,
            Integer port,
            Boolean manageable,
            UUID credentialId,
            CredentialRef credential) {

        public UUID resolvedCredentialId() {
            if (credentialId != null) {
                return credentialId;
            }
            return credential != null ? credential.id() : null;
        }
    }

    public record CredentialSummaryDto(
            UUID id,
            String label,
            CredentialType credentialType,
            String username,
            Integer port,
            List<String> categories,
            Instant createdAt,
            Instant updatedAt) {

        public static CredentialSummaryDto fromEntity(Credential c) {
            if (c == null) {
                return null;
            }
            List<String> cats =
                    c.categories == null
                            ? List.of()
                            : c.categories.stream().map(CredentialCategory::name).sorted().toList();
            return new CredentialSummaryDto(
                    c.id,
                    c.label,
                    c.credentialType,
                    c.username,
                    c.port,
                    cats,
                    c.createdAt,
                    c.updatedAt);
        }
    }

    public record NetworkServiceDto(
            UUID id,
            String label,
            String serviceType,
            String protocol,
            Integer port,
            Boolean manageable,
            Boolean discovered,
            Instant firstSeen,
            Instant lastSeen,
            String sshHostKey,
            Boolean sshHostKeyTrusted,
            CredentialSummaryDto credential) {

        public static NetworkServiceDto fromEntity(NetworkService s) {
            if (s == null) {
                return null;
            }
            return new NetworkServiceDto(
                    s.id,
                    s.label,
                    s.serviceType,
                    s.protocol,
                    s.port,
                    s.manageable,
                    s.discovered,
                    s.firstSeen,
                    s.lastSeen,
                    s.sshHostKey,
                    s.sshHostKeyTrusted,
                    CredentialSummaryDto.fromEntity(s.credential));
        }
    }

    public record NetworkIdentityDto(
            UUID id,
            String ipAddress,
            String macAddress,
            String hostname,
            String dhcpLeaseId,
            Instant firstSeen,
            Instant lastSeen,
            Boolean current) {

        public static NetworkIdentityDto fromEntity(NetworkIdentity id) {
            if (id == null) {
                return null;
            }
            return new NetworkIdentityDto(
                    id.id,
                    id.ipAddress,
                    id.macAddress,
                    id.hostname,
                    id.dhcpLeaseId,
                    id.firstSeen,
                    id.lastSeen,
                    id.current);
        }
    }

    public record FingerprintVectorDto(
            UUID id,
            Integer version,
            String dhcpOption55,
            String dhcpOption60,
            String tcpFingerprint,
            List<String> mdnsServices,
            String ssdpUsn,
            String httpServerHeader,
            List<String> sshHostKeys,
            String tlsJa4,
            String tlsCertSubject,
            List<Integer> openPorts,
            String macOui,
            Instant capturedAt,
            String hostname) {

        public static FingerprintVectorDto fromEntity(FingerprintVector f) {
            if (f == null) {
                return null;
            }
            return new FingerprintVectorDto(
                    f.id,
                    f.version,
                    f.dhcpOption55,
                    f.dhcpOption60,
                    f.tcpFingerprint,
                    f.mdnsServices == null ? List.of() : List.copyOf(f.mdnsServices),
                    f.ssdpUsn,
                    f.httpServerHeader,
                    f.sshHostKeys == null ? List.of() : List.copyOf(f.sshHostKeys),
                    f.tlsJa4,
                    f.tlsCertSubject,
                    f.openPorts == null ? List.of() : List.copyOf(f.openPorts),
                    f.macOui,
                    f.capturedAt,
                    f.hostname);
        }
    }

    public record OsProfileSummaryDto(UUID id, String slug, String displayName) {
        public static OsProfileSummaryDto fromEntity(OsProfile p) {
            if (p == null) {
                return null;
            }
            return new OsProfileSummaryDto(p.id, p.slug, p.displayName);
        }
    }

    public record PhysicalDeviceDto(
            UUID id,
            String displayName,
            DeviceType deviceType,
            String osFamily,
            String osVersion,
            String manufacturer,
            String model,
            String locationNote,
            Double confidenceScore,
            Boolean manuallyVerified,
            Instant firstSeen,
            Instant lastSeen,
            DeviceStatus status,
            ManagementState managementState,
            PortScanState portScanState,
            int consecutiveMissedProbes,
            Set<String> labels,
            List<NetworkIdentityDto> identities,
            List<FingerprintVectorDto> fingerprints,
            List<CredentialSummaryDto> credentials,
            List<NetworkServiceDto> services,
            OsProfileSummaryDto osProfile,
            boolean osProfilePinned,
            Map<String, String> osFacts,
            Instant osDetectedAt,
            Instant updatesLastCheckedAt,
            boolean rebootRequired) {

        public static PhysicalDeviceDto fromEntity(PhysicalDevice d) {
            if (d == null) {
                return null;
            }
            return new PhysicalDeviceDto(
                    d.id,
                    d.displayName,
                    d.deviceType,
                    d.osFamily,
                    d.osVersion,
                    d.manufacturer,
                    d.model,
                    d.locationNote,
                    d.confidenceScore,
                    d.manuallyVerified,
                    d.firstSeen,
                    d.lastSeen,
                    d.status,
                    d.managementState,
                    d.portScanState,
                    d.consecutiveMissedProbes,
                    d.labels == null ? Set.of() : Set.copyOf(d.labels),
                    d.identities == null
                            ? List.of()
                            : d.identities.stream().map(NetworkIdentityDto::fromEntity).toList(),
                    d.fingerprints == null
                            ? List.of()
                            : d.fingerprints.stream()
                                    .map(FingerprintVectorDto::fromEntity)
                                    .toList(),
                    d.credentials == null
                            ? List.of()
                            : d.credentials.stream().map(CredentialSummaryDto::fromEntity).toList(),
                    d.services == null
                            ? List.of()
                            : d.services.stream().map(NetworkServiceDto::fromEntity).toList(),
                    OsProfileSummaryDto.fromEntity(d.osProfile),
                    d.osProfilePinned,
                    d.osFacts == null ? null : Map.copyOf(d.osFacts),
                    d.osDetectedAt,
                    d.updatesLastCheckedAt,
                    d.rebootRequired);
        }
    }

    public record DeviceSummaryDto(
            UUID id,
            String displayName,
            DeviceType deviceType,
            DeviceStatus status,
            ManagementState managementState) {

        public static DeviceSummaryDto fromEntity(PhysicalDevice d) {
            if (d == null) {
                return null;
            }
            return new DeviceSummaryDto(
                    d.id, d.displayName, d.deviceType, d.status, d.managementState);
        }
    }

    public record NetworkLinkDto(
            UUID id,
            DeviceSummaryDto sourceDevice,
            DeviceSummaryDto targetDevice,
            String sourceInterface,
            String targetInterface,
            DiscoveryProtocol discoveryProtocol,
            Instant lastVerified) {

        public static NetworkLinkDto fromEntity(NetworkLink l) {
            if (l == null) {
                return null;
            }
            return new NetworkLinkDto(
                    l.id,
                    DeviceSummaryDto.fromEntity(l.sourceDevice),
                    DeviceSummaryDto.fromEntity(l.targetDevice),
                    l.sourceInterface,
                    l.targetInterface,
                    l.discoveryProtocol,
                    l.lastVerified);
        }
    }

    public record FingerprintCorrelationEventDto(
            UUID id,
            String ipAddress,
            String macAddress,
            String hostname,
            String decisionType,
            Double confidenceScore,
            String details,
            Instant timestamp) {

        public static FingerprintCorrelationEventDto fromEntity(FingerprintCorrelationEvent e) {
            if (e == null) {
                return null;
            }
            return new FingerprintCorrelationEventDto(
                    e.id,
                    e.ipAddress,
                    e.macAddress,
                    e.hostname,
                    e.decisionType,
                    e.confidenceScore,
                    e.details,
                    e.timestamp);
        }
    }

    public record DeviceStatusHistoryDto(
            UUID id, DeviceStatus status, String ipAddress, Instant timestamp) {

        public static DeviceStatusHistoryDto fromEntity(DeviceStatusHistory h) {
            if (h == null) {
                return null;
            }
            return new DeviceStatusHistoryDto(h.id, h.status, h.ipAddress, h.timestamp);
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record OutOfScopePurgeRequest(boolean confirm, List<UUID> deviceIds) {}

    public record PurgeResultDto(int deletedCount) {}
}

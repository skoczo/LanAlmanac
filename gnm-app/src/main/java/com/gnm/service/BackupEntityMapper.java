package com.gnm.service;

import com.gnm.dto.backup.CredentialBackup;
import com.gnm.dto.backup.FingerprintVectorBackup;
import com.gnm.dto.backup.NetworkIdentityBackup;
import com.gnm.dto.backup.NetworkLinkBackup;
import com.gnm.dto.backup.PhysicalDeviceBackup;
import com.gnm.model.Credential;
import com.gnm.model.FingerprintVector;
import com.gnm.model.NetworkIdentity;
import com.gnm.model.NetworkLink;
import com.gnm.model.PhysicalDevice;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

/** Stateless mapper between domain entities and JSON backup DTOs. */
public class BackupEntityMapper {

    public PhysicalDeviceBackup toBackup(PhysicalDevice device, boolean includeSecrets) {
        PhysicalDeviceBackup dto = new PhysicalDeviceBackup();
        dto.id = device.id;
        dto.displayName = device.displayName;
        dto.deviceType = device.deviceType;
        dto.osFamily = device.osFamily;
        dto.osVersion = device.osVersion;
        dto.manufacturer = device.manufacturer;
        dto.model = device.model;
        dto.locationNote = device.locationNote;
        dto.confidenceScore = device.confidenceScore;
        dto.manuallyVerified = device.manuallyVerified;
        dto.firstSeen = device.firstSeen;
        dto.lastSeen = device.lastSeen;
        dto.status = device.status;
        dto.managementState = device.managementState;
        if (device.labels != null) {
            dto.labels.addAll(device.labels);
        }

        if (device.identities != null) {
            dto.identities = device.identities.stream().map(this::toBackup).toList();
        }
        if (device.fingerprints != null) {
            dto.fingerprints = device.fingerprints.stream().map(this::toBackup).toList();
        }
        if (device.credentials != null) {
            dto.credentials =
                    device.credentials.stream().map(c -> toBackup(c, includeSecrets)).toList();
        }
        return dto;
    }

    public NetworkIdentityBackup toBackup(NetworkIdentity id) {
        NetworkIdentityBackup dto = new NetworkIdentityBackup();
        dto.id = id.id;
        dto.ipAddress = id.ipAddress;
        dto.macAddress = id.macAddress;
        dto.hostname = id.hostname;
        dto.dhcpLeaseId = id.dhcpLeaseId;
        dto.firstSeen = id.firstSeen;
        dto.lastSeen = id.lastSeen;
        dto.current = id.current;
        return dto;
    }

    public FingerprintVectorBackup toBackup(FingerprintVector f) {
        FingerprintVectorBackup dto = new FingerprintVectorBackup();
        dto.id = f.id;
        dto.version = f.version;
        dto.dhcpOption55 = f.dhcpOption55;
        dto.dhcpOption60 = f.dhcpOption60;
        dto.tcpFingerprint = f.tcpFingerprint;
        if (f.mdnsServices != null) {
            dto.mdnsServices = String.join(",", f.mdnsServices);
        }
        dto.ssdpUsn = f.ssdpUsn;
        dto.sshHostKeys =
                f.sshHostKeys != null ? new ArrayList<>(f.sshHostKeys) : new ArrayList<>();
        dto.httpServerHeader = f.httpServerHeader;
        dto.tlsJa4 = f.tlsJa4;
        dto.tlsCertSubject = f.tlsCertSubject;
        if (f.openPorts != null) {
            dto.openPorts =
                    f.openPorts.stream().map(String::valueOf).collect(Collectors.joining(","));
        }
        dto.macOui = f.macOui;
        dto.capturedAt = f.capturedAt;
        return dto;
    }

    public CredentialBackup toBackup(Credential c, boolean includeSecrets) {
        CredentialBackup dto = new CredentialBackup();
        dto.id = c.id;
        dto.label = c.label;
        dto.credentialType = c.credentialType;
        dto.username = c.username;
        dto.port = c.port;
        dto.createdAt = c.createdAt;
        dto.updatedAt = c.updatedAt;
        if (includeSecrets) {
            dto.encryptedPayload = c.encryptedPayload;
            dto.noncePayload = c.noncePayload;
        }
        return dto;
    }

    public NetworkLinkBackup toBackup(NetworkLink link) {
        NetworkLinkBackup dto = new NetworkLinkBackup();
        dto.id = link.id;
        dto.sourceDeviceId = link.sourceDevice != null ? link.sourceDevice.id : null;
        dto.targetDeviceId = link.targetDevice != null ? link.targetDevice.id : null;
        dto.sourceInterface = link.sourceInterface;
        dto.targetInterface = link.targetInterface;
        dto.discoveryProtocol = link.discoveryProtocol;
        dto.lastVerified = link.lastVerified;
        return dto;
    }

    public PhysicalDevice fromBackup(PhysicalDeviceBackup dto) {
        PhysicalDevice device = new PhysicalDevice();
        // Skip setting ID manually so @GeneratedValue works
        device.displayName = dto.displayName;
        device.deviceType = dto.deviceType;
        device.osFamily = dto.osFamily;
        device.osVersion = dto.osVersion;
        device.manufacturer = dto.manufacturer;
        device.model = dto.model;
        device.locationNote = dto.locationNote;
        device.confidenceScore = dto.confidenceScore != null ? dto.confidenceScore : 1.0;
        device.manuallyVerified = dto.manuallyVerified != null && dto.manuallyVerified;
        device.firstSeen = dto.firstSeen;
        device.lastSeen = dto.lastSeen;
        device.status = dto.status;
        device.managementState = dto.managementState;
        if (dto.labels != null) {
            device.labels.addAll(dto.labels);
        }

        if (dto.identities != null) {
            for (NetworkIdentityBackup idDto : dto.identities) {
                NetworkIdentity id = fromBackup(idDto);
                id.physicalDevice = device;
                device.identities.add(id);
            }
        }
        if (dto.fingerprints != null) {
            for (FingerprintVectorBackup fpDto : dto.fingerprints) {
                FingerprintVector fp = fromBackup(fpDto);
                fp.physicalDevice = device;
                device.fingerprints.add(fp);
            }
        }
        if (dto.credentials != null) {
            for (CredentialBackup credDto : dto.credentials) {
                Credential cred = fromBackup(credDto);
                cred.physicalDevice = device;
                device.credentials.add(cred);
            }
        }
        return device;
    }

    public NetworkIdentity fromBackup(NetworkIdentityBackup dto) {
        NetworkIdentity id = new NetworkIdentity();
        id.ipAddress = dto.ipAddress;
        id.macAddress = dto.macAddress;
        id.hostname = dto.hostname;
        id.dhcpLeaseId = dto.dhcpLeaseId;
        id.firstSeen = dto.firstSeen;
        id.lastSeen = dto.lastSeen;
        id.current = dto.current;
        return id;
    }

    public FingerprintVector fromBackup(FingerprintVectorBackup dto) {
        FingerprintVector fp = new FingerprintVector();
        fp.version = dto.version;
        fp.dhcpOption55 = dto.dhcpOption55;
        fp.dhcpOption60 = dto.dhcpOption60;
        fp.tcpFingerprint = dto.tcpFingerprint;
        if (dto.mdnsServices != null && !dto.mdnsServices.isEmpty()) {
            fp.mdnsServices = List.of(dto.mdnsServices.split(","));
        }
        fp.ssdpUsn = dto.ssdpUsn;
        fp.sshHostKeys =
                dto.sshHostKeys != null ? new ArrayList<>(dto.sshHostKeys) : new ArrayList<>();
        fp.httpServerHeader = dto.httpServerHeader;
        fp.tlsJa4 = dto.tlsJa4;
        fp.tlsCertSubject = dto.tlsCertSubject;
        if (dto.openPorts != null && !dto.openPorts.isEmpty()) {
            fp.openPorts = Arrays.stream(dto.openPorts.split(",")).map(Integer::parseInt).toList();
        }
        fp.macOui = dto.macOui;
        fp.capturedAt = dto.capturedAt;
        return fp;
    }

    public Credential fromBackup(CredentialBackup dto) {
        Credential c = new Credential();
        c.label = dto.label;
        c.credentialType = dto.credentialType;
        c.username = dto.username;
        c.port = dto.port;
        c.createdAt = dto.createdAt;
        c.updatedAt = dto.updatedAt;
        c.encryptedPayload = dto.encryptedPayload != null ? dto.encryptedPayload : new byte[0];
        c.noncePayload = dto.noncePayload != null ? dto.noncePayload : new byte[0];
        return c;
    }

    public NetworkLink fromBackup(NetworkLinkBackup dto) {
        NetworkLink link = new NetworkLink();
        link.sourceInterface = dto.sourceInterface;
        link.targetInterface = dto.targetInterface;
        link.discoveryProtocol = dto.discoveryProtocol;
        link.lastVerified = dto.lastVerified;
        return link;
    }
}

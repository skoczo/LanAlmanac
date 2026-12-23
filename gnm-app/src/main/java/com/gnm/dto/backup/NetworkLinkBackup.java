package com.gnm.dto.backup;

import com.gnm.model.enums.DiscoveryProtocol;
import java.time.Instant;
import java.util.UUID;

public class NetworkLinkBackup {
    public UUID id;
    public UUID sourceDeviceId;
    public UUID targetDeviceId;
    public String sourceInterface;
    public String targetInterface;
    public DiscoveryProtocol discoveryProtocol;
    public Instant lastVerified;
}

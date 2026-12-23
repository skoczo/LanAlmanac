package com.gnm.dto.backup;

import com.gnm.model.enums.CredentialType;
import java.time.Instant;
import java.util.UUID;

public class CredentialBackup {
    public UUID id;
    public String label;
    public CredentialType credentialType;
    public byte[] encryptedPayload;
    public byte[] noncePayload;
    public String username;
    public Integer port;
    public Instant createdAt;
    public Instant updatedAt;
}

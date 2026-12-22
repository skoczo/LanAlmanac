package com.gnm.validation;

import com.gnm.service.SubnetFilter;
import org.bouncycastle.util.IPAddress;

/** Shared network input validators preventing command/option injection and out-of-scope scans. */
public final class NetworkValidators {

    private NetworkValidators() {}

    public static String requireValidIp(String rawIp) {
        if (rawIp == null || rawIp.isBlank()) {
            throw new IllegalArgumentException("IP address is required");
        }
        String trimmed = rawIp.trim();
        if (trimmed.startsWith("-") || !IPAddress.isValid(trimmed)) {
            throw new IllegalArgumentException("Invalid IP address format");
        }
        return trimmed;
    }

    public static String requireIpInSubnet(String rawIp, SubnetFilter subnetFilter) {
        String ip = requireValidIp(rawIp);
        if (subnetFilter != null && !subnetFilter.isIpInSubnet(ip)) {
            throw new IllegalArgumentException("Target IP address is outside configured subnet");
        }
        return ip;
    }
}

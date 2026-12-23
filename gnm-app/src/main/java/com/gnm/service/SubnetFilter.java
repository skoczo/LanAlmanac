package com.gnm.service;

import jakarta.enterprise.context.ApplicationScoped;
import java.net.InetAddress;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

@ApplicationScoped
public class SubnetFilter {

    private static final Logger LOG = Logger.getLogger(SubnetFilter.class);

    @ConfigProperty(name = "gnm.subnet", defaultValue = "192.168.1.0/24")
    String subnetConfig;

    public String getSubnetConfig() {
        return subnetConfig != null ? subnetConfig.trim() : "";
    }

    /**
     * Validates comma-separated IP/CIDR entries, throwing {@link IllegalArgumentException} on
     * malformed entries.
     */
    public static void validateSubnetConfig(String config) {
        if (config == null || config.isBlank()) {
            return;
        }
        for (String raw : config.split(",")) {
            String token = raw.trim();
            if (token.isEmpty()) {
                throw new IllegalArgumentException("empty subnet entry");
            }
            String[] parts = token.split("/", -1);
            if (parts.length > 2) {
                throw new IllegalArgumentException("invalid CIDR syntax");
            }
            try {
                InetAddress addr = InetAddress.getByName(parts[0]);
                int maxPrefix = addr.getAddress().length * 8;
                if (parts.length == 2) {
                    int prefix = Integer.parseInt(parts[1]);
                    if (prefix < 0 || prefix > maxPrefix) {
                        throw new IllegalArgumentException("CIDR prefix out of range");
                    }
                }
            } catch (IllegalArgumentException e) {
                throw e;
            } catch (Exception e) {
                throw new IllegalArgumentException("invalid IP address in subnet config", e);
            }
        }
    }

    public boolean isIpInSubnet(String ipStr) {
        if (ipStr == null
                || ipStr.isBlank()
                || "0.0.0.0".equals(ipStr)
                || "255.255.255.255".equals(ipStr)) {
            return false;
        }

        String config = getSubnetConfig();
        if (config.isBlank()) {
            return true; // Allow all if not configured
        }

        String[] allowedSubnets = config.split(",");
        for (String subnet : allowedSubnets) {
            if (matchesCidr(ipStr.trim(), subnet.trim())) {
                return true;
            }
        }
        return false;
    }

    public static boolean matchesCidr(String ipStr, String cidrStr) {
        try {
            if (!cidrStr.contains("/")) {
                return ipStr.equalsIgnoreCase(cidrStr);
            }

            String[] parts = cidrStr.split("/");
            String targetIp = parts[0];
            int prefixLength = Integer.parseInt(parts[1]);

            InetAddress ip = InetAddress.getByName(ipStr);
            InetAddress subnetIp = InetAddress.getByName(targetIp);

            byte[] ipBytes = ip.getAddress();
            byte[] subnetBytes = subnetIp.getAddress();

            if (ipBytes.length != subnetBytes.length) {
                return false;
            }

            int bits = prefixLength;
            for (int i = 0; i < ipBytes.length; i++) {
                if (bits >= 8) {
                    if (ipBytes[i] != subnetBytes[i]) return false;
                    bits -= 8;
                } else if (bits > 0) {
                    int mask = (0xFF << (8 - bits)) & 0xFF;
                    if ((ipBytes[i] & mask) != (subnetBytes[i] & mask)) return false;
                    bits = 0;
                } else {
                    break;
                }
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }
}

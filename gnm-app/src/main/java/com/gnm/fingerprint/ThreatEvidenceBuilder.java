package com.gnm.fingerprint;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.gnm.model.FingerprintVector;
import com.gnm.model.NetworkSighting;
import com.gnm.model.PhysicalDevice;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Builds and merges compact JSON forensic evidence for rogue/unknown device {@code ThreatEvent}s so
 * operators can identify devices even after they leave the network or expire from DHCP.
 */
public final class ThreatEvidenceBuilder {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final int MAX_LIST_ITEMS = 16;

    private ThreatEvidenceBuilder() {}

    public static String mergeEvidence(
            String existingJson,
            NetworkSighting sighting,
            FingerprintVector candidate,
            String resolvedHostname,
            PhysicalDevice closestDevice,
            double closestScore) {
        ObjectNode root = parseOrCreate(existingJson);

        if (sighting != null) {
            addUniqueString(root, "sources", sighting.source);
            addUniqueString(root, "seenIps", sighting.ipAddress);
        }
        if (resolvedHostname != null
                && !resolvedHostname.isBlank()
                && !"Unknown".equalsIgnoreCase(resolvedHostname)) {
            addUniqueString(root, "hostnames", resolvedHostname.trim());
        }

        if (candidate != null) {
            setIfPresent(root, "dhcpOption60", candidate.dhcpOption60);
            setIfPresent(root, "dhcpOption55", candidate.dhcpOption55);
            setIfPresent(root, "tcpFingerprint", candidate.tcpFingerprint);
            setIfPresent(root, "ssdpUsn", candidate.ssdpUsn);
            setIfPresent(root, "httpServerHeader", candidate.httpServerHeader);
            setIfPresent(root, "tlsJa4", candidate.tlsJa4);
            setIfPresent(root, "tlsCertSubject", candidate.tlsCertSubject);
            if (candidate.hostname != null
                    && !candidate.hostname.isBlank()
                    && !"Unknown".equalsIgnoreCase(candidate.hostname)) {
                addUniqueString(root, "hostnames", candidate.hostname.trim());
            }
            if (candidate.mdnsServices != null) {
                for (String svc : candidate.mdnsServices) {
                    addUniqueString(root, "mdnsServices", svc);
                }
            }
            if (candidate.openPorts != null && !candidate.openPorts.isEmpty()) {
                mergeIntList(root, "openPorts", candidate.openPorts);
            }
        }

        if (closestDevice != null && closestScore > 0.0) {
            double existingScore =
                    root.has("closestMatchScore") ? root.get("closestMatchScore").asDouble(0.0) : 0;
            if (closestScore >= existingScore) {
                root.put(
                        "closestDeviceId",
                        closestDevice.id != null ? closestDevice.id.toString() : null);
                root.put("closestDeviceName", closestDevice.displayName);
                root.put("closestMatchScore", Math.round(closestScore * 100.0) / 100.0);
            }
        }

        try {
            return MAPPER.writeValueAsString(root);
        } catch (Exception e) {
            return existingJson;
        }
    }

    private static ObjectNode parseOrCreate(String json) {
        if (json != null && !json.isBlank()) {
            try {
                JsonNode node = MAPPER.readTree(json);
                if (node != null && node.isObject()) {
                    return (ObjectNode) node;
                }
            } catch (Exception ignored) {
                // Fall back to empty object if legacy/malformed
            }
        }
        return MAPPER.createObjectNode();
    }

    private static void setIfPresent(ObjectNode root, String key, String value) {
        if (value != null && !value.isBlank()) {
            root.put(key, value.trim());
        }
    }

    private static void addUniqueString(ObjectNode root, String key, String value) {
        if (value == null || value.isBlank()) {
            return;
        }
        String trimmed = value.trim();
        Set<String> existing = new LinkedHashSet<>();
        JsonNode arr = root.get(key);
        if (arr != null && arr.isArray()) {
            for (JsonNode n : arr) {
                if (n.isTextual() && !n.asText().isBlank()) {
                    existing.add(n.asText());
                }
            }
        }
        if (existing.size() < MAX_LIST_ITEMS) {
            existing.add(trimmed);
        }
        ArrayNode updated = MAPPER.createArrayNode();
        for (String item : existing) {
            updated.add(item);
        }
        root.set(key, updated);
    }

    private static void mergeIntList(ObjectNode root, String key, List<Integer> values) {
        Set<Integer> merged = new LinkedHashSet<>();
        JsonNode arr = root.get(key);
        if (arr != null && arr.isArray()) {
            for (JsonNode n : arr) {
                if (n.isInt()) {
                    merged.add(n.asInt());
                }
            }
        }
        for (Integer v : values) {
            if (v != null && merged.size() < MAX_LIST_ITEMS * 2) {
                merged.add(v);
            }
        }
        ArrayNode updated = MAPPER.createArrayNode();
        merged.stream().sorted().forEach(updated::add);
        root.set(key, updated);
    }
}

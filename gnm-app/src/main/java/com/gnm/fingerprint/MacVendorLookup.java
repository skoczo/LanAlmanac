package com.gnm.fingerprint;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import org.jboss.logging.Logger;

/**
 * Offline IEEE OUI vendor lookup and locally-administered (randomized) MAC detector.
 *
 * <p>Backed by the classpath resource {@code /oui-prefixes.txt} (format: {@code XXXXXX Vendor
 * Name}). Zero external network calls and zero extra dependencies.
 */
public final class MacVendorLookup {

    private static final Logger LOG = Logger.getLogger(MacVendorLookup.class);
    private static final String RESOURCE_PATH = "/oui-prefixes.dat";
    private static final String PLACEHOLDER_MAC = "000000000000";

    private static volatile Map<String, String> ouiMap;

    private MacVendorLookup() {}

    /** Resolves the IEEE OUI vendor name for a MAC address, or empty if unknown or randomized. */
    public static Optional<String> lookupVendor(String macAddress) {
        String hex = normalizeHex(macAddress);
        if (hex == null || hex.length() < 6 || PLACEHOLDER_MAC.equals(hex)) {
            return Optional.empty();
        }
        String prefix = hex.substring(0, 6);
        String vendor = getOuiMap().get(prefix);
        if (vendor == null || vendor.isBlank()) {
            return Optional.empty();
        }
        return Optional.of(vendor);
    }

    /**
     * Returns true if the MAC address has the IEEE 802 locally-administered bit set (bit 1 of the
     * first octet, e.g., x2/x6/xA/xE) and is unicast (bit 0 = 0), which typically indicates a
     * privacy-randomized MAC (iOS, Android, Windows) or virtual/manual MAC.
     */
    public static boolean isLocallyAdministered(String macAddress) {
        String hex = normalizeHex(macAddress);
        if (hex == null || hex.length() < 2 || PLACEHOLDER_MAC.equals(hex)) {
            return false;
        }
        int firstOctet = Integer.parseInt(hex.substring(0, 2), 16);
        boolean unicast = (firstOctet & 0x01) == 0;
        boolean locallyAdministered = (firstOctet & 0x02) != 0;
        return unicast && locallyAdministered;
    }

    private static String normalizeHex(String macAddress) {
        if (macAddress == null || macAddress.isBlank()) {
            return null;
        }
        StringBuilder sb = new StringBuilder(12);
        for (int i = 0; i < macAddress.length(); i++) {
            char c = macAddress.charAt(i);
            if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')) {
                sb.append(Character.toUpperCase(c));
            } else if (c != ':' && c != '-' && c != '.') {
                return null;
            }
        }
        return sb.length() >= 6 ? sb.toString() : null;
    }

    private static Map<String, String> getOuiMap() {
        Map<String, String> local = ouiMap;
        if (local != null) {
            return local;
        }
        synchronized (MacVendorLookup.class) {
            if (ouiMap == null) {
                ouiMap = loadOuiMap();
            }
            return ouiMap;
        }
    }

    private static Map<String, String> loadOuiMap() {
        Map<String, String> map = new HashMap<>(65536);
        try (InputStream in = MacVendorLookup.class.getResourceAsStream(RESOURCE_PATH)) {
            if (in == null) {
                LOG.warnf("OUI database resource %s not found on classpath", RESOURCE_PATH);
                return Collections.emptyMap();
            }
            try (BufferedReader reader =
                    new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (line.isEmpty() || line.charAt(0) == '#') {
                        continue;
                    }
                    int sep = line.indexOf(' ');
                    if (sep < 6) {
                        sep = line.indexOf('\t');
                    }
                    if (sep >= 6) {
                        String prefix = line.substring(0, 6).toUpperCase(Locale.ROOT);
                        String vendor = line.substring(sep + 1).trim();
                        if (!vendor.isEmpty()) {
                            map.putIfAbsent(prefix, vendor);
                        }
                    }
                }
            }
            LOG.infof("Loaded %d IEEE OUI vendor prefixes", map.size());
        } catch (Exception e) {
            LOG.warnf("Failed loading OUI vendor prefixes: %s", e.getMessage());
        }
        return Collections.unmodifiableMap(map);
    }
}

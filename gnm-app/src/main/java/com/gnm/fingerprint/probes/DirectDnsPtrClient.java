package com.gnm.fingerprint.probes;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ThreadLocalRandom;

/**
 * Lightweight RFC 1035 UDP DNS PTR client used to query local gateway/nameserver PTR records
 * directly without enabling JNDI context factories.
 */
public final class DirectDnsPtrClient {

    private static final int DNS_PORT = 53;
    private static final int TYPE_PTR = 12;
    private static final int CLASS_IN = 1;
    private static final int MAX_COMPRESSION_JUMPS = 16;

    private DirectDnsPtrClient() {}

    public static String resolvePtr(String ipAddress, String dnsServer, int timeoutMs) {
        return resolvePtr(ipAddress, dnsServer, DNS_PORT, timeoutMs);
    }

    public static String resolvePtr(String ipAddress, String dnsServer, int port, int timeoutMs) {
        if (ipAddress == null || dnsServer == null || dnsServer.isBlank() || timeoutMs <= 0) {
            return null;
        }
        String[] parts = ipAddress.trim().split("\\.");
        if (parts.length != 4) {
            return null;
        }
        String reverseName =
                parts[3] + "." + parts[2] + "." + parts[1] + "." + parts[0] + ".in-addr.arpa";

        int txId = ThreadLocalRandom.current().nextInt(1, 0xFFFF);
        byte[] query = buildPtrQuery(txId, reverseName);

        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(timeoutMs);
            InetAddress serverAddr = InetAddress.getByName(dnsServer.trim());
            socket.send(new DatagramPacket(query, query.length, serverAddr, port));

            byte[] buf = new byte[1024];
            DatagramPacket response = new DatagramPacket(buf, buf.length);
            socket.receive(response);
            String resolved = parsePtrResponse(txId, response.getData(), response.getLength());
            if (resolved == null || isSyntheticIpEchoHostname(ipAddress, resolved)) {
                return null;
            }
            return resolved;
        } catch (IOException e) {
            return null;
        }
    }

    /**
     * Rejects synthetic reverse-DNS PTR records that merely echo the queried IPv4 octets (for
     * example AWS VPC {@code ip-192-168-1-105.us-west-2.compute.internal}, {@code *.ec2.internal},
     * or ISP {@code 105-1-168-192.dynamic.example.net}), which are tied to an ephemeral IP lease
     * rather than a persistent physical device identity.
     */
    public static boolean isSyntheticIpEchoHostname(String ipAddress, String hostname) {
        if (hostname == null || hostname.isBlank()) {
            return true;
        }
        String normalized = hostname.trim().toLowerCase(java.util.Locale.ROOT);
        if (normalized.endsWith(".")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        if (normalized.isEmpty()
                || "localhost".equals(normalized)
                || "localhost.localdomain".equals(normalized)
                || normalized.endsWith(".in-addr.arpa")
                || normalized.endsWith(".ip6.arpa")
                || normalized.endsWith(".compute.internal")
                || normalized.endsWith(".ec2.internal")) {
            return true;
        }
        if (ipAddress == null || ipAddress.isBlank()) {
            return false;
        }
        String trimmedIp = ipAddress.trim();
        if (normalized.equalsIgnoreCase(trimmedIp)) {
            return true;
        }
        String[] p = trimmedIp.split("\\.");
        if (p.length != 4) {
            return false;
        }
        String[] patterns = {
            p[0] + "-" + p[1] + "-" + p[2] + "-" + p[3],
            p[3] + "-" + p[2] + "-" + p[1] + "-" + p[0],
            p[0] + "_" + p[1] + "_" + p[2] + "_" + p[3],
            p[3] + "_" + p[2] + "_" + p[1] + "_" + p[0],
            p[0] + "." + p[1] + "." + p[2] + "." + p[3],
            p[3] + "." + p[2] + "." + p[1] + "." + p[0]
        };
        for (String pat : patterns) {
            if (containsAtNonDigitBoundary(normalized, pat)) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsAtNonDigitBoundary(String haystack, String needle) {
        int from = 0;
        while (true) {
            int idx = haystack.indexOf(needle, from);
            if (idx < 0) {
                return false;
            }
            boolean startOk = idx == 0 || !Character.isDigit(haystack.charAt(idx - 1));
            int end = idx + needle.length();
            boolean endOk = end == haystack.length() || !Character.isDigit(haystack.charAt(end));
            if (startOk && endOk) {
                return true;
            }
            from = idx + 1;
        }
    }

    static byte[] buildPtrQuery(int txId, String domainName) {
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream(64);
            DataOutputStream dos = new DataOutputStream(baos);
            dos.writeShort(txId & 0xFFFF);
            dos.writeShort(0x0100); // Standard query, Recursion Desired
            dos.writeShort(1); // QDCOUNT
            dos.writeShort(0); // ANCOUNT
            dos.writeShort(0); // NSCOUNT
            dos.writeShort(0); // ARCOUNT
            for (String label : domainName.split("\\.")) {
                if (label.isEmpty()) {
                    continue;
                }
                byte[] bytes = label.getBytes(StandardCharsets.UTF_8);
                dos.writeByte(bytes.length & 0x3F);
                dos.write(bytes);
            }
            dos.writeByte(0); // root label
            dos.writeShort(TYPE_PTR);
            dos.writeShort(CLASS_IN);
            dos.flush();
            return baos.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("Failed building DNS PTR query", e);
        }
    }

    static String parsePtrResponse(int expectedTxId, byte[] packet, int length) {
        if (packet == null || length < 12) {
            return null;
        }
        int txId = readUnsignedShort(packet, 0);
        if (txId != (expectedTxId & 0xFFFF)) {
            return null;
        }
        int flags = readUnsignedShort(packet, 2);
        boolean isResponse = (flags & 0x8000) != 0;
        int rcode = flags & 0x000F;
        if (!isResponse || rcode != 0) {
            return null;
        }
        int qdCount = readUnsignedShort(packet, 4);
        int anCount = readUnsignedShort(packet, 6);
        if (anCount <= 0) {
            return null;
        }

        int offset = 12;
        for (int i = 0; i < qdCount; i++) {
            offset = skipName(packet, length, offset);
            if (offset < 0 || offset + 4 > length) {
                return null;
            }
            offset += 4; // QTYPE + QCLASS
        }

        for (int i = 0; i < anCount; i++) {
            offset = skipName(packet, length, offset);
            if (offset < 0 || offset + 10 > length) {
                return null;
            }
            int type = readUnsignedShort(packet, offset);
            int rdLength = readUnsignedShort(packet, offset + 8);
            int rdataOffset = offset + 10;
            if (rdataOffset + rdLength > length) {
                return null;
            }
            if (type == TYPE_PTR) {
                String name = readName(packet, length, rdataOffset);
                if (name != null && !name.isBlank()) {
                    return name.endsWith(".") ? name.substring(0, name.length() - 1) : name;
                }
            }
            offset = rdataOffset + rdLength;
        }
        return null;
    }

    private static int readUnsignedShort(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }

    private static int skipName(byte[] packet, int length, int offset) {
        int pos = offset;
        int safety = 0;
        while (pos < length && safety++ < MAX_COMPRESSION_JUMPS * 4) {
            int len = packet[pos] & 0xFF;
            if (len == 0) {
                return pos + 1;
            }
            if ((len & 0xC0) == 0xC0) {
                return (pos + 1 < length) ? pos + 2 : -1;
            }
            if (len > 63 || pos + 1 + len > length) {
                return -1;
            }
            pos += 1 + len;
        }
        return -1;
    }

    private static String readName(byte[] packet, int length, int startOffset) {
        StringBuilder sb = new StringBuilder();
        int pos = startOffset;
        int jumps = 0;
        while (pos < length) {
            int len = packet[pos] & 0xFF;
            if (len == 0) {
                break;
            }
            if ((len & 0xC0) == 0xC0) {
                if (pos + 1 >= length || ++jumps > MAX_COMPRESSION_JUMPS) {
                    return null;
                }
                pos = ((len & 0x3F) << 8) | (packet[pos + 1] & 0xFF);
                continue;
            }
            if (len > 63 || pos + 1 + len > length) {
                return null;
            }
            if (!sb.isEmpty()) {
                sb.append('.');
            }
            sb.append(new String(packet, pos + 1, len, StandardCharsets.UTF_8));
            pos += 1 + len;
        }
        return sb.toString();
    }
}

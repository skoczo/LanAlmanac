package com.gnm.fingerprint.probes;

import jakarta.enterprise.context.ApplicationScoped;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Fallback System Reverse DNS & {@code /etc/hosts} Lookup Probe.
 *
 * <p>Resolves hostnames from {@code /etc/hosts} and remaining {@code /etc/resolv.conf} nameservers
 * (including local stub resolvers such as Docker's {@code 127.0.0.11} or {@code systemd-resolved}
 * {@code 127.0.0.53}) using pure-Java UDP sockets ({@link DirectDnsPtrClient}) rather than {@code
 * InetAddress.getCanonicalHostName()}, avoiding native JNI {@code getnameinfo()} calls that pin
 * Java 21 virtual-thread carrier threads. Priority 100.
 */
@ApplicationScoped
public class JdkReverseLookupProbe implements NetworkProbe {
    private static final Path ETC_HOSTS = Path.of("/etc/hosts");
    private static final Path RESOLV_CONF = Path.of("/etc/resolv.conf");

    @Override
    public int getTimeoutMs() {
        return 1000;
    }

    @Override
    public int getPriority() {
        return 100;
    }

    @Override
    public void execute(ProbeContext context) throws Exception {
        String ip = context.getIpAddress();
        if (ip == null || ip.isBlank()) {
            return;
        }

        String hostsMatch = resolveFromEtcHosts(ip);
        if (hostsMatch != null) {
            context.setResolvedHostname(hostsMatch);
            return;
        }

        if (!Files.isReadable(RESOLV_CONF)) {
            return;
        }
        for (String rawLine : Files.readAllLines(RESOLV_CONF)) {
            String line = rawLine.trim();
            if (!line.startsWith("nameserver ")) {
                continue;
            }
            String ns = line.substring("nameserver ".length()).trim();
            if (ns.isEmpty() || ns.equals(ip) || ns.contains(":")) {
                continue;
            }
            String resolved = DirectDnsPtrClient.resolvePtr(ip, ns, 500);
            if (resolved != null && !resolved.isBlank() && !resolved.equals(ip)) {
                context.setResolvedHostname(resolved);
                return;
            }
        }
    }

    static String resolveFromEtcHosts(String targetIp) {
        if (!Files.isReadable(ETC_HOSTS)) {
            return null;
        }
        try {
            for (String rawLine : Files.readAllLines(ETC_HOSTS)) {
                int comment = rawLine.indexOf('#');
                String line = (comment >= 0 ? rawLine.substring(0, comment) : rawLine).trim();
                if (line.isEmpty()) {
                    continue;
                }
                String[] tokens = line.split("\\s+");
                if (tokens.length >= 2 && targetIp.equals(tokens[0])) {
                    String candidate = tokens[1].trim();
                    if (!candidate.isEmpty()
                            && !candidate.equalsIgnoreCase("localhost")
                            && !candidate.equals(targetIp)) {
                        return candidate;
                    }
                }
            }
        } catch (IOException ignored) {
            // Best-effort /etc/hosts fallback
        }
        return null;
    }
}

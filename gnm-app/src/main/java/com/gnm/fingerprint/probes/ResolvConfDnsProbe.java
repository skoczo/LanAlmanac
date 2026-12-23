package com.gnm.fingerprint.probes;

import jakarta.enterprise.context.ApplicationScoped;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.jboss.logging.Logger;

/**
 * Direct RFC 1035 UDP reverse DNS probe targeting nameservers configured in {@code
 * /etc/resolv.conf}.
 */
@ApplicationScoped
public class ResolvConfDnsProbe implements NetworkProbe {

    private static final Logger LOG = Logger.getLogger(ResolvConfDnsProbe.class);
    private static final Path RESOLV_CONF = Path.of("/etc/resolv.conf");

    @Override
    public int getTimeoutMs() {
        return 400;
    }

    @Override
    public int getPriority() {
        return 51;
    }

    @Override
    public void execute(ProbeContext context) throws IOException {
        String ipAddress = context.getIpAddress();
        if (!Files.isReadable(RESOLV_CONF)) {
            return;
        }
        for (String rawLine : Files.readAllLines(RESOLV_CONF)) {
            String line = rawLine.trim();
            if (!line.startsWith("nameserver ")) {
                continue;
            }
            String ns = line.substring("nameserver ".length()).trim();
            if (!ns.isEmpty()
                    && !ns.startsWith("127.")
                    && !ns.endsWith(".1")
                    && !ns.equals(ipAddress)) {
                LOG.debugf("Querying /etc/resolv.conf DNS server %s for IP %s", ns, ipAddress);
                String resolved = DirectDnsPtrClient.resolvePtr(ipAddress, ns, getTimeoutMs());
                if (resolved != null) {
                    context.setResolvedHostname(resolved);
                }
                return;
            }
        }
    }
}

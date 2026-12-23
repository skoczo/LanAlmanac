package com.gnm.fingerprint.probes;

import jakarta.enterprise.context.ApplicationScoped;
import org.jboss.logging.Logger;

/**
 * Direct RFC 1035 UDP reverse DNS probe targeting the subnet gateway ({@code x.y.z.1}). Replaces
 * legacy JNDI DNS lookups so {@code quarkus.naming.enable-jndi} stays disabled.
 */
@ApplicationScoped
public class SubnetGatewayDnsProbe implements NetworkProbe {

    private static final Logger LOG = Logger.getLogger(SubnetGatewayDnsProbe.class);

    @Override
    public int getTimeoutMs() {
        return 400;
    }

    @Override
    public int getPriority() {
        return 50;
    }

    @Override
    public void execute(ProbeContext context) {
        String ipAddress = context.getIpAddress();
        int lastDot = ipAddress != null ? ipAddress.lastIndexOf('.') : -1;
        if (lastDot <= 0) {
            return;
        }
        String subnetGateway = ipAddress.substring(0, lastDot) + ".1";
        LOG.debugf("Querying subnet gateway DNS server %s for IP %s", subnetGateway, ipAddress);
        String resolved = DirectDnsPtrClient.resolvePtr(ipAddress, subnetGateway, getTimeoutMs());
        if (resolved != null) {
            context.setResolvedHostname(resolved);
        }
    }
}

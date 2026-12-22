package com.gnm.fingerprint.probes;

import com.gnm.ports.ProcessRunner;
import com.gnm.ports.ProcessRunner.ProcessRequest;
import com.gnm.ports.ProcessRunner.ProcessResult;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;

/** Direct RFC 1035 UDP reverse DNS probe targeting the host's default gateway router. */
@ApplicationScoped
public class DefaultGatewayDnsProbe implements NetworkProbe {

    @Inject ProcessRunner processRunner;

    @Override
    public int getTimeoutMs() {
        return 400;
    }

    @Override
    public int getPriority() {
        return 52;
    }

    @Override
    public void execute(ProbeContext context) {
        String ipAddress = context.getIpAddress();
        String defaultGateway = getDefaultGateway();
        if (defaultGateway != null && !defaultGateway.equals(ipAddress)) {
            String resolved =
                    DirectDnsPtrClient.resolvePtr(ipAddress, defaultGateway, getTimeoutMs());
            if (resolved != null) {
                context.setResolvedHostname(resolved);
            }
        }
    }

    private String getDefaultGateway() {
        if (processRunner == null) {
            return null;
        }
        try {
            String ipCmd =
                    Files.isExecutable(Path.of("/sbin/ip"))
                            ? "/sbin/ip"
                            : (Files.isExecutable(Path.of("/usr/bin/ip"))
                                    ? "/usr/bin/ip"
                                    : "/bin/ip");
            ProcessResult res =
                    processRunner.run(
                            new ProcessRequest(
                                    List.of(ipCmd, "route"),
                                    Map.of(),
                                    Duration.ofSeconds(2),
                                    null,
                                    false));
            if (res.timedOut() || res.exitCode() != 0 || res.stdout() == null) {
                return null;
            }
            for (String line : res.stdout().split("\\R")) {
                if (line.startsWith("default via ")) {
                    String[] tokens = line.split("\\s+");
                    if (tokens.length >= 3) {
                        return tokens[2].trim();
                    }
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception ignored) {
            // Return null if 'ip' utility is not installed or accessible
        }
        return null;
    }
}

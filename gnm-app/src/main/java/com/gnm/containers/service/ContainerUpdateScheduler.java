package com.gnm.containers.service;

import com.gnm.containers.model.ContainerSource;
import com.gnm.containers.model.TlsVerificationStatus;
import com.gnm.service.VaultEngine;
import io.quarkus.scheduler.Scheduled;
import io.quarkus.scheduler.Scheduled.ConcurrentExecution;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.jboss.logging.Logger;

/**
 * Periodically scans enabled container sources whose {@code nextRunAt} is due. Sources blocked by
 * an untrusted self-signed TLS certificate are skipped until an administrator explicitly trusts the
 * certificate.
 */
@ApplicationScoped
public class ContainerUpdateScheduler {

    private static final Logger LOG = Logger.getLogger(ContainerUpdateScheduler.class);

    private final ContainerUpdateOrchestrator orchestrator;
    private final VaultEngine vaultEngine;

    @Inject
    public ContainerUpdateScheduler(
            ContainerUpdateOrchestrator orchestrator, VaultEngine vaultEngine) {
        this.orchestrator = orchestrator;
        this.vaultEngine = vaultEngine;
    }

    @Scheduled(every = "5m", concurrentExecution = ConcurrentExecution.SKIP)
    public void pollDueSources() {
        if (vaultEngine == null || !vaultEngine.isUnsealed()) {
            return;
        }
        Instant now = Instant.now();
        List<ContainerSource> dueSources =
                ContainerSource.list(
                        "enabled = true and tlsStatus <> ?1 and (nextRunAt is null or nextRunAt <= ?2)",
                        TlsVerificationStatus.UNTRUSTED_CERT,
                        now);
        for (ContainerSource source : dueSources) {
            UUID id = source.id;
            Thread.startVirtualThread(
                    () -> {
                        try {
                            orchestrator.scanSource(id);
                        } catch (Exception e) {
                            LOG.warnf(
                                    "Scheduled container scan failed for %s: %s",
                                    id, e.getMessage());
                        }
                    });
        }
    }
}

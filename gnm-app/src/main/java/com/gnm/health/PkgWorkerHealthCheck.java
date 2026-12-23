package com.gnm.health;

import com.gnm.pkgmgmt.client.PkgWorkerClient;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.HealthResponse;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.eclipse.microprofile.health.HealthCheck;
import org.eclipse.microprofile.health.HealthCheckResponse;
import org.eclipse.microprofile.health.Readiness;

/** Readiness probe verifying reachability and contract compatibility of {@code gnm-pkg-worker}. */
@Readiness
@ApplicationScoped
public class PkgWorkerHealthCheck implements HealthCheck {

    private final PkgWorkerClient pkgWorkerClient;
    private final boolean workerCheckEnabled;

    @Inject
    public PkgWorkerHealthCheck(
            PkgWorkerClient pkgWorkerClient,
            @ConfigProperty(name = "gnm.health.worker-check.enabled", defaultValue = "true")
                    boolean workerCheckEnabled) {
        this.pkgWorkerClient = pkgWorkerClient;
        this.workerCheckEnabled = workerCheckEnabled;
    }

    @Override
    public HealthCheckResponse call() {
        if (!workerCheckEnabled) {
            return HealthCheckResponse.named("pkg-worker")
                    .up()
                    .withData("check", "disabled")
                    .build();
        }
        try {
            HealthResponse health = pkgWorkerClient.getHealth();
            return HealthCheckResponse.named("pkg-worker")
                    .up()
                    .withData("status", health.status() != null ? health.status() : "UP")
                    .withData(
                            "contractVersion",
                            health.contractVersion() != null ? health.contractVersion() : "unknown")
                    .build();
        } catch (Exception e) {
            return HealthCheckResponse.named("pkg-worker")
                    .down()
                    .withData("error", e.getClass().getSimpleName())
                    .build();
        }
    }
}

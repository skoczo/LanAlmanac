package com.gnm.health;

import com.gnm.discovery.NetworkSightingQueue;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.eclipse.microprofile.health.HealthCheck;
import org.eclipse.microprofile.health.HealthCheckResponse;
import org.eclipse.microprofile.health.Readiness;

/** Informational readiness check reporting sighting queue depth and discovery status. */
@Readiness
@ApplicationScoped
public class DiscoveryHealthCheck implements HealthCheck {

    private final NetworkSightingQueue sightingQueue;
    private final boolean discoveryEnabled;

    @Inject
    public DiscoveryHealthCheck(
            NetworkSightingQueue sightingQueue,
            @ConfigProperty(name = "gnm.discovery.enabled", defaultValue = "true")
                    boolean discoveryEnabled) {
        this.sightingQueue = sightingQueue;
        this.discoveryEnabled = discoveryEnabled;
    }

    @Override
    public HealthCheckResponse call() {
        return HealthCheckResponse.named("discovery")
                .up()
                .withData("enabled", discoveryEnabled)
                .withData("queueDepth", sightingQueue.size())
                .build();
    }
}

package com.gnm.ports;

import io.quarkus.runtime.Quarkus;
import jakarta.enterprise.context.ApplicationScoped;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

/** Quarkus lifecycle-backed {@link ApplicationRestarter} using virtual threads cleanly. */
@ApplicationScoped
public class QuarkusApplicationRestarter implements ApplicationRestarter {

    private static final Logger LOG = Logger.getLogger(QuarkusApplicationRestarter.class);

    @ConfigProperty(name = "gnm.backup.auto-restart-enabled", defaultValue = "true")
    boolean autoRestartEnabled = true;

    @Override
    public void requestRestart() {
        if (!autoRestartEnabled) {
            LOG.info("Backup restore auto-restart is disabled by configuration.");
            return;
        }
        LOG.info("Scheduling graceful Quarkus shutdown/restart...");
        Thread.ofVirtual()
                .name("gnm-restore-restarter")
                .start(
                        () -> {
                            try {
                                Thread.sleep(500);
                            } catch (InterruptedException ie) {
                                Thread.currentThread().interrupt();
                            }
                            Quarkus.asyncExit();
                        });
    }
}

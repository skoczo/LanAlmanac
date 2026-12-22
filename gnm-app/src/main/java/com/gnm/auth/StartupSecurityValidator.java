package com.gnm.auth;

import com.gnm.service.SubnetFilter;
import io.quarkus.runtime.StartupEvent;
import io.quarkus.runtime.configuration.ConfigUtils;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.eclipse.microprofile.config.Config;
import org.eclipse.microprofile.config.ConfigProvider;
import org.jboss.logging.Logger;

/**
 * Validates security-critical configuration and subnet syntax on startup. Fails fast in production
 * when default or weak credentials are configured.
 */
@ApplicationScoped
public class StartupSecurityValidator {

    private static final Logger LOG = Logger.getLogger(StartupSecurityValidator.class);

    private static final Set<String> FORBIDDEN_DB_PASSWORDS =
            Set.of("gnmpassword", "lanalmanacpassword", "postgres", "password");
    private static final Set<String> FORBIDDEN_ADMIN_PASSWORDS =
            Set.of("admin", "password", "changeme", "123456");
    private static final String DEFAULT_WORKER_SECRET = "dev-only-local-pkg-worker-secret-32b!";
    private static final int MIN_WORKER_SECRET_LEN = 32;

    void onStart(@Observes StartupEvent ev) {
        Config config = ConfigProvider.getConfig();
        String profile =
                ConfigUtils.getProfiles().contains("prod")
                        ? "prod"
                        : ConfigUtils.getProfiles().stream().findFirst().orElse("dev");
        String dbPassword =
                config.getOptionalValue("quarkus.datasource.password", String.class).orElse("");
        Optional<String> adminPassword =
                config.getOptionalValue("gnm.auth.local.password", String.class);
        String workerSecret =
                config.getOptionalValue("gnm.pkg-worker.auth-secret", String.class).orElse("");
        String subnetConfig = config.getOptionalValue("gnm.subnet", String.class).orElse("");

        validateConfiguration(profile, dbPassword, adminPassword, workerSecret, subnetConfig);
        LOG.infof("Startup security validation passed for profile '%s'.", profile);
    }

    public static void validateConfiguration(
            String profile,
            String datasourcePassword,
            Optional<String> adminPassword,
            String pkgWorkerSecret,
            String subnetConfig) {
        List<String> errors = new ArrayList<>();

        try {
            SubnetFilter.validateSubnetConfig(subnetConfig);
        } catch (IllegalArgumentException e) {
            errors.add("gnm.subnet (" + e.getMessage() + ")");
        }

        if ("prod".equalsIgnoreCase(profile)) {
            if (datasourcePassword == null
                    || datasourcePassword.isBlank()
                    || FORBIDDEN_DB_PASSWORDS.contains(datasourcePassword)) {
                errors.add("quarkus.datasource.password must be set to a strong non-default value");
            }
            if (adminPassword != null
                    && adminPassword.isPresent()
                    && !adminPassword.get().isBlank()
                    && FORBIDDEN_ADMIN_PASSWORDS.contains(
                            adminPassword.get().trim().toLowerCase())) {
                errors.add("gnm.auth.local.password must not use a default/weak password");
            }
            if (pkgWorkerSecret == null
                    || pkgWorkerSecret.isBlank()
                    || DEFAULT_WORKER_SECRET.equals(pkgWorkerSecret)
                    || pkgWorkerSecret.length() < MIN_WORKER_SECRET_LEN) {
                errors.add(
                        "gnm.pkg-worker.auth-secret must be a non-default secret of at least "
                                + MIN_WORKER_SECRET_LEN
                                + " characters");
            }
        }

        if (!errors.isEmpty()) {
            throw new IllegalStateException(
                    "Startup blocked due to invalid or insecure configuration: "
                            + String.join("; ", errors));
        }
    }
}

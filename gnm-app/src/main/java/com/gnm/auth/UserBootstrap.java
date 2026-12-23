package com.gnm.auth;

import com.gnm.model.GnmUser;
import io.quarkus.runtime.StartupEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import java.security.SecureRandom;
import java.util.Optional;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

/**
 * Seeds the initial admin user from environment/config on first startup. If no bootstrap password
 * is configured, generates a one-time cryptographically random password printed once to stdout at
 * creation time.
 */
@ApplicationScoped
public class UserBootstrap {

    private static final Logger LOG = Logger.getLogger(UserBootstrap.class);
    private static final char[] BOOTSTRAP_ALPHABET =
            "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_".toCharArray();
    private static final SecureRandom RANDOM = new SecureRandom();

    private final PasswordService passwordService;

    @ConfigProperty(name = "gnm.auth.local.username", defaultValue = "admin")
    private String adminUsername;

    @ConfigProperty(name = "gnm.auth.local.password")
    private Optional<String> adminPassword = Optional.empty();

    @Transactional
    void onStart(@Observes StartupEvent ev) {
        ensureAdminUser(adminUsername, adminPassword);
    }

    @Transactional
    public Optional<String> ensureAdminUser(String username, Optional<String> configuredPassword) {
        GnmUser existing = GnmUser.findByUsername(username);
        if (existing != null) {
            LOG.infof("Admin user '%s' already exists, skipping bootstrap.", username);
            return Optional.empty();
        }

        Optional<String> nonBlankConfigured = configuredPassword.filter(p -> !p.isBlank());
        Optional<String> generatedPassword = Optional.empty();
        String rawPassword;
        if (nonBlankConfigured.isPresent()) {
            rawPassword = nonBlankConfigured.get();
        } else {
            rawPassword = generateRandomPassword(24);
            generatedPassword = Optional.of(rawPassword);
        }

        GnmUser admin = new GnmUser();
        admin.username = username;
        admin.passwordHash = passwordService.hashPassword(rawPassword);
        admin.displayName = "Administrator";
        admin.role = "gnm-admin";
        admin.mustChangePassword = true;
        admin.enabled = true;
        admin.persist();

        if (generatedPassword.isPresent()) {
            LOG.warnf(
                    "Created initial admin user '%s' with generated one-time bootstrap credential (rotation required on first login): %s",
                    username, generatedPassword.get());
        } else {
            LOG.infof(
                    "Created initial admin user '%s' (rotation required on first login).",
                    username);
        }
        return generatedPassword;
    }

    private static String generateRandomPassword(int length) {
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            sb.append(BOOTSTRAP_ALPHABET[RANDOM.nextInt(BOOTSTRAP_ALPHABET.length)]);
        }
        return sb.toString();
    }

    @Inject
    public UserBootstrap(PasswordService passwordService) {
        this.passwordService = passwordService;
    }
}

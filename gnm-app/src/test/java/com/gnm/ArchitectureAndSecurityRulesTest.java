package com.gnm;

import static org.junit.jupiter.api.Assertions.assertTrue;

import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.domain.JavaMethod;
import com.tngtech.archunit.core.domain.JavaParameter;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.persistence.Entity;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.PATCH;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import java.lang.annotation.Annotation;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class ArchitectureAndSecurityRulesTest {

    private static final Set<String> PERMIT_ALL_ALLOWLIST =
            Set.of(
                    "com.gnm.resource.LocalAuthResource.login",
                    "com.gnm.resource.SettingsResource.getPublicOidcSettings",
                    "com.gnm.resource.VersionResource.getVersion");

    private static final List<Class<? extends Annotation>> HTTP_METHODS =
            List.of(GET.class, POST.class, PUT.class, DELETE.class, PATCH.class);

    @Test
    void jaxRsResourcesEnforceSecurityDtoBoundariesAndConcurrencyInvariants() {
        JavaClasses mainClasses =
                new ClassFileImporter()
                        .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
                        .importPackages("com.gnm");

        List<String> violations = new ArrayList<>();

        for (JavaClass clazz : mainClasses) {
            boolean isResource = clazz.isAnnotatedWith(Path.class);
            boolean classSecured =
                    clazz.isAnnotatedWith(RolesAllowed.class)
                            || clazz.isAnnotatedWith(io.quarkus.security.Authenticated.class);

            if (isResource) {
                for (JavaMethod method : clazz.getMethods()) {
                    boolean isHttpMethod = HTTP_METHODS.stream().anyMatch(method::isAnnotatedWith);
                    if (!isHttpMethod) {
                        continue;
                    }
                    String fqn = clazz.getName() + "." + method.getName();
                    boolean methodSecured =
                            method.isAnnotatedWith(RolesAllowed.class)
                                    || method.isAnnotatedWith(
                                            io.quarkus.security.Authenticated.class);
                    boolean isPermitAll = method.isAnnotatedWith(PermitAll.class);

                    if (isPermitAll && !PERMIT_ALL_ALLOWLIST.contains(fqn)) {
                        violations.add("@PermitAll outside allowlist: " + fqn);
                    }
                    if (!classSecured && !methodSecured && !isPermitAll) {
                        violations.add("Unsecured JAX-RS endpoint (default-deny): " + fqn);
                    }

                    if (method.getRawReturnType().isAnnotatedWith(Entity.class)) {
                        violations.add("JAX-RS returns @Entity directly: " + fqn);
                    }
                    for (JavaParameter param : method.getParameters()) {
                        if (param.getRawType().isAnnotatedWith(Entity.class)) {
                            violations.add(
                                    "JAX-RS accepts @Entity parameter directly: "
                                            + fqn
                                            + " -> "
                                            + param.getRawType().getSimpleName());
                        }
                    }
                }
            }

            if (clazz.isAnnotatedWith(PermitAll.class)) {
                violations.add(
                        "@PermitAll must not be placed on resource class: " + clazz.getName());
            }

            clazz.getAccessesFromSelf()
                    .forEach(
                            access -> {
                                String targetOwner = access.getTargetOwner().getName();
                                String targetName = access.getTarget().getName();
                                if ("java.lang.System".equals(targetOwner)
                                        && "exit".equals(targetName)) {
                                    violations.add(
                                            "Forbidden System.exit call in " + clazz.getName());
                                }
                                if (targetOwner.startsWith("javax.naming.")) {
                                    violations.add("Forbidden JNDI usage in " + clazz.getName());
                                }
                                if ("io.quarkus.runtime.LaunchMode".equals(targetOwner)) {
                                    violations.add(
                                            "Forbidden LaunchMode branch in " + clazz.getName());
                                }
                                if ("java.util.concurrent.ThreadPoolExecutor".equals(targetOwner)
                                        || "org.eclipse.microprofile.context.ManagedExecutor"
                                                .equals(targetOwner)) {
                                    violations.add(
                                            "Forbidden executor type "
                                                    + targetOwner
                                                    + " in "
                                                    + clazz.getName());
                                }
                                if ("java.util.concurrent.Executors".equals(targetOwner)
                                        && ("newCachedThreadPool".equals(targetName)
                                                || "newFixedThreadPool".equals(targetName)
                                                || "newScheduledThreadPool".equals(targetName))) {
                                    violations.add(
                                            "Forbidden thread pool "
                                                    + targetName
                                                    + " in "
                                                    + clazz.getName());
                                }
                            });
        }

        assertTrue(
                violations.isEmpty(),
                "Architectural/Security invariant violations found:\n - "
                        + String.join("\n - ", violations));
    }
}

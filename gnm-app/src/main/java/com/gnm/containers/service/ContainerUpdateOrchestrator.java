package com.gnm.containers.service;

import com.gnm.containers.changelog.ChangelogService;
import com.gnm.containers.model.ContainerAvailableUpdate;
import com.gnm.containers.model.ContainerEnvironment;
import com.gnm.containers.model.ContainerPinPolicy;
import com.gnm.containers.model.ContainerRegistryCredential;
import com.gnm.containers.model.ContainerSource;
import com.gnm.containers.model.ContainerSourceType;
import com.gnm.containers.model.ContainerUpdateType;
import com.gnm.containers.model.ContainerWorkload;
import com.gnm.containers.model.TlsVerificationStatus;
import com.gnm.containers.provider.ContainerSourceProvider;
import com.gnm.containers.provider.ImageReferenceParser;
import com.gnm.containers.provider.PortainerSourceProvider;
import com.gnm.containers.tls.TlsTrustService;
import com.gnm.containers.tls.UntrustedTlsCertificateException;
import com.gnm.notify.NotificationDispatcher;
import com.gnm.notify.NotificationMessage;
import com.gnm.pkgmgmt.client.PkgWorkerClient;
import com.gnm.pkgmgmt.client.dto.OciWorkerDtos;
import com.gnm.pkgmgmt.schedule.CronScheduleCalculator;
import com.gnm.service.VaultEngine;
import io.quarkus.narayana.jta.QuarkusTransaction;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import org.jboss.logging.Logger;

/**
 * Orchestrates container workload discovery, OCI registry update checks via {@code gnm-pkg-worker},
 * upstream release note aggregation, and deduplicated summary notifications.
 */
@ApplicationScoped
public class ContainerUpdateOrchestrator {

    private static final Logger LOG = Logger.getLogger(ContainerUpdateOrchestrator.class);
    private static final int MAX_CONCURRENT_OCI_CHECKS = 6;

    private final PortainerSourceProvider portainerProvider;
    private final PkgWorkerClient pkgWorkerClient;
    private final ChangelogService changelogService;
    private final TlsTrustService tlsTrustService;
    private final VaultEngine vaultEngine;
    private final CronScheduleCalculator cronScheduleCalculator;
    private final NotificationDispatcher notificationDispatcher;

    @Inject
    public ContainerUpdateOrchestrator(
            PortainerSourceProvider portainerProvider,
            PkgWorkerClient pkgWorkerClient,
            ChangelogService changelogService,
            TlsTrustService tlsTrustService,
            VaultEngine vaultEngine,
            CronScheduleCalculator cronScheduleCalculator,
            NotificationDispatcher notificationDispatcher) {
        this.portainerProvider = portainerProvider;
        this.pkgWorkerClient = pkgWorkerClient;
        this.changelogService = changelogService;
        this.tlsTrustService = tlsTrustService;
        this.vaultEngine = vaultEngine;
        this.cronScheduleCalculator = cronScheduleCalculator;
        this.notificationDispatcher = notificationDispatcher;
    }

    public record ScanSummary(
            UUID sourceId,
            String sourceName,
            TlsVerificationStatus tlsStatus,
            int environmentsDiscovered,
            int workloadsScanned,
            int updatesFound,
            int newlyNotifiedUpdates,
            String error) {}

    public ScanSummary scanSource(UUID sourceId) {
        ContainerSource source =
                QuarkusTransaction.requiringNew()
                        .call(() -> ContainerSource.<ContainerSource>findById(sourceId));
        if (source == null) {
            throw new IllegalArgumentException("Container source not found: " + sourceId);
        }
        if (source.sourceType != ContainerSourceType.PORTAINER) {
            return new ScanSummary(
                    source.id,
                    source.name,
                    source.tlsStatus,
                    0,
                    0,
                    0,
                    0,
                    "Source type " + source.sourceType + " is not yet implemented");
        }

        long startedAtMs = System.currentTimeMillis();
        LOG.infof("Starting container image scan for source '%s' (%s)", source.name, source.id);

        List<ContainerSourceProvider.DiscoveredEnvironment> discoveredEnvs;
        try {
            discoveredEnvs = portainerProvider.discoverEnvironments(source);
        } catch (Exception e) {
            return handleSourceFailure(source.id, source.name, e);
        }

        List<ContainerEnvironment> persistedEnvs =
                QuarkusTransaction.requiringNew()
                        .call(() -> reconcileEnvironments(source.id, discoveredEnvs));

        int totalWorkloads = 0;
        int totalUpdates = 0;
        List<String> newlyNotifiedDescriptions = new ArrayList<>();
        Semaphore concurrencyLimit = new Semaphore(MAX_CONCURRENT_OCI_CHECKS);

        for (ContainerEnvironment env : persistedEnvs) {
            List<ContainerSourceProvider.DiscoveredWorkload> discoveredWorkloads;
            try {
                discoveredWorkloads = portainerProvider.discoverWorkloads(source, env);
            } catch (Exception e) {
                LOG.warnf(
                        "Failed to list workloads for environment %s (%s): %s",
                        env.name, env.externalId, e.getMessage());
                continue;
            }

            List<ContainerWorkload> persistedWorkloads =
                    QuarkusTransaction.requiringNew()
                            .call(() -> reconcileWorkloads(env.id, discoveredWorkloads));
            totalWorkloads += persistedWorkloads.size();
            LOG.infof(
                    "Discovered %d container(s) in environment '%s' of source '%s'",
                    persistedWorkloads.size(), env.name, source.name);

            List<ContainerWorkload> activeWorkloads = new ArrayList<>();
            for (ContainerWorkload workload : persistedWorkloads) {
                if (workload.pinPolicy == ContainerPinPolicy.IGNORED) {
                    QuarkusTransaction.requiringNew()
                            .run(() -> ContainerAvailableUpdate.delete("workload.id", workload.id));
                } else {
                    activeWorkloads.add(workload);
                }
            }

            try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
                List<Future<WorkloadCheckResult>> futures = new ArrayList<>(activeWorkloads.size());
                for (ContainerWorkload workload : activeWorkloads) {
                    futures.add(
                            executor.submit(
                                    () -> {
                                        concurrencyLimit.acquire();
                                        try {
                                            return checkSingleWorkload(env.name, workload);
                                        } finally {
                                            concurrencyLimit.release();
                                        }
                                    }));
                }
                for (Future<WorkloadCheckResult> future : futures) {
                    try {
                        WorkloadCheckResult checkResult = future.get();
                        if (checkResult.updateAvailable()) {
                            totalUpdates++;
                            if (checkResult.notificationLine() != null) {
                                newlyNotifiedDescriptions.add(checkResult.notificationLine());
                            }
                        }
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        break;
                    } catch (Exception e) {
                        LOG.warnf("Concurrent workload check failed: %s", e.getMessage());
                    }
                }
            }
        }

        LOG.infof(
                "Completed container image scan for '%s' in %dms: %d env(s), %d workload(s), %d"
                        + " update(s) (%d new)",
                source.name,
                System.currentTimeMillis() - startedAtMs,
                persistedEnvs.size(),
                totalWorkloads,
                totalUpdates,
                newlyNotifiedDescriptions.size());

        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            ContainerSource s = ContainerSource.findById(sourceId);
                            if (s != null) {
                                s.tlsStatus = TlsVerificationStatus.TRUSTED;
                                s.lastError = null;
                                s.lastCheckedAt = Instant.now();
                                s.nextRunAt =
                                        cronScheduleCalculator.nextExecution(
                                                s.cronSchedule, "UTC", Instant.now());
                                s.updatedAt = Instant.now();
                                s.persist();
                            }
                        });

        if (!newlyNotifiedDescriptions.isEmpty()) {
            String summaryMsg =
                    "Discovered "
                            + newlyNotifiedDescriptions.size()
                            + " new container image update(s) in "
                            + source.name
                            + ":\n- "
                            + String.join("\n- ", newlyNotifiedDescriptions);
            notificationDispatcher.dispatchAsync(
                    new NotificationMessage(
                            "CONTAINER_UPDATES_AVAILABLE",
                            "INFO",
                            "Container Image Updates Available (" + source.name + ")",
                            summaryMsg,
                            null,
                            Instant.now()));
        }

        return new ScanSummary(
                source.id,
                source.name,
                TlsVerificationStatus.TRUSTED,
                persistedEnvs.size(),
                totalWorkloads,
                totalUpdates,
                newlyNotifiedDescriptions.size(),
                null);
    }

    private record WorkloadCheckResult(boolean updateAvailable, String notificationLine) {
        static WorkloadCheckResult none() {
            return new WorkloadCheckResult(false, null);
        }

        static WorkloadCheckResult alreadyNotified() {
            return new WorkloadCheckResult(true, null);
        }

        static WorkloadCheckResult notifyWith(String line) {
            return new WorkloadCheckResult(true, line);
        }
    }

    private WorkloadCheckResult checkSingleWorkload(String envName, ContainerWorkload workload) {
        ImageReferenceParser.ParsedImage parsed =
                ImageReferenceParser.parse(workload.imageReference);
        OciWorkerDtos.RegistryAuth auth = loadRegistryAuth(parsed.registryHost());
        List<String> trustedPems = loadTrustedPemsForRegistry(parsed.registryHost());

        OciWorkerDtos.OciCheckUpdatesResponse ociResp;
        try {
            ociResp =
                    pkgWorkerClient.checkOciUpdates(
                            new OciWorkerDtos.OciCheckUpdatesRequest(
                                    workload.imageReference,
                                    workload.imageTag,
                                    workload.imageDigest,
                                    workload.pinPolicy.name(),
                                    false,
                                    auth,
                                    trustedPems));
        } catch (Exception e) {
            LOG.warnf(
                    "OCI check failed for workload %s (%s): %s",
                    workload.name, workload.imageReference, e.getMessage());
            return WorkloadCheckResult.none();
        }

        if (ociResp == null || !ociResp.updateAvailable()) {
            QuarkusTransaction.requiringNew()
                    .run(() -> ContainerAvailableUpdate.delete("workload.id", workload.id));
            return WorkloadCheckResult.none();
        }

        String effectiveTarget =
                ociResp.targetVersion() != null && !ociResp.targetVersion().isBlank()
                        ? ociResp.targetVersion()
                        : ociResp.targetTag();
        if (workload.ignoredTargetVersion != null
                && workload.ignoredTargetVersion.equalsIgnoreCase(effectiveTarget)) {
            return WorkloadCheckResult.none();
        }

        String ociSourceUrl =
                workload.ociSourceUrl != null && !workload.ociSourceUrl.isBlank()
                        ? workload.ociSourceUrl
                        : ociResp.ociSourceUrl();
        String currentVer =
                workload.currentVersion != null && !workload.currentVersion.isBlank()
                        ? workload.currentVersion
                        : ociResp.currentVersion();

        ChangelogService.ChangelogResult changelog =
                changelogService.fetchChangelog(
                        workload.imageRepository, ociSourceUrl, currentVer, effectiveTarget);

        String targetKey =
                ociResp.targetTag()
                        + "@"
                        + (ociResp.targetDigest() != null ? ociResp.targetDigest() : "");

        boolean shouldNotify =
                QuarkusTransaction.requiringNew()
                        .call(
                                () -> {
                                    ContainerWorkload managedWorkload =
                                            ContainerWorkload.findById(workload.id);
                                    if (managedWorkload == null) {
                                        return false;
                                    }
                                    if (ociSourceUrl != null
                                            && managedWorkload.ociSourceUrl == null) {
                                        managedWorkload.ociSourceUrl = ociSourceUrl;
                                        managedWorkload.persist();
                                    }
                                    ContainerAvailableUpdate existing =
                                            ContainerAvailableUpdate.find(
                                                            "workload.id", workload.id)
                                                    .firstResult();
                                    boolean isNewNotification =
                                            existing == null
                                                    || !targetKey.equals(existing.notifiedTarget);
                                    if (existing == null) {
                                        existing = new ContainerAvailableUpdate();
                                        existing.workload = managedWorkload;
                                    }
                                    existing.currentTag = workload.imageTag;
                                    existing.currentVersion = currentVer;
                                    existing.currentDigest = workload.imageDigest;
                                    existing.targetTag = ociResp.targetTag();
                                    existing.targetVersion = effectiveTarget;
                                    existing.targetDigest = ociResp.targetDigest();
                                    existing.updateType = parseUpdateType(ociResp.updateType());
                                    existing.repoUrl = changelog.repoUrl();
                                    existing.changelogUrl = changelog.changelogUrl();
                                    existing.releaseNotesMarkdown =
                                            changelog.releaseNotesMarkdown();
                                    existing.notifiedTarget = targetKey;
                                    existing.checkedAt = Instant.now();
                                    existing.persist();
                                    return isNewNotification;
                                });

        if (!shouldNotify) {
            return WorkloadCheckResult.alreadyNotified();
        }
        return WorkloadCheckResult.notifyWith(
                envName
                        + "/"
                        + workload.name
                        + " ("
                        + workload.imageRepository
                        + ": "
                        + workload.imageTag
                        + " -> "
                        + ociResp.targetTag()
                        + " ["
                        + ociResp.updateType()
                        + "])");
    }

    private ScanSummary handleSourceFailure(UUID sourceId, String sourceName, Exception e) {
        Optional<UntrustedTlsCertificateException> untrusted =
                TlsTrustService.findUntrustedCertCause(e);
        if (untrusted.isPresent()) {
            TlsTrustService.PeerCertificateInfo cert = untrusted.get().getPeerCertificate();
            QuarkusTransaction.requiringNew()
                    .run(
                            () -> {
                                ContainerSource s = ContainerSource.findById(sourceId);
                                if (s != null) {
                                    s.tlsStatus = TlsVerificationStatus.UNTRUSTED_CERT;
                                    s.untrustedCertFingerprint = cert.sha256Fingerprint();
                                    s.untrustedCertSubject = cert.subjectDn();
                                    s.untrustedCertIssuer = cert.issuerDn();
                                    s.untrustedCertSans = cert.sans();
                                    s.untrustedCertNotBefore = cert.notBefore();
                                    s.untrustedCertNotAfter = cert.notAfter();
                                    s.lastError = untrusted.get().getMessage();
                                    s.lastCheckedAt = Instant.now();
                                    s.updatedAt = Instant.now();
                                    s.persist();
                                }
                            });
            return new ScanSummary(
                    sourceId,
                    sourceName,
                    TlsVerificationStatus.UNTRUSTED_CERT,
                    0,
                    0,
                    0,
                    0,
                    untrusted.get().getMessage());
        }

        String msg = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            ContainerSource s = ContainerSource.findById(sourceId);
                            if (s != null) {
                                s.tlsStatus = TlsVerificationStatus.ERROR;
                                s.lastError = msg;
                                s.lastCheckedAt = Instant.now();
                                s.updatedAt = Instant.now();
                                s.persist();
                            }
                        });
        return new ScanSummary(sourceId, sourceName, TlsVerificationStatus.ERROR, 0, 0, 0, 0, msg);
    }

    private List<ContainerEnvironment> reconcileEnvironments(
            UUID sourceId, List<ContainerSourceProvider.DiscoveredEnvironment> discovered) {
        ContainerSource source = ContainerSource.findById(sourceId);
        List<ContainerEnvironment> persisted = new ArrayList<>();
        Set<String> seenExternalIds = new HashSet<>();
        Instant now = Instant.now();
        for (ContainerSourceProvider.DiscoveredEnvironment d : discovered) {
            seenExternalIds.add(d.externalId());
            ContainerEnvironment env =
                    ContainerEnvironment.find(
                                    "source.id = ?1 and externalId = ?2", sourceId, d.externalId())
                            .firstResult();
            if (env == null) {
                env = new ContainerEnvironment();
                env.source = source;
                env.externalId = d.externalId();
            }
            env.name = d.name();
            env.environmentType = d.environmentType();
            env.endpointUrl = d.endpointUrl();
            env.lastSeenAt = now;
            env.persist();
            persisted.add(env);
        }
        List<ContainerEnvironment> existing = ContainerEnvironment.list("source.id", sourceId);
        for (ContainerEnvironment env : existing) {
            if (!seenExternalIds.contains(env.externalId)) {
                env.delete();
            }
        }
        return persisted;
    }

    private List<ContainerWorkload> reconcileWorkloads(
            UUID envId, List<ContainerSourceProvider.DiscoveredWorkload> discovered) {
        ContainerEnvironment env = ContainerEnvironment.findById(envId);
        List<ContainerWorkload> persisted = new ArrayList<>();
        Set<String> seenExternalIds = new HashSet<>();
        Instant now = Instant.now();
        for (ContainerSourceProvider.DiscoveredWorkload d : discovered) {
            seenExternalIds.add(d.externalId());
            ContainerWorkload w =
                    ContainerWorkload.find(
                                    "environment.id = ?1 and externalId = ?2",
                                    envId,
                                    d.externalId())
                            .firstResult();
            if (w == null) {
                w = new ContainerWorkload();
                w.environment = env;
                w.externalId = d.externalId();
            }
            w.name = d.name();
            w.namespace = d.namespace();
            w.workloadKind = d.workloadKind();
            w.imageReference = d.imageReference();
            w.imageRepository = d.imageRepository();
            w.imageTag = d.imageTag();
            w.imageDigest = d.imageDigest();
            w.currentVersion = d.currentVersion();
            if (d.ociSourceUrl() != null && !d.ociSourceUrl().isBlank()) {
                w.ociSourceUrl = d.ociSourceUrl();
            }
            w.state = d.state();
            w.lastSeenAt = now;
            w.persist();
            persisted.add(w);
        }
        List<ContainerWorkload> existing = ContainerWorkload.list("environment.id", envId);
        for (ContainerWorkload w : existing) {
            if (!seenExternalIds.contains(w.externalId)) {
                w.delete();
            }
        }
        return persisted;
    }

    private OciWorkerDtos.RegistryAuth loadRegistryAuth(String registryHost) {
        if (vaultEngine == null || !vaultEngine.isUnsealed() || registryHost == null) {
            return null;
        }
        return QuarkusTransaction.requiringNew()
                .call(
                        () -> {
                            ContainerRegistryCredential cred =
                                    ContainerRegistryCredential.find(
                                                    "registryHost = ?1 and enabled = true",
                                                    registryHost.toLowerCase())
                                            .firstResult();
                            if (cred == null
                                    || cred.encryptedSecret == null
                                    || cred.secretNonce == null) {
                                return null;
                            }
                            byte[] secret =
                                    vaultEngine.decrypt(cred.encryptedSecret, cred.secretNonce);
                            try {
                                return new OciWorkerDtos.RegistryAuth(
                                        cred.username, new String(secret, StandardCharsets.UTF_8));
                            } finally {
                                Arrays.fill(secret, (byte) 0);
                            }
                        });
    }

    private List<String> loadTrustedPemsForRegistry(String registryHost) {
        if (registryHost == null || registryHost.isBlank()) {
            return List.of();
        }
        try {
            String host = registryHost;
            int port = 443;
            int colon = registryHost.lastIndexOf(':');
            if (colon > 0) {
                host = registryHost.substring(0, colon);
                port = Integer.parseInt(registryHost.substring(colon + 1));
            }
            String finalHost = host;
            int finalPort = port;
            return QuarkusTransaction.requiringNew()
                    .call(() -> tlsTrustService.getTrustedPemsForHost(finalHost, finalPort));
        } catch (Exception e) {
            return List.of();
        }
    }

    private static ContainerUpdateType parseUpdateType(String raw) {
        if (raw == null) {
            return ContainerUpdateType.DIGEST;
        }
        try {
            return ContainerUpdateType.valueOf(raw.trim().toUpperCase());
        } catch (Exception e) {
            return ContainerUpdateType.DIGEST;
        }
    }
}

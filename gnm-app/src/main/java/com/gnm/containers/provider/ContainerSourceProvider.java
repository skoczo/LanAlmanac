package com.gnm.containers.provider;

import com.gnm.containers.model.ContainerEnvironment;
import com.gnm.containers.model.ContainerSource;
import com.gnm.containers.model.ContainerSourceType;
import com.gnm.containers.model.TlsVerificationStatus;
import com.gnm.containers.tls.TlsTrustService;
import java.util.List;

/**
 * Pluggable contract for discovering container environments and workloads from an orchestrator
 * (Portainer in v1, Kubernetes in Phase 2).
 */
public interface ContainerSourceProvider {

    ContainerSourceType supportedType();

    ConnectionTestResult testConnection(ContainerSource source);

    List<DiscoveredEnvironment> discoverEnvironments(ContainerSource source);

    List<DiscoveredWorkload> discoverWorkloads(
            ContainerSource source, ContainerEnvironment environment);

    record ConnectionTestResult(
            boolean ok,
            TlsVerificationStatus tlsStatus,
            String message,
            int environmentCount,
            TlsTrustService.PeerCertificateInfo untrustedCertificate) {
        public static ConnectionTestResult success(int environmentCount) {
            return new ConnectionTestResult(
                    true,
                    TlsVerificationStatus.TRUSTED,
                    "Connected (" + environmentCount + " environments discovered)",
                    environmentCount,
                    null);
        }

        public static ConnectionTestResult untrusted(TlsTrustService.PeerCertificateInfo cert) {
            return new ConnectionTestResult(
                    false,
                    TlsVerificationStatus.UNTRUSTED_CERT,
                    "Connection blocked: untrusted TLS certificate ("
                            + cert.sha256Fingerprint()
                            + ")",
                    0,
                    cert);
        }

        public static ConnectionTestResult error(String message) {
            return new ConnectionTestResult(false, TlsVerificationStatus.ERROR, message, 0, null);
        }
    }

    record DiscoveredEnvironment(
            String externalId, String name, String environmentType, String endpointUrl) {}

    record DiscoveredWorkload(
            String externalId,
            String name,
            String namespace,
            String workloadKind,
            String imageReference,
            String imageRepository,
            String imageTag,
            String imageDigest,
            String currentVersion,
            String ociSourceUrl,
            String state) {}
}

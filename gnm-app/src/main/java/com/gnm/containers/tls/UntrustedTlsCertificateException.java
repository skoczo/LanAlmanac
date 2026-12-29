package com.gnm.containers.tls;

import java.security.cert.CertificateException;

public class UntrustedTlsCertificateException extends CertificateException {

    private final TlsTrustService.PeerCertificateInfo peerCertificate;

    public UntrustedTlsCertificateException(
            String message, TlsTrustService.PeerCertificateInfo peerCertificate, Throwable cause) {
        super(message, cause);
        this.peerCertificate = peerCertificate;
    }

    public TlsTrustService.PeerCertificateInfo getPeerCertificate() {
        return peerCertificate;
    }
}

package com.gnm.pkgmgmt.client;

import jakarta.enterprise.context.ApplicationScoped;
import java.util.function.Supplier;
import org.eclipse.microprofile.faulttolerance.Bulkhead;
import org.eclipse.microprofile.faulttolerance.CircuitBreaker;
import org.eclipse.microprofile.faulttolerance.Retry;

/**
 * Fault-tolerant executor for strictly idempotent worker control-plane probes such as {@code GET
 * /v1/health}. Never wraps non-idempotent {@code /v1/patch/execute} or {@code HOST_KEY_MISMATCH}
 * paths.
 */
@ApplicationScoped
public class PkgWorkerHealthDelegate {

    public static boolean isTransientWorkerError(Throwable t) {
        return t instanceof PkgWorkerException pwe && pwe.httpStatus() >= 500;
    }

    @Bulkhead(8)
    @Retry(maxRetries = 2, delay = 25, retryOn = PkgWorkerException.class)
    @CircuitBreaker(
            requestVolumeThreshold = 4,
            failureRatio = 0.5,
            delay = 15000,
            failOn = PkgWorkerException.class)
    public <T> T executeIdempotentGet(Supplier<T> supplier) {
        return supplier.get();
    }
}

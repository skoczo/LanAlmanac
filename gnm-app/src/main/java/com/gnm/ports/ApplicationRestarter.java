package com.gnm.ports;

/** Seam for triggering controlled application shutdown/restart after restore operations. */
@FunctionalInterface
public interface ApplicationRestarter {

    void requestRestart();
}

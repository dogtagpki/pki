// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa;

/**
 * Reports that a CAA issuance gate has observed shutdown and cannot permit
 * submission. Both enabled and disabled gates use this exception, whether
 * closure is detected before evaluation or by a retained submission guard.
 *
 * This lifecycle failure does not describe CAA policy or DNS failure. No
 * evaluation decision is required because shutdown can precede evaluation.
 * The host must block submission and handle service availability separately
 * from a CAA approval refusal.
 */
public final class CAAGateClosedException extends IllegalStateException {
    private static final long serialVersionUID = 1L;

    public CAAGateClosedException() {
        super("CAA issuance gate is closed");
    }
}

// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa;

import org.dogtagpki.acme.caa.CAAIssuanceGate.RejectionReason;

/**
 * Reports why the gate refused submission, retaining the evaluation decision.
 * The consuming subsystem maps this refusal into its protocol's error response.
 * A decision may say ALLOW while expiry or cancellation blocks handoff.
 * Gate shutdown is reported separately through CAAGateClosedException.
 */
public final class CAAApprovalException extends Exception {
    private static final long serialVersionUID = 1L;
    private final CAADecision decision;
    private final RejectionReason reason;

    CAAApprovalException(CAADecision decision, RejectionReason reason) {
        super("CAA authorization did not permit issuance: " + reason);
        this.decision = decision;
        this.reason = reason;
    }

    public CAADecision decision() {
        return decision;
    }

    public RejectionReason reason() {
        return reason;
    }
}

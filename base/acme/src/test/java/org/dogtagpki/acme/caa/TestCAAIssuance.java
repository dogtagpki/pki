// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.caa;

import java.util.concurrent.Callable;

/**
 * Test helper representing the consuming subsystem's check-then-submit flow.
 * It lets gate tests verify whether the issuer is reached after CAA evaluation,
 * and whether failures prevent that submission. It supplies no additional
 * authorization logic and does not perform enrollment or signing; actual
 * subsystem integration must call the gate before its own issuer.
 */
public final class TestCAAIssuance {
    private TestCAAIssuance() {
    }

    public static <T> T submit(CAAIssuanceGate gate, CAARequest request,
            Callable<T> submission) throws Exception {
        CAAIssuanceGate.SubmissionCheck checked = gate.check(request);
        // Model the issuer's final handoff after any intervening preparation.
        checked.checkStillValidBeforeSubmission();
        return submission.call();
    }
}

package com.secureauth.mfa.web;

import java.util.List;

public record MfaRecoveryCodesResponse(List<String> recoveryCodes) {

    public MfaRecoveryCodesResponse {
        recoveryCodes = List.copyOf(recoveryCodes);
    }
}

package com.secureauth.mfa;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;
import java.util.Locale;

/**
 * Second factor supplied for a sensitive MFA operation.
 */
public enum MfaFactor {
    TOTP,
    RECOVERY;

    @JsonCreator
    public static MfaFactor from(String value) {
        if (value == null || value.isBlank()) {
            return TOTP;
        }
        return switch (value.trim().toLowerCase(Locale.ROOT)) {
            case "totp" -> TOTP;
            case "recovery" -> RECOVERY;
            default -> throw new IllegalArgumentException("Unknown MFA factor");
        };
    }

    @JsonValue
    public String jsonValue() {
        return name().toLowerCase(Locale.ROOT);
    }
}

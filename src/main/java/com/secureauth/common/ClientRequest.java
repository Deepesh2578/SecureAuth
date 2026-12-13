package com.secureauth.common;

import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Per-request client metadata used for rate-limit keys and audit records.
 *
 * <p>The client address is resolved by {@link ClientIpResolver}. Forwarded headers are
 * considered only when the direct peer is an explicitly configured trusted proxy.</p>
 */
public record ClientRequest(String ipAddress, String userAgent, String correlationId) {

    public static final String CORRELATION_ID_HEADER = "X-Request-Id";
    public static final String CORRELATION_ID_ATTRIBUTE =
            ClientRequest.class.getName() + ".correlationId";

    private static final int MAX_IP_LENGTH = 45;
    private static final int MAX_USER_AGENT_LENGTH = 512;
    private static final Pattern CORRELATION_ID = Pattern.compile("[A-Za-z0-9._-]{1,64}");

    public ClientRequest {
        ipAddress = truncate(ipAddress, MAX_IP_LENGTH);
        userAgent = truncate(userAgent, MAX_USER_AGENT_LENGTH);
        correlationId = resolveCorrelationId(correlationId);
    }

    /**
     * Returns a safe correlation id, generating a random one when the supplied value is
     * missing or contains characters that are not suitable for headers and audit columns.
     */
    public static String resolveCorrelationId(String supplied) {
        if (supplied == null) {
            return UUID.randomUUID().toString();
        }
        String candidate = supplied.strip();
        return CORRELATION_ID.matcher(candidate).matches()
                ? candidate
                : UUID.randomUUID().toString();
    }

    public static boolean isValidCorrelationId(String value) {
        return value != null && CORRELATION_ID.matcher(value).matches();
    }

    public String rateLimitIp() {
        return ipAddress == null ? "unknown" : ipAddress;
    }

    private static String truncate(String value, int maximumLength) {
        if (value == null) {
            return null;
        }
        String trimmed = value.strip();
        if (trimmed.isEmpty()) {
            return null;
        }
        return trimmed.length() <= maximumLength ? trimmed : trimmed.substring(0, maximumLength);
    }
}

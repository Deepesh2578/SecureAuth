package com.secureauth.infrastructure;

/**
 * Outcome of one rate-limit check.
 *
 * @param allowed whether the request may proceed
 * @param remaining requests left in the current window (never negative)
 * @param retryAfterSeconds seconds until the window resets; at least one
 */
public record RateLimitDecision(boolean allowed, long remaining, long retryAfterSeconds) {

    public RateLimitDecision {
        remaining = Math.max(0, remaining);
        retryAfterSeconds = Math.max(1, retryAfterSeconds);
    }
}

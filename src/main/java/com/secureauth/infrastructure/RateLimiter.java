package com.secureauth.infrastructure;

import java.time.Duration;

/**
 * Atomic fixed-window rate limiting. Implementations must count every call, including
 * rejected ones, so repeated abuse cannot reset the window.
 */
@FunctionalInterface
public interface RateLimiter {

    RateLimitDecision acquire(String key, int limit, Duration window);
}

package com.secureauth.config.properties;

/**
 * Selects the authoritative forwarding header used for client-IP resolution.
 *
 * <p>Forwarding headers are considered only when the direct socket peer is a configured
 * trusted proxy. The policy controls what happens when both {@code Forwarded} and
 * {@code X-Forwarded-For} are present.</p>
 */
public enum ForwardedHeaderPolicy {

    /**
     * Use a forwarding header only when it is the sole header present, or when both headers
     * resolve to the same validated chain. Otherwise the resolver safely falls back to the
     * direct socket peer and never trusts the unvalidated chain.
     */
    REJECT_AMBIGUOUS,

    /** Trust only {@code X-Forwarded-For}; ignore {@code Forwarded}. */
    X_FORWARDED_FOR,

    /** Trust only {@code Forwarded}; ignore {@code X-Forwarded-For}. */
    FORWARDED
}

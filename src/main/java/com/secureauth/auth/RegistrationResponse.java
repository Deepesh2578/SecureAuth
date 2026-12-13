package com.secureauth.auth;

/**
 * Uniform registration acknowledgement. Returned for new and duplicate addresses so the
 * endpoint cannot be used to enumerate accounts.
 */
public record RegistrationResponse(String message) {
}

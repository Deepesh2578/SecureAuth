package com.secureauth.common;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Small hashing helpers for non-reversible correlation keys and opaque-token digests.
 */
public final class Sha256 {

    private Sha256() {
    }

    public static String hex(String value) {
        return HexFormat.of().formatHex(bytes(value));
    }

    public static byte[] bytes(String value) {
        Objects.requireNonNull(value, "value");
        return digest(value.getBytes(StandardCharsets.UTF_8));
    }

    public static byte[] digest(byte[] value) {
        Objects.requireNonNull(value, "value");
        try {
            return MessageDigest.getInstance("SHA-256").digest(value);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is not available", ex);
        }
    }
}

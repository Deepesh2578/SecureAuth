package com.secureauth.security.jwt;

import com.secureauth.config.properties.JwtProperties;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Base64;
import org.springframework.stereotype.Component;

/**
 * Loads the RS256 signing key once at startup and derives the verification key from it.
 *
 * <p>Only unencrypted PKCS#8 PEM private keys are accepted. Key material is never
 * written to logs. A key smaller than 2048 bits is rejected.</p>
 */
@Component
public class JwtKeyProvider {

    private static final String PKCS8_HEADER = "-----BEGIN PRIVATE KEY-----";
    private static final String PKCS8_FOOTER = "-----END PRIVATE KEY-----";
    private static final int MINIMUM_RSA_KEY_BITS = 2048;

    private final String keyId;
    private final PrivateKey privateKey;
    private final PublicKey publicKey;

    public JwtKeyProvider(JwtProperties properties) {
        this.keyId = properties.keyId();
        Path path = properties.privateKeyPath();
        this.privateKey = loadPrivateKey(path);
        this.publicKey = derivePublicKey(privateKey);
    }

    private static PrivateKey loadPrivateKey(Path path) {
        String pem;
        try {
            pem = Files.readString(path, StandardCharsets.US_ASCII);
        } catch (IOException ex) {
            throw new IllegalStateException("Unable to read JWT private key at " + path, ex);
        }
        return parsePkcs8(pem, path);
    }

    private static PrivateKey parsePkcs8(String pem, Path path) {
        String normalized = pem.strip();
        if (!normalized.startsWith(PKCS8_HEADER) || !normalized.endsWith(PKCS8_FOOTER)) {
            throw new IllegalStateException(
                    "JWT private key at " + path + " must be an unencrypted PKCS#8 PEM (BEGIN PRIVATE KEY)");
        }

        String base64 = normalized
                .substring(PKCS8_HEADER.length(), normalized.length() - PKCS8_FOOTER.length())
                .replaceAll("\\s", "");

        byte[] der;
        try {
            der = Base64.getDecoder().decode(base64);
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException("JWT private key at " + path + " is not valid Base64", ex);
        }

        try {
            PrivateKey key = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
            requireMinimumSize(key, path);
            return key;
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("JWT private key at " + path + " is not a valid RSA PKCS#8 key", ex);
        } finally {
            java.util.Arrays.fill(der, (byte) 0);
        }
    }

    private static void requireMinimumSize(PrivateKey key, Path path) {
        if (!(key instanceof RSAPrivateCrtKey rsaKey)) {
            throw new IllegalStateException("JWT private key at " + path + " must be an RSA key");
        }
        if (rsaKey.getModulus().bitLength() < MINIMUM_RSA_KEY_BITS) {
            throw new IllegalStateException(
                    "JWT private key at " + path + " must be at least " + MINIMUM_RSA_KEY_BITS + " bits");
        }
    }

    private static PublicKey derivePublicKey(PrivateKey privateKey) {
        RSAPrivateCrtKey rsaKey = (RSAPrivateCrtKey) privateKey;
        try {
            return KeyFactory.getInstance("RSA").generatePublic(
                    new RSAPublicKeySpec(rsaKey.getModulus(), rsaKey.getPublicExponent()));
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Unable to derive RSA public key", ex);
        }
    }

    public String keyId() {
        return keyId;
    }

    public PrivateKey privateKey() {
        return privateKey;
    }

    public PublicKey publicKey() {
        return publicKey;
    }
}

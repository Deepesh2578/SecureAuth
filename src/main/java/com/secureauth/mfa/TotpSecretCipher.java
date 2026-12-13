package com.secureauth.mfa;

import com.secureauth.config.properties.CryptoProperties;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Objects;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Component;

/**
 * AES-256-GCM encryption for TOTP shared secrets.
 *
 * <p>Each ciphertext starts with a fresh 12-byte IV and carries a 128-bit authentication
 * tag. The associated data binds the ciphertext to the owning user and key id, so a
 * ciphertext copied to another account fails to decrypt.</p>
 */
@Component
public class TotpSecretCipher {

    private static final int IV_LENGTH = 12;
    private static final int TAG_BITS = 128;
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final SecureRandom RANDOM = new SecureRandom();

    private final SecretKeySpec key;
    private final String keyId;

    public TotpSecretCipher(CryptoProperties properties) {
        Objects.requireNonNull(properties, "properties");
        byte[] decoded = Base64.getDecoder().decode(properties.totpEncKey());
        this.key = new SecretKeySpec(decoded, "AES");
        this.keyId = properties.totpEncKeyId();
    }

    public String keyId() {
        return keyId;
    }

    public byte[] encrypt(UUID userId, byte[] plaintext) {
        Objects.requireNonNull(userId, "userId");
        Objects.requireNonNull(plaintext, "plaintext");

        byte[] iv = new byte[IV_LENGTH];
        RANDOM.nextBytes(iv);
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(associatedData(userId));
            byte[] ciphertext = cipher.doFinal(plaintext);

            byte[] combined = new byte[iv.length + ciphertext.length];
            System.arraycopy(iv, 0, combined, 0, iv.length);
            System.arraycopy(ciphertext, 0, combined, iv.length, ciphertext.length);
            return combined;
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Unable to encrypt TOTP secret", ex);
        }
    }

    public byte[] decrypt(UUID userId, String storedKeyId, byte[] combined) {
        Objects.requireNonNull(userId, "userId");
        Objects.requireNonNull(combined, "combined");

        if (!keyId.equals(storedKeyId)) {
            throw new IllegalStateException("TOTP secret was encrypted with an unknown key id");
        }
        if (combined.length <= IV_LENGTH) {
            throw new IllegalArgumentException("Encrypted TOTP secret is malformed");
        }

        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(
                    Cipher.DECRYPT_MODE,
                    key,
                    new GCMParameterSpec(TAG_BITS, combined, 0, IV_LENGTH));
            cipher.updateAAD(associatedData(userId));
            return cipher.doFinal(combined, IV_LENGTH, combined.length - IV_LENGTH);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Unable to decrypt TOTP secret", ex);
        }
    }

    private byte[] associatedData(UUID userId) {
        return (userId + ":" + keyId).getBytes(StandardCharsets.UTF_8);
    }
}

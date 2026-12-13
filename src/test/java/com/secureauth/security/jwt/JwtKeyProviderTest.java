package com.secureauth.security.jwt;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.secureauth.config.properties.JwtProperties;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.util.Base64;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class JwtKeyProviderTest {

    @TempDir
    private Path tempDir;

    @Test
    void loadsA2048BitPkcs8RsaKey() throws Exception {
        JwtKeyProvider provider = provider(testKeyPath());

        assertThat(provider.keyId()).isEqualTo("test-kid");
        assertThat(provider.privateKey()).isNotNull();
        assertThat(provider.publicKey()).isNotNull();
    }

    @Test
    void rejectsMissingKeyFile() {
        assertThatThrownBy(() -> provider(tempDir.resolve("missing.pem")))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Unable to read");
    }

    @Test
    void rejectsAKeyBelow2048Bits() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024);
        Path weak = writePem("PRIVATE KEY", generator.generateKeyPair()
                .getPrivate()
                .getEncoded());

        assertThatThrownBy(() -> provider(weak))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("at least 2048 bits");
    }

    @Test
    void rejectsPublicKeyMaterial() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        Path publicKey = writePem("PUBLIC KEY", generator.generateKeyPair()
                .getPublic()
                .getEncoded());

        assertThatThrownBy(() -> provider(publicKey))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("unencrypted PKCS#8 PEM");
    }

    @Test
    void rejectsNonRsaPrivateKeys() throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        Path nonRsa = writePem("PRIVATE KEY", pair.getPrivate().getEncoded());

        assertThatThrownBy(() -> provider(nonRsa))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("not a valid RSA PKCS#8 key");
    }

    private static JwtKeyProvider provider(Path path) {
        return new JwtKeyProvider(new JwtProperties(
                "https://issuer.test",
                "test-api",
                "test-kid",
                path,
                Duration.ofMinutes(10),
                Duration.ofSeconds(30)));
    }

    private static Path testKeyPath() throws Exception {
        return Path.of(JwtKeyProviderTest.class
                .getResource("/keys/jwt-test-private.pem")
                .toURI());
    }

    private Path writePem(String type, byte[] der) throws IOException {
        String body = Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der);
        Path path = tempDir.resolve(type.replace(' ', '-') + "-" + UUID.randomUUID() + ".pem");
        Files.writeString(
                path,
                "-----BEGIN " + type + "-----\n" + body + "\n-----END " + type + "-----\n",
                US_ASCII);
        return path;
    }
}

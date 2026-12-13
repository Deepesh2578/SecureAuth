package com.secureauth.token;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.HashSet;
import java.util.Set;
import org.junit.jupiter.api.Test;

class RefreshTokenHasherTest {

    @Test
    void generatesUnpredictableUrlSafeTokens() {
        Set<String> tokens = new HashSet<>();
        for (int i = 0; i < 200; i++) {
            String token = RefreshTokenHasher.generate();
            assertThat(token).hasSize(43).matches("[A-Za-z0-9_-]+");
            tokens.add(token);
        }
        assertThat(tokens).hasSize(200);
    }

    @Test
    void hashesWithSha256Hex() {
        assertThat(RefreshTokenHasher.hash("abc"))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
                .hasSize(64);
    }

    @Test
    void rejectsNullTokens() {
        assertThatThrownBy(() -> RefreshTokenHasher.hash(null))
                .isInstanceOf(NullPointerException.class);
    }
}

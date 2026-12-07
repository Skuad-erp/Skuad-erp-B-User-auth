package com.skuad.user.auth.token;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

// Refresh 토큰 생성 형식과 SHA-256 해시 변환 검증
class RefreshTokenGeneratorTest {

    // Refresh 토큰 생성 도구: 실제 난수와 해시 함수 사용
    private final RefreshTokenGenerator generator = new RefreshTokenGenerator();

    // URL에 안전한 32바이트 난수 토큰과 별도 생성 결과 확인
    @Test
    @DisplayName("Refresh 토큰의 형식과 별도 생성")
    void Refresh_토큰의_형식과_별도_생성() {
        String token = generator.generate();

        assertThat(token).matches("[A-Za-z0-9_-]{43}");
        assertThat(generator.generate()).isNotEqualTo(token);
        assertThat(generator.hash(token)).matches("[0-9a-f]{64}").isNotEqualTo(token);
    }

    // 알려진 입력과 결과로 동일 원문의 일관된 SHA-256 해시 확인
    @Test
    @DisplayName("Refresh 토큰의 SHA-256 해시 변환")
    void Refresh_토큰의_SHA256_해시_변환() {
        assertThat(generator.hash("abc"))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}

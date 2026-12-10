package com.skuad.user.auth.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

// 백엔드 서비스 토큰의 필수 클레임과 대상 및 만료 경계 검증
class ServiceJwtValidatorTest {

    // 기준 시각: 시계와 무관한 만료 경계 검증
    private static final Instant NOW = Instant.parse("2026-12-09T00:00:00Z");

    // Validator(검증기): 고정 Clock으로 백엔드 서비스 토큰의 만료 시각 판정
    private final ServiceJwtValidator validator = new ServiceJwtValidator(Clock.fixed(NOW, ZoneOffset.UTC));

    // User/Auth 대상의 정상 클레임으로 구성한 백엔드 서비스 토큰 통과 확인
    @Test
    @DisplayName("User/Auth 대상의 유효한 서비스 클레임 허용")
    void User_Auth_대상의_유효한_서비스_클레임_허용() {
        assertThat(validator.validate(serviceToken().build()).hasErrors()).isFalse();
    }

    // 필수 클레임 하나를 제거한 토큰마다 검증 실패 확인
    @ParameterizedTest
    @ValueSource(strings = {"client_id", "sub", "aud", "scope", "iat", "exp"})
    @DisplayName("백엔드 서비스 토큰의 필수 클레임 누락 거부")
    void 백엔드_서비스_토큰의_필수_클레임_누락_거부(String claim) {
        Jwt token = serviceToken().claims(claims -> claims.remove(claim)).build();
        assertThat(validator.validate(token).hasErrors()).isTrue();
    }

    // client_id 자료형, sub 불일치, 다른 aud와 scope 형식 및 값 오류의 검증 실패 확인
    @Test
    @DisplayName("문자열이 아닌 호출자, 다른 대상과 잘못된 scope 거부")
    void 문자열이_아닌_호출자_다른_대상과_잘못된_scope_거부() {
        assertThat(validator.validate(serviceToken().claim("client_id", 123).build()).hasErrors()).isTrue();
        assertThat(validator.validate(serviceToken().subject("sales").build()).hasErrors()).isTrue();
        assertThat(validator.validate(serviceToken().audience(List.of("inventory")).build()).hasErrors()).isTrue();
        assertThat(validator.validate(serviceToken().claim("scope", "user-auth").build()).hasErrors()).isTrue();
        assertThat(validator.validate(
                serviceToken().claim("scope", List.of("inventory")).build()
        ).hasErrors()).isTrue();
    }

    // 현재 시각과 만료 시각이 같은 경계에서 검증 실패 확인
    @Test
    @DisplayName("만료 시각에 도달한 백엔드 서비스 토큰 거부")
    void 만료_시각에_도달한_백엔드_서비스_토큰_거부() {
        Jwt token = serviceToken().expiresAt(NOW).build();
        assertThat(validator.validate(token).hasErrors()).isTrue();
    }

    // 유효한 서비스 토큰의 기본 클레임 구성
    private Jwt.Builder serviceToken() {
        return Jwt.withTokenValue("service-token")
                .header("alg", "RS256")
                .issuer("http://user-auth:8080")
                .subject("gateway")
                .claim("client_id", "gateway")
                .audience(List.of("user-auth"))
                .claim("scope", List.of("user-auth"))
                .issuedAt(NOW.minusSeconds(1))
                .expiresAt(NOW.plusSeconds(299));
    }
}

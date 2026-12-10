package com.skuad.user.auth.security;

import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Clock;
import java.util.List;

// 백엔드 서비스 토큰의 JWT Validator(검증기): User/Auth 대상 토큰의 필수 클레임과 값 검사
public class ServiceJwtValidator implements OAuth2TokenValidator<Jwt> {

    // User/Auth 대상 토큰의 aud, scope 허용값: ["user-auth"]
    private static final List<String> TARGET = List.of("user-auth");

    // 검증 실패 응답의 오류 코드와 안내 (토큰 원문 미포함)
    private static final OAuth2Error INVALID = new OAuth2Error(
            OAuth2ErrorCodes.INVALID_TOKEN,
            "백엔드 서비스 토큰이 올바르지 않습니다.",
            null
    );

    // Clock: 토큰 만료 시각과 현재 UTC 시각 비교
    private final Clock clock;

    // 생성자: 만료 판정에 사용할 Clock 설정
    public ServiceJwtValidator(Clock clock) {
        this.clock = clock;
    }

    // 호출 서비스 식별자와 수신 대상, 발급 및 만료 시각 검증
    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {
        // 클레임 조회
        Object clientId = jwt.getClaims().get("client_id");

        boolean valid =
                // client_id(호출 서비스 식별자): 문자열, 빈 값 및 공백만 있는 값 금지
                clientId instanceof String caller
                && !caller.isBlank()

                // sub(토큰 주체): client_id와 같은 값
                && caller.equals(jwt.getClaims().get("sub"))

                // aud(호출 대상): user-auth
                // scope(권한 범위): user-auth
                && TARGET.equals(jwt.getAudience())
                && TARGET.equals(jwt.getClaims().get("scope"))

                // iat(발급 시각)와 exp(만료 시각): 필수값, 발급 시각은 만료 시각보다 이전
                && jwt.getIssuedAt() != null
                && jwt.getExpiresAt() != null
                && jwt.getIssuedAt().isBefore(jwt.getExpiresAt())

                // exp(만료 시각): 도달 시 토큰 거부
                && clock.instant().isBefore(jwt.getExpiresAt());

        // 클레임 검증 통과 시 성공 결과, 실패 시 invalid_token 오류 반환
        return valid ? OAuth2TokenValidatorResult.success() : OAuth2TokenValidatorResult.failure(INVALID);
    }
}

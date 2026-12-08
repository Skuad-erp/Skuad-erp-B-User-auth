package com.skuad.user.global.config;

import jakarta.validation.constraints.NotBlank;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

// JWT 설정 관리 (발급과 검증, Refresh 토큰 유효기간), 필수값 누락 및 잘못된 유효기간 검증
@Validated
@ConfigurationProperties(prefix = "app.auth")
public record JwtProperties(
        // 발급자: 모든 서비스의 검증 설정과 동일한 값 적용
        @NotBlank
        String issuer,

        // 개인키: PKCS#8 DER 형식의 Base64 인코딩 값
        @NotBlank
        String privateKey,

        // Refresh 토큰 유효기간: 12시간 (개인 로컬 개발에서만 변경)
        Duration refreshTokenTtl
) {

    // 생성자: 유효기간 미지정 시 12시간 적용, 0 이하의 설정 거부
    public JwtProperties {
        refreshTokenTtl = refreshTokenTtl == null ? Duration.ofHours(12) : refreshTokenTtl;
        if (refreshTokenTtl.isZero() || refreshTokenTtl.isNegative()) {
            throw new IllegalArgumentException("Refresh 토큰 유효기간은 0보다 커야 합니다.");
        }
    }

    // 설정 객체의 문자열 출력에서 개인키 원문 제외 (***로 마스킹)
    @Override
    public String toString() {
        return "JwtProperties[issuer=" + issuer + ", privateKey=***]";
    }
}

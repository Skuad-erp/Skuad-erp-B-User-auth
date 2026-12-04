package com.skuad.user.global.config;

import jakarta.validation.constraints.NotBlank;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

// JWT 발급과 검증에 필요한 외부 설정값을 하나의 객체로 묶어서 관리, 필수 설정값이 누락되지 않았는지 검증
@Validated
@ConfigurationProperties(prefix = "app.auth")
public record JwtProperties(
        // 발급자: 모든 서비스의 검증 설정과 동일한 값 적용
        @NotBlank
        String issuer,

        // 개인키: PKCS#8 DER 형식의 Base64 인코딩 값
        @NotBlank
        String privateKey
) {

    // 설정 객체의 문자열 출력에서 개인키 원문 제외 (***로 마스킹)
    @Override
    public String toString() {
        return "JwtProperties[issuer=" + issuer + ", privateKey=***]";
    }
}

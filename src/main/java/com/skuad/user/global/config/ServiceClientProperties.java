package com.skuad.user.global.config;

import jakarta.validation.constraints.NotBlank;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

// 백엔드 서비스별 client 비밀값 설정 (필수값 검증, 문자열 출력 시 마스킹)
@Validated
@ConfigurationProperties(prefix = "app.service-clients")
public record ServiceClientProperties(
        // Gateway client의 비밀값
        @NotBlank String gateway,

        // Procurement client의 비밀값
        @NotBlank String procurement,

        // Sales client의 비밀값
        @NotBlank String sales,

        // Inventory client의 비밀값
        @NotBlank String inventory,

        // Item client의 비밀값
        @NotBlank String item
) {

    // 설정 객체의 문자열 출력에서 모든 client 비밀값 원문 제외 (***로 마스킹)
    @Override
    public String toString() {
        return "ServiceClientProperties[gateway=***, procurement=***, sales=***, inventory=***, item=***]";
    }
}

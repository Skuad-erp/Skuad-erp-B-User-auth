package com.skuad.user.global.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

// 웹 Refresh 토큰 쿠키 설정 (Secure 속성), 설정 누락 시에도 Secure 적용
@ConfigurationProperties(prefix = "app.auth.refresh-cookie")
public record RefreshTokenCookieProperties(
        // Secure 속성: HTTPS 적용 전 HTTP 개발 서버에서만 false
        @DefaultValue("true")
        boolean secure
) {
}

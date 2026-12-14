package com.skuad.user.auth.cookie;

import com.skuad.user.global.config.RefreshTokenCookieProperties;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

// 웹 Refresh 토큰 쿠키 생성 (발급, 교체와 삭제의 공통 속성)
@Component
public class RefreshTokenCookie {

    // 쿠키 이름: 웹 인증 API가 주고받는 Refresh 토큰 쿠키
    public static final String NAME = "skuad_refresh_token";

    // 쿠키 경로: 웹 인증 API 요청에만 전송
    public static final String PATH = "/api/auth/web";

    // Clock: 세션 만료 시각까지 남은 시간 계산
    private final Clock clock;

    // Secure 속성: HTTPS 적용 전 HTTP 개발 서버에서만 해제
    private final boolean secure;

    // 생성자: 만료 계산 기준 시각과 Secure 설정 주입
    public RefreshTokenCookie(Clock clock, RefreshTokenCookieProperties properties) {
        this.clock = clock;
        this.secure = properties.secure();
    }

    // 발급과 교체: 세션 만료 시각까지 남은 초를 Max-Age로 지정 (초 단위 내림으로 만료 시각 초과 방지)
    public ResponseCookie issue(String token, Instant expiresAt) {
        long maxAge = Math.max(0, Duration.between(clock.instant(), expiresAt).getSeconds());
        return builder(token).maxAge(maxAge).build();
    }

    // 삭제: 빈 값과 Max-Age 0으로 브라우저의 쿠키 제거
    public ResponseCookie expire() {
        return builder("").maxAge(0).build();
    }

    // 공통 속성: 스크립트 접근 차단, 같은 사이트 요청만 전송
    private ResponseCookie.ResponseCookieBuilder builder(String value) {
        return ResponseCookie.from(NAME, value)
                // domain 미지정(발급 호스트 전용)
                .httpOnly(true)
                .secure(secure)
                .sameSite("Strict")
                .path(PATH);
    }
}

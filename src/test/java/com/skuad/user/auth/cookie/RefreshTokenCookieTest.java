package com.skuad.user.auth.cookie;

import com.skuad.user.global.config.RefreshTokenCookieProperties;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseCookie;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;

// 웹 Refresh 쿠키의 보안 속성과 세션 만료 기준 Max-Age 검증
class RefreshTokenCookieTest {

    // 세션 만료 시각: 고정 시각 09:00 기준 12시간 뒤
    private static final Instant EXPIRES_AT = Instant.parse("2026-12-04T21:00:00Z");

    // 발급 쿠키의 이름, 값과 보안 속성, 남은 시간의 Max-Age 확인
    @Test
    @DisplayName("발급 쿠키의 보안 속성과 세션 만료까지 남은 초")
    void 발급_쿠키의_보안_속성과_세션_만료까지_남은_초() {
        ResponseCookie cookie = cookie("2026-12-04T09:00:00Z", true).issue("refresh-token", EXPIRES_AT);

        assertThat(cookie.getName()).isEqualTo("skuad_refresh_token");
        assertThat(cookie.getValue()).isEqualTo("refresh-token");
        assertThat(cookie.getMaxAge()).isEqualTo(Duration.ofSeconds(43200));
        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.isSecure()).isTrue();
        assertThat(cookie.getSameSite()).isEqualTo("Strict");
        assertThat(cookie.getPath()).isEqualTo("/api/auth/web");
        assertThat(cookie.getDomain()).isNull();
    }

    // 1초 미만은 내려서 세션 만료 시각을 넘지 않고, 지난 만료는 음수 대신 0
    @Test
    @DisplayName("소수점 초의 내림과 지난 만료의 0초")
    void 소수점_초의_내림과_지난_만료의_0초() {
        assertThat(cookie("2026-12-04T09:00:00.600Z", true).issue("token", EXPIRES_AT).getMaxAge())
                .isEqualTo(Duration.ofSeconds(43199));
        assertThat(cookie("2026-12-04T21:00:01Z", true).issue("token", EXPIRES_AT).getMaxAge())
                .isEqualTo(Duration.ZERO);
    }

    // HTTP 개발 서버 설정의 Secure 해제와 나머지 보안 속성 유지
    @Test
    @DisplayName("Secure 해제 설정의 쿠키")
    void Secure_해제_설정의_쿠키() {
        ResponseCookie cookie = cookie("2026-12-04T09:00:00Z", false).issue("token", EXPIRES_AT);

        assertThat(cookie.isSecure()).isFalse();
        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.getSameSite()).isEqualTo("Strict");
    }

    // 로그아웃 쿠키는 같은 이름과 경로에 빈 값, Max-Age 0
    @Test
    @DisplayName("삭제 쿠키의 빈 값과 0초")
    void 삭제_쿠키의_빈_값과_0초() {
        ResponseCookie cookie = cookie("2026-12-04T09:00:00Z", true).expire();

        assertThat(cookie.getName()).isEqualTo("skuad_refresh_token");
        assertThat(cookie.getValue()).isEmpty();
        assertThat(cookie.getMaxAge()).isEqualTo(Duration.ZERO);
        assertThat(cookie.getPath()).isEqualTo("/api/auth/web");
        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.isSecure()).isTrue();
        assertThat(cookie.getSameSite()).isEqualTo("Strict");
    }

    // 고정 시각과 Secure 설정으로 쿠키 생성 도구 준비
    private RefreshTokenCookie cookie(String now, boolean secure) {
        return new RefreshTokenCookie(
                Clock.fixed(Instant.parse(now), ZoneOffset.UTC),
                new RefreshTokenCookieProperties(secure)
        );
    }
}

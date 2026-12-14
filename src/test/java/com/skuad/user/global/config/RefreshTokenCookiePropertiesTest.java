package com.skuad.user.global.config;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

// 웹 Refresh 쿠키 설정의 실제 바인딩과 Secure 기본값 검증
class RefreshTokenCookiePropertiesTest {

    // 설정 테스트 도구: DB 없이 설정 객체의 등록과 바인딩 검증
    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withUserConfiguration(PropertiesConfig.class);

    // 설정이 없어도 boolean 기본값(false)이 아닌 Secure 적용
    @Test
    @DisplayName("Secure 설정 누락의 기본 적용")
    void Secure_설정_누락의_기본_적용() {
        contextRunner.run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context.getBean(RefreshTokenCookieProperties.class).secure()).isTrue();
        });
    }

    // HTTP 개발 서버용 설정값의 실제 반영
    @Test
    @DisplayName("HTTP 개발 서버용 Secure 해제 설정 바인딩")
    void HTTP_개발_서버용_Secure_해제_설정_바인딩() {
        contextRunner.withPropertyValues("app.auth.refresh-cookie.secure=false").run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context.getBean(RefreshTokenCookieProperties.class).secure()).isFalse();
        });
    }

    // 테스트 전용 설정: 실제 설정 클래스만 등록
    @TestConfiguration
    @EnableConfigurationProperties(RefreshTokenCookieProperties.class)
    static class PropertiesConfig {
    }
}

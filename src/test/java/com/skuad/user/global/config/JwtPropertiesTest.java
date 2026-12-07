package com.skuad.user.global.config;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.validation.BindValidationException;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

// JWT 설정의 실제 바인딩과 필수값 검증 및 개인키 출력 방지 검증
class JwtPropertiesTest {

    // 설정 테스트 도구: DB 없이 설정 객체의 등록과 바인딩 검증
    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withUserConfiguration(PropertiesConfig.class);

    // 기존 app.auth 설정 경로와 Java 필드의 연결 확인
    @Test
    @DisplayName("JWT 설정 바인딩과 개인키 원문 출력 방지")
    void JWT_설정_바인딩과_개인키_원문_출력_방지() {
        contextRunner.withPropertyValues(
                "app.auth.issuer=http://user-auth:8080",
                "app.auth.private-key=test-private-key"
        ).run(context -> {
            assertThat(context).hasNotFailed();
            JwtProperties properties = context.getBean(JwtProperties.class);
            assertThat(properties.issuer()).isEqualTo("http://user-auth:8080");
            assertThat(properties.privateKey()).isEqualTo("test-private-key");
            assertThat(properties.toString()).doesNotContain("test-private-key");
        });
    }

    // 발급자 또는 개인키 설정이 빠진 컨텍스트의 시작 실패 확인
    @ParameterizedTest
    @ValueSource(strings = {"issuer", "private-key"})
    @DisplayName("JWT 필수 설정 누락의 시작 실패")
    void JWT_필수_설정_누락의_시작_실패(String missing) {
        String supplied = missing.equals("issuer")
                ? "app.auth.private-key=test-private-key"
                : "app.auth.issuer=http://user-auth:8080";
        contextRunner.withPropertyValues(supplied).run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).hasRootCauseInstanceOf(BindValidationException.class);
        });
    }

    // 키 존재 여부뿐 아니라 빈 값과 공백도 필수값 위반으로 거부
    @ParameterizedTest
    @ValueSource(strings = {"app.auth.issuer= ", "app.auth.private-key= "})
    @DisplayName("JWT 필수 설정 공백의 시작 실패")
    void JWT_필수_설정_공백의_시작_실패(String blank) {
        contextRunner.withPropertyValues(
                "app.auth.issuer=http://user-auth:8080",
                "app.auth.private-key=test-private-key",
                blank
        ).run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).hasRootCauseInstanceOf(BindValidationException.class);
        });
    }

    // 유효기간 미설정과 빈 값의 12시간 적용, 개인 로컬 개발용 변경값 반영 확인
    @ParameterizedTest
    @CsvSource({"ABSENT, 12", "'', 12", "24h, 24", "30d, 720"})
    @DisplayName("Refresh 토큰 유효기간 12시간 적용과 개인 로컬 개발용 변경")
    void Refresh_토큰_유효기간_12시간_적용과_개인_로컬_개발용_변경(String value, long hours) {
        var runner = contextRunner.withPropertyValues(
                "app.auth.issuer=http://user-auth:8080",
                "app.auth.private-key=test-private-key"
        );
        if (!value.equals("ABSENT")) {
            runner = runner.withPropertyValues("app.auth.refresh-token-ttl=" + value);
        }
        runner.run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context.getBean(JwtProperties.class).refreshTokenTtl())
                    .isEqualTo(java.time.Duration.ofHours(hours));
        });
    }

    // 만료된 세션을 만드는 값과 Duration으로 변환할 수 없는 설정의 기동 실패
    @ParameterizedTest
    @ValueSource(strings = {"0h", "-1h", "invalid"})
    @DisplayName("잘못된 Refresh 토큰 유효기간의 시작 실패")
    void 잘못된_Refresh_토큰_유효기간의_시작_실패(String value) {
        contextRunner.withPropertyValues(
                "app.auth.issuer=http://user-auth:8080",
                "app.auth.private-key=test-private-key",
                "app.auth.refresh-token-ttl=" + value
        ).run(context -> assertThat(context).hasFailed());
    }

    // 실제 애플리케이션과 동일한 ConfigurationProperties 등록 방식 적용
    @TestConfiguration(proxyBeanMethods = false)
    @EnableConfigurationProperties(JwtProperties.class)
    static class PropertiesConfig {
    }
}

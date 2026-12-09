package com.skuad.user.global.config;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;

import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;

// client 설정의 바인딩과 필수값 검증 및 원문 출력 방지 검증
class ServiceClientPropertiesTest {

    // client ID 목록: 서비스별 테스트 설정 키와 비밀값 생성에 사용 (실제 환경 설정 미사용)
    private static final String[] VALUES = {"gateway", "procurement", "sales", "inventory", "item"};

    // 설정 테스트 도구: DB 없이 바인딩과 검증 실행
    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withUserConfiguration(PropertiesConfig.class);

    // 모든 설정값 바인딩과 설정 객체 문자열의 원문 미포함 확인
    @Test
    @DisplayName("client 설정 바인딩과 비밀값 마스킹")
    void client_설정_바인딩과_비밀값_마스킹() {
        String[] settings = Arrays.stream(VALUES)
                .map(id -> "app.service-clients." + id + "=secret-" + id)
                .toArray(String[]::new);
        runner.withPropertyValues(settings)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    ServiceClientProperties properties = context.getBean(ServiceClientProperties.class);
                    assertThat(properties.gateway()).isEqualTo("secret-gateway");
                    for (String id : VALUES) {
                        assertThat(properties.toString()).doesNotContain("secret-" + id);
                    }
                });
    }

    // 각 필수 client 비밀값의 누락 거부 확인
    @ParameterizedTest
    @ValueSource(strings = {"gateway", "procurement", "sales", "inventory", "item"})
    @DisplayName("client 비밀값 누락의 시작 실패")
    void client_비밀값_누락의_시작_실패(String missing) {
        String[] settings = Arrays.stream(VALUES)
                .filter(id -> !id.equals(missing))
                .map(id -> "app.service-clients." + id + "=secret-" + id)
                .toArray(String[]::new);
        runner.withPropertyValues(settings)
                .run(context -> assertThat(context).hasFailed());
    }

    // 빈 문자열과 공백도 유효한 비밀값으로 사용되지 않도록 시작 실패 확인
    @ParameterizedTest
    @ValueSource(strings = {"", " "})
    @DisplayName("client 비밀값 공백의 시작 실패")
    void client_비밀값_공백의_시작_실패(String value) {
        String[] settings = Arrays.stream(VALUES)
                .map(id -> "app.service-clients." + id + "=" + value)
                .toArray(String[]::new);
        runner.withPropertyValues(settings)
                .run(context -> assertThat(context).hasFailed());
    }

    // 설정 객체만 등록하는 테스트 구성
    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties(ServiceClientProperties.class)
    static class PropertiesConfig {
    }
}

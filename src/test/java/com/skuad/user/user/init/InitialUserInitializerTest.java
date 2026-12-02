package com.skuad.user.user.init;

import com.skuad.user.user.service.InitialUserInitializationService;

import com.skuad.user.global.config.SecurityConfig;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.io.Resource;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

// DB 없이 초기 사용자 생성 스위치와 실제 비밀번호 해시 도구 구성 검증
class InitialUserInitializerTest {

    // 생성 스위치가 없으면 초기 사용자 생성기를 등록하지 않는지 확인 (테스트와 CI 기본값)
    @Test
    @DisplayName("생성 스위치 미설정 시 초기 사용자 생성기 미등록")
    void 생성_스위치_미설정_시_초기_사용자_생성기_미등록() {
        new ApplicationContextRunner()
                .withUserConfiguration(InitialUserInitializer.class)
                .withBean(
                        InitialUserInitializationService.class,
                        () -> mock(InitialUserInitializationService.class)
                )
                .run(context -> assertThat(context).doesNotHaveBean(InitialUserInitializer.class));
    }

    // 생성 스위치가 true가 아니면 초기 사용자 생성기를 등록하지 않는지 확인
    @ParameterizedTest
    @ValueSource(strings = {"false", "", "yes"})
    @DisplayName("생성 스위치가 true가 아니면 초기 사용자 생성기 미등록")
    void 생성_스위치가_true가_아니면_초기_사용자_생성기_미등록(String enabled) {
        new ApplicationContextRunner()
                .withUserConfiguration(InitialUserInitializer.class)
                .withBean(
                        InitialUserInitializationService.class,
                        () -> mock(InitialUserInitializationService.class)
                )
                .withPropertyValues("app.initial-users.enabled=" + enabled)
                .run(context -> assertThat(context).doesNotHaveBean(InitialUserInitializer.class));
    }

    // 생성 스위치를 켠 실행기가 주입받은 비밀번호로 초기화 서비스를 호출하는지 확인
    @Test
    @DisplayName("생성 스위치 true 시 초기화 서비스 호출")
    void 생성_스위치_true_시_초기화_서비스_호출() {
        InitialUserInitializationService service = mock(InitialUserInitializationService.class);

        new ApplicationContextRunner()
                .withUserConfiguration(InitialUserInitializer.class)
                .withBean(InitialUserInitializationService.class, () -> service)
                .withPropertyValues(
                        "app.initial-users.enabled=true",
                        "app.initial-users.password=SeedPass123!"
                )
                .run(context -> {
                    assertThat(context).hasSingleBean(InitialUserInitializer.class);
                    context.getBean(InitialUserInitializer.class).run(new DefaultApplicationArguments());
                    verify(service).initialize(any(Resource.class), eq("SeedPass123!"));
                });
    }

    // 운영 설정의 BCrypt 빈이 같은 원문의 서로 다른 해시를 검증하는지 확인
    @Test
    @DisplayName("BCrypt 비밀번호 해시 도구의 원문 일치와 불일치 검증")
    void BCrypt_비밀번호_해시_도구의_원문_일치와_불일치_검증() {
        PasswordEncoder encoder = new SecurityConfig().passwordEncoder();

        String first = encoder.encode("SeedPass123!");
        String second = encoder.encode("SeedPass123!");

        assertThat(first).isNotEqualTo(second);
        assertThat(encoder.matches("SeedPass123!", first)).isTrue();
        assertThat(encoder.matches("SeedPass123!", second)).isTrue();
        assertThat(encoder.matches("OtherPass123!", first)).isFalse();
    }
}

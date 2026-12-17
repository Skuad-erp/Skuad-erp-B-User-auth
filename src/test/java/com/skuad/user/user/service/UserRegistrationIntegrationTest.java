package com.skuad.user.user.service;

import com.skuad.user.global.exception.BusinessException;
import com.skuad.user.global.exception.ErrorCode;
import com.skuad.user.user.client.InventoryTenancyClient;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserStatus;
import com.skuad.user.user.dto.UserCreateRequest;
import com.skuad.user.user.dto.UserCreateResponse;
import com.skuad.user.user.password.TemporaryPasswordGenerator;
import com.skuad.user.user.repository.UserRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.verifyNoInteractions;

// 실제 PostgreSQL에서 등록 저장값과 동시 등록의 사번 UNIQUE 처리 검증
@DataJpaTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Import({UserCommandService.class, TemporaryPasswordGenerator.class, UserRegistrationIntegrationTest.TestConfig.class})
// 테스트 자체의 롤백 대신 저장이 실제로 커밋되는지 확인
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class UserRegistrationIntegrationTest {

    // 테스트 사번: 각 테스트가 생성한 계정만 정리
    private static final String EMPLOYEE_NUMBER = "HQ9101";

    // 등록 시각 기준 (UTC)
    private static final Instant NOW = Instant.parse("2026-12-17T03:00:00Z");

    // 사용자 등록 서비스: 실제 Repository와 저장 트랜잭션을 사용하는 검증 대상
    @Autowired
    private UserCommandService userCommandService;

    // 사용자 Repository: 사전 중복 확인 시점 조율과 저장 결과 조회 및 테스트 계정 정리
    @MockitoSpyBean
    private UserRepository userRepository;

    // 비밀번호 해시 도구: 저장한 해시와 임시 비밀번호 원문 일치 확인
    @Autowired
    private PasswordEncoder passwordEncoder;

    // Inventory 소속 확인 대역: 본사 역할 등록에서 호출되지 않는지 확인
    @MockitoBean
    private InventoryTenancyClient inventoryTenancyClient;

    // 다른 테스트의 데이터를 지우지 않고 이번 사번 계정만 정리
    @AfterEach
    void cleanUp() {
        userRepository.findByEmployeeNumber(EMPLOYEE_NUMBER).ifPresent(userRepository::delete);
    }

    // 본사 역할 AUTO 등록은 PENDING과 변경 의무로 커밋되고 응답 원문이 저장 해시와 일치
    @Test
    @DisplayName("본사 AUTO 등록의 실제 저장값과 임시 비밀번호 해시")
    void 본사_AUTO_등록의_실제_저장값과_임시_비밀번호_해시() {
        UserCreateResponse response = userCommandService.register(request());

        User saved = userRepository.findByEmployeeNumber(EMPLOYEE_NUMBER).orElseThrow();
        assertThat(saved.getStatus()).isEqualTo(UserStatus.PENDING);
        assertThat(saved.isPasswordChangeRequired()).isTrue();
        assertThat(saved.getTenancyCode()).isEqualTo("HQ");
        assertThat(saved.getCreatedAt()).isEqualTo(NOW);
        assertThat(saved.getPasswordChangedAt()).isNull();
        assertThat(saved.getLastLoginAt()).isNull();
        assertThat(passwordEncoder.matches(response.temporaryPassword(), saved.getPasswordHash())).isTrue();
        verifyNoInteractions(inventoryTenancyClient);
    }

    // 두 요청이 모두 사전 중복 확인을 통과해도 UNIQUE 제약으로 한 건만 성공하고 나머지는 중복 사번
    @Test
    @DisplayName("같은 사번 동시 등록의 한 건 성공과 중복 사번 400")
    void 같은_사번_동시_등록의_한_건_성공과_중복_사번_400() throws Exception {
        // 아직 없는 사번이므로 두 요청 모두 사전 확인을 통과(false)한 뒤 함께 저장하도록 대기
        assertThat(userRepository.existsByEmployeeNumber(EMPLOYEE_NUMBER)).isFalse();
        CountDownLatch checked = new CountDownLatch(2);
        doAnswer(invocation -> {
            checked.countDown();
            if (!checked.await(10, TimeUnit.SECONDS)) {
                throw new IllegalStateException("동시 중복 확인 대기 시간 초과");
            }
            return false;
        }).when(userRepository).existsByEmployeeNumber(anyString());

        var executor = Executors.newFixedThreadPool(2);
        try {
            var first = executor.submit(this::registerResult);
            var second = executor.submit(this::registerResult);
            var results = List.of(first.get(15, TimeUnit.SECONDS), second.get(15, TimeUnit.SECONDS));

            assertThat(results.stream().filter(UserCreateResponse.class::isInstance).count()).isEqualTo(1);
            assertThat(results).contains(ErrorCode.USER_EMPLOYEE_NUMBER_DUPLICATED);
            assertThat(userRepository.findByEmployeeNumber(EMPLOYEE_NUMBER)).isPresent();
        } finally {
            executor.shutdownNow();
            assertThat(executor.awaitTermination(10, TimeUnit.SECONDS)).isTrue();
        }
    }

    // 등록 결과 또는 업무 오류 코드 반환 (동시 실행 결과 비교용)
    private Object registerResult() {
        try {
            return userCommandService.register(request());
        } catch (BusinessException e) {
            return e.getErrorCode();
        }
    }

    // 본사 역할 AUTO 등록 요청
    private UserCreateRequest request() {
        return new UserCreateRequest(
                EMPLOYEE_NUMBER,
                "통합검증",
                null,
                "HQ_STAFF",
                "HQ",
                "AUTO",
                null
        );
    }

    // 테스트용 비밀번호 해시 도구와 고정 Clock 구성
    @TestConfiguration
    static class TestConfig {

        // 테스트용 BCrypt 비밀번호 해시 도구 (빠른 실행을 위해 낮은 강도)
        @Bean
        PasswordEncoder passwordEncoder() {
            return new BCryptPasswordEncoder(4);
        }

        // 고정 등록 시각의 Clock
        @Bean
        Clock clock() {
            return Clock.fixed(NOW, ZoneOffset.UTC);
        }
    }
}

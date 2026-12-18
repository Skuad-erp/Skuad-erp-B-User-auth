package com.skuad.user.user.service;

import com.skuad.user.auth.domain.RefreshToken;
import com.skuad.user.auth.repository.RefreshTokenRepository;
import com.skuad.user.user.client.InventoryTenancyClient;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import com.skuad.user.user.dto.UserUpdateRequest;
import com.skuad.user.user.password.TemporaryPasswordGenerator;
import com.skuad.user.user.repository.UserRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.json.JsonMapper;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mockingDetails;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

// 실제 PostgreSQL에서 사용자 정보 수정의 커밋, 세션 삭제, 롤백, 동시 수정과 수정 중 소속 변경 검증
@DataJpaTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Import({UserCommandService.class, TemporaryPasswordGenerator.class, UserUpdateIntegrationTest.TestConfig.class})
// 테스트 자체의 롤백 대신 서비스가 실제로 커밋 또는 롤백하는지 확인
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class UserUpdateIntegrationTest {

    // 테스트 사번: 각 테스트가 생성한 계정만 정리
    private static final String EMPLOYEE_NUMBER = "BR9201";

    // 기준 시각 (UTC)
    private static final Instant NOW = Instant.parse("2026-12-18T03:00:00Z");

    // JSON 변환 도구: 수정 요청의 생략과 null을 실제 요청과 같은 방식으로 변환
    private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

    // 사용자 수정 서비스: 실제 Repository와 트랜잭션을 사용하는 검증 대상
    @Autowired
    private UserCommandService userCommandService;

    // 사용자 Repository: 사전 조회 시점 조율과 커밋 결과 조회 및 테스트 계정 정리
    @MockitoSpyBean
    private UserRepository userRepository;

    // Refresh 토큰 Repository: 테스트 세션 저장과 세션 삭제 실패 재현
    @MockitoSpyBean
    private RefreshTokenRepository refreshTokenRepository;

    // SQL 조회 도구: 서비스 트랜잭션이 끝난 뒤 실제 세션 수 확인
    @Autowired
    private JdbcTemplate jdbcTemplate;

    // Inventory 소속 확인 대역: 같은 지점 역할 변경과 이름 수정에서 호출되지 않는지 확인
    @MockitoBean
    private InventoryTenancyClient inventoryTenancyClient;

    // 테스트 계정: 각 테스트에서 생성한 계정만 정리
    private User user;

    // 세션 2개를 가진 ACTIVE 지점 직원 계정의 사전 커밋
    @BeforeEach
    void setUp() {
        user = userRepository.saveAndFlush(new User(
                EMPLOYEE_NUMBER,
                "기존이름",
                "직원",
                "hash",
                UserRole.BRANCH_STAFF,
                "WH-BR-001",
                UserStatus.ACTIVE,
                false,
                NOW
        ));
        refreshTokenRepository.saveAndFlush(new RefreshToken(user, "a".repeat(64), NOW.plusSeconds(3600), NOW));
        refreshTokenRepository.saveAndFlush(new RefreshToken(user, "b".repeat(64), NOW.plusSeconds(3600), NOW));
    }

    // 다른 테스트의 데이터를 지우지 않고 이번 계정과 연결된 세션만 정리
    @AfterEach
    void cleanUp() {
        jdbcTemplate.update("DELETE FROM refresh_tokens WHERE user_id = ?", user.getId());
        userRepository.deleteById(user.getId());
    }

    // 같은 지점 안의 역할 변경은 Inventory 없이 커밋되고 모든 세션 삭제, 상태와 변경 의무 유지
    @Test
    @DisplayName("역할 변경 커밋과 전체 세션 삭제")
    void 역할_변경_커밋과_전체_세션_삭제() {
        userCommandService.update(EMPLOYEE_NUMBER, update("{\"role\":\"BRANCH_MANAGER\"}"));

        User saved = userRepository.findByEmployeeNumber(EMPLOYEE_NUMBER).orElseThrow();
        assertThat(saved.getRole()).isEqualTo(UserRole.BRANCH_MANAGER);
        assertThat(saved.getStatus()).isEqualTo(UserStatus.ACTIVE);
        assertThat(saved.isPasswordChangeRequired()).isFalse();
        assertThat(sessionCount()).isZero();
        verifyNoInteractions(inventoryTenancyClient);
    }

    // 이름과 직급만 바꾸면 커밋 후에도 세션 유지
    @Test
    @DisplayName("이름과 직급 변경의 세션 유지")
    void 이름과_직급_변경의_세션_유지() {
        userCommandService.update(EMPLOYEE_NUMBER, update("{\"name\":\"새이름\",\"position\":null}"));

        User saved = userRepository.findByEmployeeNumber(EMPLOYEE_NUMBER).orElseThrow();
        assertThat(saved.getName()).isEqualTo("새이름");
        assertThat(saved.getPosition()).isNull();
        assertThat(sessionCount()).isEqualTo(2);
    }

    // 세션 삭제가 실패하면 같은 트랜잭션의 사용자 변경도 롤백되어 기존 역할과 세션 유지
    @Test
    @DisplayName("세션 삭제 실패의 사용자 변경 롤백")
    void 세션_삭제_실패의_사용자_변경_롤백() {
        doThrow(new IllegalStateException("세션 삭제 실패")).when(refreshTokenRepository).deleteAllByUser_Id(any());

        assertThatThrownBy(() -> userCommandService.update(
                EMPLOYEE_NUMBER,
                update("{\"name\":\"새이름\",\"role\":\"BRANCH_MANAGER\"}")
        )).isInstanceOf(IllegalStateException.class);

        User saved = userRepository.findByEmployeeNumber(EMPLOYEE_NUMBER).orElseThrow();
        assertThat(saved.getName()).isEqualTo("기존이름");
        assertThat(saved.getRole()).isEqualTo(UserRole.BRANCH_STAFF);
        assertThat(sessionCount()).isEqualTo(2);
    }

    // 두 요청이 모두 사전 조회를 마친 뒤 차례로 락을 얻어도 서로 생략한 필드를 덮어쓰지 않음
    @Test
    @DisplayName("이름 수정, 직급 수정 동시 요청의 두 변경 유지")
    void 이름_수정_직급_수정_동시_요청의_두_변경_유지() throws Exception {
        CountDownLatch preRead = new CountDownLatch(2);
        // Repository 프록시는 추상 메서드이므로 기본 Answer를 통해 실제 DB 조회에 위임
        var repositoryAnswer = mockingDetails(userRepository).getMockCreationSettings().getDefaultAnswer();
        doAnswer(invocation -> {
            Object result = repositoryAnswer.answer(invocation);
            preRead.countDown();
            if (!preRead.await(10, TimeUnit.SECONDS)) {
                throw new IllegalStateException("사전 조회 대기 시간 초과");
            }
            return result;
        }).when(userRepository).findByEmployeeNumber(EMPLOYEE_NUMBER);

        var executor = Executors.newFixedThreadPool(2);
        try {
            var first = executor.submit(() -> userCommandService.update(
                    EMPLOYEE_NUMBER,
                    update("{\"name\":\"동시이름\"}")
            ));
            var second = executor.submit(() -> userCommandService.update(
                    EMPLOYEE_NUMBER,
                    update("{\"position\":\"팀장\"}")
            ));
            first.get(15, TimeUnit.SECONDS);
            second.get(15, TimeUnit.SECONDS);
        } finally {
            executor.shutdownNow();
            assertThat(executor.awaitTermination(10, TimeUnit.SECONDS)).isTrue();
        }

        var saved = jdbcTemplate.queryForMap(
                "SELECT name, position FROM users WHERE employee_number = ?",
                EMPLOYEE_NUMBER
        );
        assertThat(saved.get("name")).isEqualTo("동시이름");
        assertThat(saved.get("position")).isEqualTo("팀장");
    }

    // 같은 소속을 보낸 수정의 사전 조회 뒤 다른 요청이 소속을 바꾸면 락 해제 후 Inventory를 확인하고 요청 소속으로 되돌림
    @Test
    @DisplayName("이름과 소속 수정 중 소속 변경의 Inventory 확인과 요청 소속 반영")
    void 이름과_소속_수정_중_소속_변경의_Inventory_확인과_요청_소속_반영() throws Exception {
        updateDuringTenancyChange("{\"name\":\"새이름\",\"tenancyCode\":\"WH-BR-001\"}");

        User saved = userRepository.findByEmployeeNumber(EMPLOYEE_NUMBER).orElseThrow();
        assertThat(saved.getName()).isEqualTo("새이름");
        assertThat(saved.getTenancyCode()).isEqualTo("WH-BR-001");
        assertThat(sessionCount()).isZero();
        verify(inventoryTenancyClient, times(1)).verifyActiveBranch("WH-BR-001");
    }

    // 소속을 생략한 수정의 사전 조회 뒤 다른 요청이 소속을 바꾸면 최신 소속을 유지하고 Inventory 추가 확인 없음
    @Test
    @DisplayName("이름 수정 중 소속 변경의 최신 소속 유지")
    void 이름_수정_중_소속_변경의_최신_소속_유지() throws Exception {
        updateDuringTenancyChange("{\"name\":\"새이름\"}");

        User saved = userRepository.findByEmployeeNumber(EMPLOYEE_NUMBER).orElseThrow();
        assertThat(saved.getName()).isEqualTo("새이름");
        assertThat(saved.getTenancyCode()).isEqualTo("WH-BR-002");
        verify(inventoryTenancyClient, never()).verifyActiveBranch("WH-BR-001");
    }

    // 수정 요청이 사전 조회를 마친 뒤 다른 요청의 WH-BR-002 소속 변경을 커밋하고 수정 요청을 이어서 실행
    private void updateDuringTenancyChange(String body) throws Exception {
        when(inventoryTenancyClient.verifyActiveBranch("WH-BR-001")).thenReturn("WH-BR-001");
        when(inventoryTenancyClient.verifyActiveBranch("WH-BR-002")).thenReturn("WH-BR-002");
        CountDownLatch preRead = new CountDownLatch(1);
        CountDownLatch tenancyChanged = new CountDownLatch(1);
        AtomicBoolean firstRead = new AtomicBoolean(true);
        // Repository 프록시는 추상 메서드이므로 기본 Answer를 통해 실제 DB 조회에 위임, 첫 사전 조회만 대기
        var repositoryAnswer = mockingDetails(userRepository).getMockCreationSettings().getDefaultAnswer();
        doAnswer(invocation -> {
            Object result = repositoryAnswer.answer(invocation);
            if (firstRead.getAndSet(false)) {
                preRead.countDown();
                if (!tenancyChanged.await(10, TimeUnit.SECONDS)) {
                    throw new IllegalStateException("소속 변경 대기 시간 초과");
                }
            }
            return result;
        }).when(userRepository).findByEmployeeNumber(EMPLOYEE_NUMBER);

        var executor = Executors.newSingleThreadExecutor();
        try {
            var update = executor.submit(() -> userCommandService.update(EMPLOYEE_NUMBER, update(body)));
            assertThat(preRead.await(10, TimeUnit.SECONDS)).isTrue();
            userCommandService.update(EMPLOYEE_NUMBER, update("{\"tenancyCode\":\"WH-BR-002\"}"));
            tenancyChanged.countDown();
            update.get(15, TimeUnit.SECONDS);
        } finally {
            executor.shutdownNow();
            assertThat(executor.awaitTermination(10, TimeUnit.SECONDS)).isTrue();
        }
    }

    // 테스트 세션 수 조회 (서비스 트랜잭션 밖에서 실제 커밋 결과 확인)
    private long sessionCount() {
        return jdbcTemplate.queryForObject(
                "SELECT count(*) FROM refresh_tokens WHERE user_id = ?",
                Long.class,
                user.getId()
        );
    }

    // 실제 JSON 변환으로 수정 요청 생성 (생략과 null 구분 유지)
    private UserUpdateRequest update(String json) {
        return JSON_MAPPER.readValue(json, UserUpdateRequest.class);
    }

    // 테스트용 비밀번호 해시 도구와 고정 Clock 구성
    @TestConfiguration
    static class TestConfig {

        // 비밀번호 해시 도구 (테스트 속도를 위해 낮은 강도 사용)
        @Bean
        PasswordEncoder passwordEncoder() {
            return new BCryptPasswordEncoder(4);
        }

        // 고정 기준 시각의 Clock
        @Bean
        Clock clock() {
            return Clock.fixed(NOW, ZoneOffset.UTC);
        }
    }
}

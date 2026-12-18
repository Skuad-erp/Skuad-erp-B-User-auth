package com.skuad.user.user.service;

import com.skuad.user.auth.dto.AuthResponse;
import com.skuad.user.auth.dto.LoginRequest;
import com.skuad.user.auth.dto.RefreshRequest;
import com.skuad.user.auth.dto.SessionVerificationRequest;
import com.skuad.user.auth.repository.RefreshTokenRepository;
import com.skuad.user.auth.service.AccessTokenService;
import com.skuad.user.auth.service.AuthService;
import com.skuad.user.auth.service.SessionVerificationService;
import com.skuad.user.auth.token.RefreshTokenGenerator;
import com.skuad.user.global.config.JwtConfig;
import com.skuad.user.global.exception.BusinessException;
import com.skuad.user.global.exception.ErrorCode;
import com.skuad.user.support.JwtTestInitializer;
import com.skuad.user.user.client.InventoryTenancyClient;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import com.skuad.user.user.dto.UserPasswordResetResponse;
import com.skuad.user.user.password.TemporaryPasswordGenerator;
import com.skuad.user.user.repository.UserRepository;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.sql.Timestamp;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;

// 실제 PostgreSQL에서 정지/해제/비밀번호 초기화의 커밋, 기존 세션 거부와 세션 삭제 실패 시 전체 롤백 검증
@DataJpaTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Import({UserCommandService.class, TemporaryPasswordGenerator.class, AuthService.class, AccessTokenService.class,
        RefreshTokenGenerator.class, SessionVerificationService.class, JwtConfig.class,
        UserStatusIntegrationTest.PasswordConfig.class})
@ContextConfiguration(initializers = JwtTestInitializer.class)
// 테스트 자체의 롤백 대신 서비스가 실제로 커밋 또는 롤백하는지 확인
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class UserStatusIntegrationTest {

    // 테스트 사번: 각 테스트가 생성한 계정만 정리
    private static final String EMPLOYEE_NUMBER = "BR9301";

    // 테스트 계정의 최초 비밀번호
    private static final String PASSWORD = "Example123!";

    // 비밀번호 마지막 변경 시각: 초기화 후에도 유지되는지 확인하는 기준값
    private static final Instant PASSWORD_CHANGED_AT = Instant.parse("2026-12-01T00:00:00Z");

    // 사용자 상태 변경 서비스: 실제 Repository와 트랜잭션을 사용하는 검증 대상
    @Autowired
    private UserCommandService userCommandService;

    // 인증 서비스: 상태 변경 이후 로그인과 재발급 결과 확인
    @Autowired
    private AuthService authService;

    // 로그인 세션 확인 서비스: 삭제된 세션의 내부 확인(IN-01) 결과 확인
    @Autowired
    private SessionVerificationService sessionVerificationService;

    // JWT 검증 도구: 로그인 응답의 Access 토큰에서 세션 ID 추출
    @Autowired
    private JwtDecoder jwtDecoder;

    // 사용자 Repository: 커밋 결과 조회와 테스트 계정 정리
    @Autowired
    private UserRepository userRepository;

    // Refresh 토큰 Repository: 세션 삭제 실패 재현
    @MockitoSpyBean
    private RefreshTokenRepository refreshTokenRepository;

    // SQL 조회 도구: 서비스 트랜잭션이 끝난 뒤 실제 세션 수와 저장값 확인
    @Autowired
    private JdbcTemplate jdbcTemplate;

    // Inventory 소속 확인 대역: 상태 변경에서는 호출하지 않으며 서비스 구성에만 사용
    @MockitoBean
    private InventoryTenancyClient inventoryTenancyClient;

    // 테스트 계정: 각 테스트에서 생성한 계정만 정리
    private User user;

    // 실제 BCrypt 해시와 비밀번호 마지막 변경 시각을 가진 ACTIVE 지점 직원 계정의 사전 커밋
    @BeforeEach
    void setUp() {
        user = userRepository.saveAndFlush(new User(
                EMPLOYEE_NUMBER,
                "테스트",
                null,
                new BCryptPasswordEncoder(4).encode(PASSWORD),
                UserRole.BRANCH_STAFF,
                "WH-BR-001",
                UserStatus.ACTIVE,
                false,
                Instant.EPOCH
        ));
        jdbcTemplate.update(
                "UPDATE users SET password_changed_at = ? WHERE id = ?",
                Timestamp.from(PASSWORD_CHANGED_AT),
                user.getId()
        );
    }

    // 다른 테스트의 데이터를 지우지 않고 이번 계정과 연결된 세션만 정리
    @AfterEach
    void cleanUp() {
        jdbcTemplate.update("DELETE FROM refresh_tokens WHERE user_id = ?", user.getId());
        userRepository.deleteById(user.getId());
    }

    // 정지 커밋 후 기존 Refresh 토큰 재발급과 내부 세션 확인은 무효, 새 로그인은 정지 계정으로 거부
    @Test
    @DisplayName("정지 후 기존 세션 거부와 정지 계정 로그인 거부")
    void 정지_후_기존_세션_거부와_정지_계정_로그인_거부() {
        AuthResponse login = authService.login(new LoginRequest(EMPLOYEE_NUMBER, PASSWORD));

        userCommandService.suspend(EMPLOYEE_NUMBER);

        assertThat(status()).isEqualTo("SUSPENDED");
        assertPreviousSessionRejected(login);
        assertAuthError(
                () -> authService.login(new LoginRequest(EMPLOYEE_NUMBER, PASSWORD)),
                ErrorCode.AUTH_ACCOUNT_SUSPENDED
        );
    }

    // 정지 해제 후 기존 세션은 복구되지 않고 같은 비밀번호로 다시 로그인
    @Test
    @DisplayName("정지 해제 후 세션 미복구와 재로그인")
    void 정지_해제_후_세션_미복구와_재로그인() {
        AuthResponse login = authService.login(new LoginRequest(EMPLOYEE_NUMBER, PASSWORD));
        userCommandService.suspend(EMPLOYEE_NUMBER);

        userCommandService.resume(EMPLOYEE_NUMBER);

        assertThat(status()).isEqualTo("ACTIVE");
        assertPreviousSessionRejected(login);
        assertThat(authService.login(new LoginRequest(EMPLOYEE_NUMBER, PASSWORD)).user().status())
                .isEqualTo(UserStatus.ACTIVE);
    }

    // 초기화 커밋 후 기존 세션과 이전 비밀번호는 거부, 새 임시 비밀번호 로그인은 PENDING, 마지막 변경 시각은 유지
    @Test
    @DisplayName("초기화 후 기존 세션과 이전 비밀번호 거부 및 임시 비밀번호 PENDING 로그인")
    void 초기화_후_기존_세션과_이전_비밀번호_거부_및_임시_비밀번호_PENDING_로그인() {
        AuthResponse login = authService.login(new LoginRequest(EMPLOYEE_NUMBER, PASSWORD));

        UserPasswordResetResponse reset = userCommandService.resetPassword(EMPLOYEE_NUMBER);

        assertPreviousSessionRejected(login);
        assertAuthError(
                () -> authService.login(new LoginRequest(EMPLOYEE_NUMBER, PASSWORD)),
                ErrorCode.AUTH_LOGIN_FAILED
        );
        AuthResponse temporaryLogin = authService.login(
                new LoginRequest(EMPLOYEE_NUMBER, reset.temporaryPassword())
        );
        assertThat(temporaryLogin.user().status()).isEqualTo(UserStatus.PENDING);
        assertThat(temporaryLogin.user().passwordChangeRequired()).isTrue();
        assertThat(jdbcTemplate.queryForObject(
                "SELECT password_changed_at FROM users WHERE id = ?",
                Timestamp.class,
                user.getId()
        ).toInstant()).isEqualTo(PASSWORD_CHANGED_AT);
    }

    // 반복 초기화는 매번 새 임시 비밀번호를 발급해 이전 발급값으로는 로그인 불가
    @Test
    @DisplayName("반복 초기화의 이전 발급 비밀번호 거부와 최신 발급 비밀번호 로그인")
    void 반복_초기화의_이전_발급_비밀번호_거부와_최신_발급_비밀번호_로그인() {
        String first = userCommandService.resetPassword(EMPLOYEE_NUMBER).temporaryPassword();
        String second = userCommandService.resetPassword(EMPLOYEE_NUMBER).temporaryPassword();

        assertThat(second).isNotEqualTo(first);
        assertAuthError(
                () -> authService.login(new LoginRequest(EMPLOYEE_NUMBER, first)),
                ErrorCode.AUTH_LOGIN_FAILED
        );
        assertThat(authService.login(new LoginRequest(EMPLOYEE_NUMBER, second)).user().status())
                .isEqualTo(UserStatus.PENDING);
    }

    // 정지된 사용자의 초기화는 SUSPENDED를 유지하고, 이후 해제하면 변경 의무에 따라 PENDING
    @Test
    @DisplayName("정지된 사용자 초기화의 SUSPENDED 유지와 해제 후 PENDING")
    void 정지된_사용자_초기화의_SUSPENDED_유지와_해제_후_PENDING() {
        userCommandService.suspend(EMPLOYEE_NUMBER);

        userCommandService.resetPassword(EMPLOYEE_NUMBER);
        assertThat(status()).isEqualTo("SUSPENDED");

        userCommandService.resume(EMPLOYEE_NUMBER);
        assertThat(status()).isEqualTo("PENDING");
    }

    // 세션 삭제가 실패하면 같은 트랜잭션의 상태와 비밀번호 변경도 롤백되어 기존 상태, 해시와 세션 유지
    @ParameterizedTest
    @ValueSource(strings = {"suspend", "password-reset"})
    @DisplayName("세션 삭제 실패의 상태와 비밀번호 및 세션 전체 롤백")
    void 세션_삭제_실패의_상태와_비밀번호_및_세션_전체_롤백(String action) {
        authService.login(new LoginRequest(EMPLOYEE_NUMBER, PASSWORD));
        String passwordHash = passwordHash();
        doThrow(new IllegalStateException("세션 삭제 실패")).when(refreshTokenRepository).deleteAllByUser_Id(any());

        ThrowingCallable change = "suspend".equals(action)
                ? () -> userCommandService.suspend(EMPLOYEE_NUMBER)
                : () -> userCommandService.resetPassword(EMPLOYEE_NUMBER);
        assertThatThrownBy(change).isInstanceOf(IllegalStateException.class);

        assertThat(status()).isEqualTo("ACTIVE");
        assertThat(passwordHash()).isEqualTo(passwordHash);
        assertThat(jdbcTemplate.queryForObject(
                "SELECT password_change_required FROM users WHERE id = ?",
                Boolean.class,
                user.getId()
        )).isFalse();
        assertThat(sessionCount()).isEqualTo(1);
    }

    // 상태 변경 전 로그인 세션의 재발급 거부와 내부 세션 확인 무효
    private void assertPreviousSessionRejected(AuthResponse login) {
        assertThat(sessionCount()).isZero();
        assertAuthError(
                () -> authService.refresh(new RefreshRequest(login.refreshToken())),
                ErrorCode.AUTH_REFRESH_TOKEN_INVALID
        );
        long sid = jwtDecoder.decode(login.accessToken()).<Number>getClaim("sid").longValue();
        assertThat(sessionVerificationService.verify(new SessionVerificationRequest(sid, EMPLOYEE_NUMBER)).valid())
                .isFalse();
    }

    // 지정한 오류 코드의 인증 실패 확인
    private void assertAuthError(ThrowingCallable action, ErrorCode errorCode) {
        assertThatThrownBy(action)
                .isInstanceOfSatisfying(BusinessException.class, exception ->
                        assertThat(exception.getErrorCode()).isEqualTo(errorCode));
    }

    // 커밋된 계정 상태 조회 (서비스 트랜잭션 밖에서 실제 저장값 확인)
    private String status() {
        return jdbcTemplate.queryForObject("SELECT status FROM users WHERE id = ?", String.class, user.getId());
    }

    // 커밋된 비밀번호 해시 조회
    private String passwordHash() {
        return jdbcTemplate.queryForObject("SELECT password_hash FROM users WHERE id = ?", String.class, user.getId());
    }

    // 테스트 계정의 세션 수 조회
    private long sessionCount() {
        return jdbcTemplate.queryForObject(
                "SELECT count(*) FROM refresh_tokens WHERE user_id = ?",
                Long.class,
                user.getId()
        );
    }

    // 인증 서비스와 초기화에 사용할 테스트용 비밀번호 해시 도구 구성
    @TestConfiguration
    static class PasswordConfig {

        // 테스트용 BCrypt 비밀번호 해시 도구 구성 (테스트 속도를 위해 낮은 강도 사용)
        @Bean
        PasswordEncoder passwordEncoder() {
            return new BCryptPasswordEncoder(4);
        }
    }
}

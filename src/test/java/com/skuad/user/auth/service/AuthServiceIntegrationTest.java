package com.skuad.user.auth.service;

import com.skuad.user.auth.dto.AuthResponse;
import com.skuad.user.auth.dto.LoginRequest;
import com.skuad.user.auth.dto.RefreshRequest;
import com.skuad.user.auth.repository.RefreshTokenRepository;
import com.skuad.user.auth.token.RefreshTokenGenerator;
import com.skuad.user.global.exception.BusinessException;
import com.skuad.user.global.exception.ErrorCode;
import jakarta.persistence.EntityManager;
import com.skuad.user.global.config.JwtConfig;
import com.skuad.user.support.JwtTestInitializer;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import com.skuad.user.user.repository.UserRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncodingException;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.Clock;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doCallRealMethod;

// 실제 PostgreSQL에서 로그인 저장과 서비스 트랜잭션의 전체 롤백 검증
@DataJpaTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Import({AuthService.class, AccessTokenService.class, RefreshTokenGenerator.class,
        JwtConfig.class, AuthServiceIntegrationTest.PasswordConfig.class})
@ContextConfiguration(initializers = JwtTestInitializer.class)
// 테스트 자체의 롤백 대신 서비스가 실제로 커밋 또는 롤백하는지 확인
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class AuthServiceIntegrationTest {

    // 인증 서비스: 실제 Repository와 트랜잭션을 사용하는 검증 대상
    @Autowired
    private AuthService authService;

    // 사용자 Repository: 커밋된 로그인 시각 재조회와 테스트 계정 정리
    @Autowired
    private UserRepository userRepository;

    // SQL 조회 도구: 서비스 트랜잭션이 끝난 뒤 실제 세션 저장 결과 확인
    @Autowired
    private JdbcTemplate jdbcTemplate;

    // JWT 검증 도구: 응답 토큰과 저장된 세션 ID 및 만료 시각 비교
    @Autowired
    private JwtDecoder jwtDecoder;

    // Access 토큰 발급 서비스: 저장 이후 발급 실패를 재현할 때만 대역 적용
    @MockitoSpyBean
    private AccessTokenService accessTokenService;

    // 세션 조회 대역: 동시 요청이 교체 전 식별자를 조회한 시점을 맞추는 용도
    @MockitoSpyBean
    private RefreshTokenRepository refreshTokenRepository;

    // Clock 대역: 세션 만료 시각과 정확히 일치하는 경계 재현
    @MockitoSpyBean
    private Clock clock;

    // JPA 처리 도구: 해시 UPDATE 이후 실패를 발생시켜 실제 롤백 확인
    @Autowired
    private EntityManager entityManager;

    // 테스트 계정: 각 테스트에서 생성한 계정만 정리
    private User user;

    // 실제 BCrypt 해시를 가진 테스트 계정의 사전 커밋
    @BeforeEach
    void setUp() {
        user = userRepository.saveAndFlush(new User(
                "BR901",
                "테스트",
                null,
                new BCryptPasswordEncoder(4).encode("Example123!"),
                UserRole.BRANCH_STAFF,
                "WH-BR-001",
                UserStatus.ACTIVE,
                false,
                Instant.EPOCH
        ));
    }

    // 다른 테스트의 데이터를 지우지 않고 이번 계정과 연결된 세션만 정리
    @AfterEach
    void cleanUp() {
        jdbcTemplate.update("DELETE FROM refresh_tokens WHERE user_id = ?", user.getId());
        userRepository.deleteById(user.getId());
    }

    // 로그인 결과의 원문은 해시로만 저장하고 추가 로그인도 기존 세션을 유지
    @Test
    @DisplayName("실제 로그인 시각과 세션 저장 및 추가 로그인")
    void 실제_로그인_시각과_세션_저장_및_추가_로그인() {
        AuthResponse response = authService.login(new LoginRequest("BR901", "Example123!"));
        Jwt token = jwtDecoder.decode(response.accessToken());
        long sessionId = ((Number) token.getClaim("sid")).longValue();
        var session = jdbcTemplate.queryForMap("SELECT * FROM refresh_tokens WHERE id = ?", sessionId);

        assertThat(((Number) session.get("user_id")).longValue()).isEqualTo(user.getId());
        assertThat(session.get("token_hash"))
                .isEqualTo(new RefreshTokenGenerator().hash(response.refreshToken()))
                .isNotEqualTo(response.refreshToken());
        assertThat(token.getExpiresAt()).isEqualTo(response.accessTokenExpiresAt());
        User found = userRepository.findById(user.getId()).orElseThrow();
        assertThat(found.getLastLoginAt()).isNotNull();
        assertThat(response.refreshTokenExpiresAt()).isEqualTo(found.getLastLoginAt().plusSeconds(43200));

        authService.login(new LoginRequest("BR901", "Example123!"));
        assertThat(jdbcTemplate.queryForObject(
                "SELECT count(*) FROM refresh_tokens WHERE user_id = ?",
                Long.class,
                user.getId()
        )).isEqualTo(2);
    }

    // 세션 INSERT 이후 서명 실패 시 서비스 트랜잭션이 로그인 시각과 세션을 함께 롤백
    @Test
    @DisplayName("토큰 발급 실패의 로그인 시각과 세션 전체 롤백")
    void 토큰_발급_실패의_로그인_시각과_세션_전체_롤백() {
        doThrow(new JwtEncodingException("테스트 서명 실패"))
                .when(accessTokenService).issue(any(User.class), anyLong());

        assertThatThrownBy(() -> authService.login(new LoginRequest("BR901", "Example123!")))
                .isInstanceOf(JwtEncodingException.class);

        assertThat(userRepository.findById(user.getId()).orElseThrow().getLastLoginAt()).isNull();
        assertThat(jdbcTemplate.queryForObject(
                "SELECT count(*) FROM refresh_tokens WHERE user_id = ?",
                Long.class,
                user.getId()
        )).isZero();
    }

    // 재발급은 사용자 최신 정보를 반영하고 기존 세션과 로그인 시각 유지
    @ParameterizedTest
    @EnumSource(value = UserStatus.class, names = {"ACTIVE", "PENDING"})
    @DisplayName("재발급의 토큰 교체와 고정 세션 및 현재 사용자 정보")
    void 재발급의_토큰_교체와_고정_세션_및_현재_사용자_정보(UserStatus status) {
        jdbcTemplate.update(
                "UPDATE users SET status = ?, password_change_required = ? WHERE id = ?",
                status.name(),
                status == UserStatus.PENDING,
                user.getId()
        );
        AuthResponse login = authService.login(new LoginRequest("BR901", "Example123!"));
        Instant lastLogin = userRepository.findById(user.getId()).orElseThrow().getLastLoginAt();
        jdbcTemplate.update("UPDATE users SET name = ? WHERE id = ?", "변경한 이름", user.getId());

        AuthResponse refreshed = authService.refresh(new RefreshRequest(login.refreshToken()));
        Jwt original = jwtDecoder.decode(login.accessToken());
        Jwt current = jwtDecoder.decode(refreshed.accessToken());
        assertThat(current.getClaimAsString("name")).isEqualTo("변경한 이름");
        assertThat(refreshed.user().status()).isEqualTo(status);
        assertThat(refreshed.refreshToken()).isNotEqualTo(login.refreshToken());
        assertThat(current.<Number>getClaim("sid").longValue())
                .isEqualTo(original.<Number>getClaim("sid").longValue());
        assertThat(refreshed.refreshTokenExpiresAt()).isEqualTo(login.refreshTokenExpiresAt());
        assertThat(userRepository.findById(user.getId()).orElseThrow().getLastLoginAt()).isEqualTo(lastLogin);
        assertThat(jdbcTemplate.queryForObject(
                "SELECT token_hash FROM refresh_tokens WHERE user_id = ?",
                String.class,
                user.getId()
        )).isEqualTo(new RefreshTokenGenerator().hash(refreshed.refreshToken()));
        assertThatThrownBy(() -> authService.refresh(new RefreshRequest(login.refreshToken())))
                .isInstanceOfSatisfying(BusinessException.class, error ->
                        assertThat(error.getErrorCode()).isEqualTo(ErrorCode.AUTH_REFRESH_TOKEN_INVALID));
        // 이전 토큰의 재사용 실패가 현재 토큰을 무효화하지 않는지 확인
        authService.refresh(new RefreshRequest(refreshed.refreshToken()));
    }

    // 만료 시각과 정확히 같으면 재발급과 로그아웃 모두 세션 무효로 판정
    @Test
    @DisplayName("세션 만료 시각 경계의 재발급과 로그아웃 거부")
    void 세션_만료_시각_경계의_재발급과_로그아웃_거부() {
        AuthResponse login = authService.login(new LoginRequest("BR901", "Example123!"));
        long sid = jwtDecoder.decode(login.accessToken()).<Number>getClaim("sid").longValue();
        doReturn(login.refreshTokenExpiresAt()).when(clock).instant();
        assertThatThrownBy(() -> authService.refresh(new RefreshRequest(login.refreshToken())))
                .isInstanceOfSatisfying(BusinessException.class, error ->
                        assertThat(error.getErrorCode()).isEqualTo(ErrorCode.AUTH_REFRESH_TOKEN_INVALID));
        assertThatThrownBy(() -> authService.logout("BR901", sid))
                .isInstanceOfSatisfying(BusinessException.class, error ->
                        assertThat(error.getErrorCode()).isEqualTo(ErrorCode.AUTH_ACCESS_TOKEN_INVALID));
        assertThat(refreshTokenRepository.existsById(sid)).isTrue();
    }

    // 아직 세션이 남아 있는 정지 계정은 재발급 403, 토큰 교체 없이 거부
    @Test
    @DisplayName("유효 Refresh 토큰의 정지 계정 거부")
    void 유효_Refresh_토큰의_정지_계정_거부() {
        AuthResponse login = authService.login(new LoginRequest("BR901", "Example123!"));
        jdbcTemplate.update("UPDATE users SET status = 'SUSPENDED' WHERE id = ?", user.getId());
        assertThatThrownBy(() -> authService.refresh(new RefreshRequest(login.refreshToken())))
                .isInstanceOfSatisfying(BusinessException.class, error ->
                        assertThat(error.getErrorCode()).isEqualTo(ErrorCode.AUTH_ACCOUNT_SUSPENDED));
        assertThat(jdbcTemplate.queryForObject(
                "SELECT token_hash FROM refresh_tokens WHERE user_id = ?",
                String.class,
                user.getId()
        )).isEqualTo(new RefreshTokenGenerator().hash(login.refreshToken()));
    }

    // 본인 세션만 삭제하며 삭제한 토큰의 재발급과 중복 로그아웃 거부
    @Test
    @DisplayName("로그아웃의 현재 세션 삭제와 다른 세션 보존")
    void 로그아웃의_현재_세션_삭제와_다른_세션_보존() {
        AuthResponse first = authService.login(new LoginRequest("BR901", "Example123!"));
        AuthResponse second = authService.login(new LoginRequest("BR901", "Example123!"));
        long sid = jwtDecoder.decode(first.accessToken()).<Number>getClaim("sid").longValue();
        authService.logout("BR901", sid);
        assertThat(refreshTokenRepository.existsById(sid)).isFalse();
        assertThatThrownBy(() -> authService.logout("BR901", sid))
                .isInstanceOfSatisfying(BusinessException.class, error ->
                        assertThat(error.getErrorCode()).isEqualTo(ErrorCode.AUTH_ACCESS_TOKEN_INVALID));
        assertThatThrownBy(() -> authService.refresh(new RefreshRequest(first.refreshToken())))
                .isInstanceOfSatisfying(BusinessException.class, error ->
                        assertThat(error.getErrorCode()).isEqualTo(ErrorCode.AUTH_REFRESH_TOKEN_INVALID));
        authService.refresh(new RefreshRequest(second.refreshToken()));
    }

    // 해시 UPDATE를 DB에 전달한 이후 서명 실패해도 기존 Refresh 토큰 사용 가능
    @Test
    @DisplayName("재발급 실패의 해시 변경 롤백")
    void 재발급_실패의_해시_변경_롤백() {
        AuthResponse login = authService.login(new LoginRequest("BR901", "Example123!"));
        doAnswer(invocation -> {
            entityManager.flush();
            throw new JwtEncodingException("테스트 서명 실패");
        }).when(accessTokenService).issue(any(User.class), anyLong());
        assertThatThrownBy(() -> authService.refresh(new RefreshRequest(login.refreshToken())))
                .isInstanceOf(JwtEncodingException.class);
        assertThat(jdbcTemplate.queryForObject(
                "SELECT token_hash FROM refresh_tokens WHERE user_id = ?",
                String.class,
                user.getId()
        )).isEqualTo(new RefreshTokenGenerator().hash(login.refreshToken()));
        doCallRealMethod().when(accessTokenService).issue(any(User.class), anyLong());
        authService.refresh(new RefreshRequest(login.refreshToken()));
    }

    // 두 트랜잭션에 같은 교체 전 식별자 조회 결과를 전달한 뒤 동일 사용자의 락 획득 (행 잠금) 시도
    @Test
    @DisplayName("동시 재발급 한 건 성공과 새 토큰 유지")
    void 동시_재발급_한_건_성공과_새_토큰_유지() throws Exception {
        AuthResponse login = authService.login(new LoginRequest("BR901", "Example123!"));
        String hash = new RefreshTokenGenerator().hash(login.refreshToken());
        var reference = refreshTokenRepository.findReferenceByTokenHash(hash);
        CountDownLatch referencesRead = new CountDownLatch(2);
        doAnswer(invocation -> {
            referencesRead.countDown();
            if (!referencesRead.await(10, TimeUnit.SECONDS)) {
                throw new IllegalStateException("동시 조회 대기 시간 초과");
            }
            return reference;
        }).when(refreshTokenRepository).findReferenceByTokenHash(hash);

        var executor = Executors.newFixedThreadPool(2);
        try {
            var first = executor.submit(() -> refreshResult(login.refreshToken()));
            var second = executor.submit(() -> refreshResult(login.refreshToken()));
            var results = List.of(first.get(15, TimeUnit.SECONDS), second.get(15, TimeUnit.SECONDS));
            assertThat(results.stream().filter(AuthResponse.class::isInstance).count()).isEqualTo(1);
            assertThat(results).contains(ErrorCode.AUTH_REFRESH_TOKEN_INVALID);
            AuthResponse success = (AuthResponse) results.stream().filter(AuthResponse.class::isInstance)
                    .findFirst().orElseThrow();
            authService.refresh(new RefreshRequest(success.refreshToken()));
        } finally {
            executor.shutdownNow();
            assertThat(executor.awaitTermination(10, TimeUnit.SECONDS)).isTrue();
        }
    }

    // 재발급이 사용자 락을 유지하는 동안 로그아웃 요청, 교체된 토큰도 최종 삭제 확인
    @Test
    @DisplayName("재발급과 로그아웃 경합 후 세션 삭제")
    void 재발급과_로그아웃_경합_후_세션_삭제() throws Exception {
        AuthResponse login = authService.login(new LoginRequest("BR901", "Example123!"));
        long sid = jwtDecoder.decode(login.accessToken()).<Number>getClaim("sid").longValue();
        CountDownLatch issuing = new CountDownLatch(1);
        CountDownLatch logoutStarted = new CountDownLatch(1);
        doAnswer(invocation -> {
            issuing.countDown();
            if (!logoutStarted.await(10, TimeUnit.SECONDS)) {
                throw new IllegalStateException("로그아웃 시작 대기 시간 초과");
            }
            return invocation.callRealMethod();
        }).when(accessTokenService).issue(any(User.class), anyLong());

        var executor = Executors.newFixedThreadPool(2);
        try {
            var refreshed = executor.submit(() -> authService.refresh(new RefreshRequest(login.refreshToken())));
            var loggedOut = executor.submit(() -> {
                if (!issuing.await(10, TimeUnit.SECONDS)) {
                    throw new IllegalStateException("재발급 시작 대기 시간 초과");
                }
                logoutStarted.countDown();
                authService.logout("BR901", sid);
                return true;
            });
            AuthResponse result = refreshed.get(15, TimeUnit.SECONDS);
            assertThat(loggedOut.get(15, TimeUnit.SECONDS)).isTrue();
            assertThat(refreshTokenRepository.existsById(sid)).isFalse();
            assertThatThrownBy(() -> authService.refresh(new RefreshRequest(result.refreshToken())))
                    .isInstanceOfSatisfying(BusinessException.class, error ->
                            assertThat(error.getErrorCode()).isEqualTo(ErrorCode.AUTH_REFRESH_TOKEN_INVALID));
        } finally {
            executor.shutdownNow();
            assertThat(executor.awaitTermination(10, TimeUnit.SECONDS)).isTrue();
        }
    }

    // 동시 요청 결과에서 예상한 인증 오류만 값으로 수집, 다른 실패는 테스트 실패로 전달
    private Object refreshResult(String refreshToken) {
        try {
            return authService.refresh(new RefreshRequest(refreshToken));
        } catch (BusinessException exception) {
            return exception.getErrorCode();
        }
    }

    // SecurityFilterChain을 로드하지 않고 서비스에 필요한 비밀번호 해시 도구만 등록
    @TestConfiguration(proxyBeanMethods = false)
    static class PasswordConfig {

        // 테스트용 BCrypt 비밀번호 해시 도구 구성
        @Bean
        PasswordEncoder passwordEncoder() {
            return new BCryptPasswordEncoder(4);
        }
    }
}

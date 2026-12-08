package com.skuad.user.auth.service;

import com.skuad.user.auth.dto.AuthResponse;
import com.skuad.user.auth.dto.LoginRequest;
import com.skuad.user.auth.dto.PasswordChangeRequest;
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
import java.util.concurrent.CompletableFuture;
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
import static org.mockito.Mockito.mockingDetails;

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

    // 사용자 Repository: 실제 락 획득 시점 조율과 커밋 결과 조회 및 테스트 계정 정리
    @MockitoSpyBean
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
    @DisplayName("재발급 중 로그아웃의 세션 삭제와 새 토큰 거부")
    void 재발급_중_로그아웃의_세션_삭제와_새_토큰_거부() throws Exception {
        AuthResponse login = authService.login(new LoginRequest("BR901", "Example123!"));
        long sid = jwtDecoder.decode(login.accessToken()).<Number>getClaim("sid").longValue();
        CompletableFuture<Integer> refreshBackend = new CompletableFuture<>();
        CompletableFuture<Integer> logoutBackend = new CompletableFuture<>();
        CountDownLatch continueRefresh = new CountDownLatch(1);
        doAnswer(invocation -> {
            refreshBackend.complete(((Number) entityManager.createNativeQuery("SELECT pg_backend_pid()")
                    .getSingleResult()).intValue());
            if (!continueRefresh.await(20, TimeUnit.SECONDS)) {
                throw new IllegalStateException("재발급 진행 대기 시간 초과");
            }
            return invocation.callRealMethod();
        }).when(accessTokenService).issue(any(User.class), anyLong());
        // 로그아웃 트랜잭션의 DB 연결 식별자 기록 후 실제 사용자 락 획득 시도
        // Repository 프록시는 추상 메서드이므로 기본 Answer를 통해 실제 DB 조회에 위임
        var repositoryAnswer = mockingDetails(userRepository).getMockCreationSettings().getDefaultAnswer();
        doAnswer(invocation -> {
            logoutBackend.complete(((Number) entityManager.createNativeQuery("SELECT pg_backend_pid()")
                    .getSingleResult()).intValue());
            return repositoryAnswer.answer(invocation);
        }).when(userRepository).findByEmployeeNumberForUpdate("BR901");

        var executor = Executors.newFixedThreadPool(2);
        try {
            var refreshed = executor.submit(() -> authService.refresh(new RefreshRequest(login.refreshToken())));
            var loggedOut = executor.submit(() -> {
                refreshBackend.get(10, TimeUnit.SECONDS);
                authService.logout("BR901", sid);
                return true;
            });
            int refreshPid = refreshBackend.get(10, TimeUnit.SECONDS);
            int logoutPid = logoutBackend.get(10, TimeUnit.SECONDS);

            // 로그아웃이 재발급 트랜잭션의 락을 기다리는지 DB에서 확인 (최대 10초)
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            boolean waitingForRefresh = false;
            while (System.nanoTime() < deadline) {
                waitingForRefresh = Boolean.TRUE.equals(jdbcTemplate.queryForObject(
                        "SELECT ? = ANY(pg_blocking_pids(?))",
                        Boolean.class,
                        refreshPid,
                        logoutPid
                ));
                if (waitingForRefresh) {
                    break;
                }
                Thread.sleep(20);
            }
            assertThat(waitingForRefresh).as("재발급이 유지하는 락에 대한 로그아웃의 DB 대기").isTrue();
            continueRefresh.countDown();
            AuthResponse result = refreshed.get(15, TimeUnit.SECONDS);
            assertThat(loggedOut.get(15, TimeUnit.SECONDS)).isTrue();
            assertThat(refreshTokenRepository.existsById(sid)).isFalse();
            assertThatThrownBy(() -> authService.refresh(new RefreshRequest(result.refreshToken())))
                    .isInstanceOfSatisfying(BusinessException.class, error ->
                            assertThat(error.getErrorCode()).isEqualTo(ErrorCode.AUTH_REFRESH_TOKEN_INVALID));
        } finally {
            continueRefresh.countDown();
            executor.shutdownNow();
            assertThat(executor.awaitTermination(10, TimeUnit.SECONDS)).isTrue();
        }
    }

    // 비밀번호와 상태를 변경하고 모든 기존 세션을 삭제한 뒤 새 세션만 남기는지 검증
    @ParameterizedTest
    @EnumSource(value = UserStatus.class, names = {"ACTIVE", "PENDING"})
    @DisplayName("실제 비밀번호 변경과 전체 세션 교체 및 상태 전환")
    void 실제_비밀번호_변경과_전체_세션_교체_및_상태_전환(UserStatus status) {
        jdbcTemplate.update(
                "UPDATE users SET status = ?, password_change_required = ? WHERE id = ?",
                status.name(), status == UserStatus.PENDING, user.getId()
        );
        AuthResponse first = authService.login(new LoginRequest("BR901", "Example123!"));
        AuthResponse second = authService.login(new LoginRequest("BR901", "Example123!"));
        Instant loggedInAt = userRepository.findById(user.getId()).orElseThrow().getLastLoginAt();
        long sid = jwtDecoder.decode(first.accessToken()).<Number>getClaim("sid").longValue();

        AuthResponse changed = authService.changePassword(
                "BR901", sid, new PasswordChangeRequest("Example123!", "NewPass456!", "NewPass456!")
        );

        User found = userRepository.findById(user.getId()).orElseThrow();
        assertThat(new BCryptPasswordEncoder(4).matches("NewPass456!", found.getPasswordHash())).isTrue();
        assertThat(found.getPasswordChangedAt()).isNotNull();
        assertThat(found.getLastLoginAt()).isEqualTo(loggedInAt);
        assertThat(found.getStatus()).isEqualTo(UserStatus.ACTIVE);
        assertThat(found.isPasswordChangeRequired()).isFalse();
        assertThat(changed.refreshTokenExpiresAt()).isEqualTo(found.getPasswordChangedAt().plusSeconds(43200));
        Jwt token = jwtDecoder.decode(changed.accessToken());
        assertThat(token.<Number>getClaim("sid").longValue()).isNotEqualTo(sid);
        assertThat(token.getClaimAsString("status")).isEqualTo("ACTIVE");
        assertThat(jdbcTemplate.queryForObject(
                "SELECT count(*) FROM refresh_tokens WHERE user_id = ?", Long.class, user.getId()
        )).isEqualTo(1);
        for (AuthResponse previous : List.of(first, second)) {
            assertThatThrownBy(() -> authService.refresh(new RefreshRequest(previous.refreshToken())))
                    .isInstanceOfSatisfying(BusinessException.class, error ->
                            assertThat(error.getErrorCode()).isEqualTo(ErrorCode.AUTH_REFRESH_TOKEN_INVALID));
        }
        authService.refresh(new RefreshRequest(changed.refreshToken()));
        assertThatThrownBy(() -> authService.login(new LoginRequest("BR901", "Example123!")))
                .isInstanceOfSatisfying(BusinessException.class, error ->
                        assertThat(error.getErrorCode()).isEqualTo(ErrorCode.AUTH_LOGIN_FAILED));
        authService.login(new LoginRequest("BR901", "NewPass456!"));
    }

    // 비밀번호 UPDATE와 세션 DELETE 및 INSERT를 DB에 전달한 뒤 실패해도 기존 상태 복구
    @Test
    @DisplayName("비밀번호 변경의 실제 쓰기 이후 전체 롤백")
    void 비밀번호_변경의_실제_쓰기_이후_전체_롤백() {
        jdbcTemplate.update(
                "UPDATE users SET status = 'PENDING', password_change_required = true WHERE id = ?", user.getId()
        );
        AuthResponse first = authService.login(new LoginRequest("BR901", "Example123!"));
        AuthResponse second = authService.login(new LoginRequest("BR901", "Example123!"));
        String previousHash = userRepository.findById(user.getId()).orElseThrow().getPasswordHash();
        long sid = jwtDecoder.decode(first.accessToken()).<Number>getClaim("sid").longValue();
        doAnswer(invocation -> {
            entityManager.flush();
            throw new JwtEncodingException("테스트 서명 실패");
        }).when(accessTokenService).issue(any(User.class), anyLong());

        assertThatThrownBy(() -> authService.changePassword(
                "BR901", sid, new PasswordChangeRequest("Example123!", "NewPass456!", "NewPass456!")
        )).isInstanceOf(JwtEncodingException.class);

        User found = userRepository.findById(user.getId()).orElseThrow();
        assertThat(found.getPasswordHash()).isEqualTo(previousHash);
        assertThat(found.getPasswordChangedAt()).isNull();
        assertThat(found.getStatus()).isEqualTo(UserStatus.PENDING);
        assertThat(found.isPasswordChangeRequired()).isTrue();
        assertThat(jdbcTemplate.queryForObject(
                "SELECT count(*) FROM refresh_tokens WHERE user_id = ?", Long.class, user.getId()
        )).isEqualTo(2);
        doCallRealMethod().when(accessTokenService).issue(any(User.class), anyLong());
        authService.refresh(new RefreshRequest(first.refreshToken()));
        authService.refresh(new RefreshRequest(second.refreshToken()));
    }

    // 두 변경 요청의 사용자 조회 시작을 맞춘 뒤 실제 DB 락으로 순서대로 처리
    @Test
    @DisplayName("동시 비밀번호 변경 한 건 성공과 이전 세션 거부")
    void 동시_비밀번호_변경_한_건_성공과_이전_세션_거부() throws Exception {
        AuthResponse login = authService.login(new LoginRequest("BR901", "Example123!"));
        long sid = jwtDecoder.decode(login.accessToken()).<Number>getClaim("sid").longValue();
        CountDownLatch requestsStarted = new CountDownLatch(2);
        // Repository 프록시는 추상 메서드이므로 기본 Answer를 통해 실제 DB 조회에 위임
        var repositoryAnswer = mockingDetails(userRepository).getMockCreationSettings().getDefaultAnswer();
        doAnswer(invocation -> {
            requestsStarted.countDown();
            if (!requestsStarted.await(10, TimeUnit.SECONDS)) {
                throw new IllegalStateException("비밀번호 변경 시작 대기 시간 초과");
            }
            return repositoryAnswer.answer(invocation);
        }).when(userRepository).findByEmployeeNumberForUpdate("BR901");

        var executor = Executors.newFixedThreadPool(2);
        try {
            var first = executor.submit(() -> passwordChangeResult(sid));
            var second = executor.submit(() -> passwordChangeResult(sid));
            var results = List.of(first.get(15, TimeUnit.SECONDS), second.get(15, TimeUnit.SECONDS));
            assertThat(results.stream().filter(AuthResponse.class::isInstance).count()).isEqualTo(1);
            assertThat(results).contains(ErrorCode.AUTH_ACCESS_TOKEN_INVALID);
            assertThat(jdbcTemplate.queryForObject(
                    "SELECT count(*) FROM refresh_tokens WHERE user_id = ?", Long.class, user.getId()
            )).isEqualTo(1);
            AuthResponse success = (AuthResponse) results.stream().filter(AuthResponse.class::isInstance)
                    .findFirst().orElseThrow();
            authService.refresh(new RefreshRequest(success.refreshToken()));
        } finally {
            executor.shutdownNow();
            assertThat(executor.awaitTermination(10, TimeUnit.SECONDS)).isTrue();
        }
    }

    // 변경 요청이 사용자 락을 유지할 때 이전 비밀번호 로그인과 이전 세션의 재발급 및 로그아웃 대기와 거부, 새 세션 유지 검증
    @ParameterizedTest
    @ValueSource(strings = {"LOGIN", "REFRESH", "LOGOUT"})
    @DisplayName("비밀번호 변경 중 로그인과 재발급 및 로그아웃의 이전 자격 거부")
    void 비밀번호_변경_중_로그인과_재발급_및_로그아웃의_이전_자격_거부(String operation) throws Exception {
        AuthResponse login = authService.login(new LoginRequest("BR901", "Example123!"));
        long sid = jwtDecoder.decode(login.accessToken()).<Number>getClaim("sid").longValue();
        CountDownLatch issuing = new CountDownLatch(1);
        CountDownLatch authenticationStarted = new CountDownLatch(1);
        // Repository 프록시의 기본 Answer로 실제 조회와 DB 락 획득 유지
        var repositoryAnswer = mockingDetails(userRepository).getMockCreationSettings().getDefaultAnswer();
        doAnswer(invocation -> {
            issuing.countDown();
            if (!authenticationStarted.await(10, TimeUnit.SECONDS)) {
                throw new IllegalStateException("인증 요청 시작 대기 시간 초과");
            }
            return invocation.callRealMethod();
        }).when(accessTokenService).issue(any(User.class), anyLong());
        // 로그인과 로그아웃은 비밀번호 변경과 같은 사번 기준 락 조회를 사용하므로 변경 토큰 발급 이후의 조회만 시작 신호로 사용
        if (!operation.equals("REFRESH")) {
            doAnswer(invocation -> {
                if (issuing.getCount() == 0) {
                    authenticationStarted.countDown();
                }
                return repositoryAnswer.answer(invocation);
            }).when(userRepository).findByEmployeeNumberForUpdate("BR901");
        } else {
            doAnswer(invocation -> {
                authenticationStarted.countDown();
                return repositoryAnswer.answer(invocation);
            }).when(userRepository).findByIdForUpdate(user.getId());
        }

        var executor = Executors.newFixedThreadPool(2);
        try {
            var changed = executor.submit(() -> passwordChangeResult(sid));
            var authentication = executor.submit(() -> {
                if (!issuing.await(10, TimeUnit.SECONDS)) {
                    throw new IllegalStateException("변경 토큰 발급 대기 시간 초과");
                }
                try {
                    Object result = switch (operation) {
                        case "LOGIN" -> authService.login(new LoginRequest("BR901", "Example123!"));
                        case "REFRESH" -> authService.refresh(new RefreshRequest(login.refreshToken()));
                        default -> {
                            authService.logout("BR901", sid);
                            yield true;
                        }
                    };
                    return result;
                } catch (BusinessException exception) {
                    return exception.getErrorCode();
                }
            });
            assertThat(changed.get(15, TimeUnit.SECONDS)).isInstanceOf(AuthResponse.class);
            assertThat(authentication.get(15, TimeUnit.SECONDS)).isEqualTo(switch (operation) {
                case "LOGIN" -> ErrorCode.AUTH_LOGIN_FAILED;
                case "REFRESH" -> ErrorCode.AUTH_REFRESH_TOKEN_INVALID;
                default -> ErrorCode.AUTH_ACCESS_TOKEN_INVALID;
            });

            // 비밀번호 변경이 만든 새 세션 1건만 남고, 이전 sid가 아닌지 확인 (이전 토큰의 로그아웃이 새 세션을 삭제하지 않음)
            assertThat(jdbcTemplate.queryForList(
                    "SELECT id FROM refresh_tokens WHERE user_id = ?",
                    Long.class,
                    user.getId()
            )).singleElement().isNotEqualTo(sid);
        } finally {
            executor.shutdownNow();
            assertThat(executor.awaitTermination(10, TimeUnit.SECONDS)).isTrue();
        }
    }

    // 동시 비밀번호 변경 결과에서 예상한 업무 오류만 값으로 수집
    private Object passwordChangeResult(long sid) {
        try {
            return authService.changePassword(
                    "BR901", sid, new PasswordChangeRequest("Example123!", "NewPass456!", "NewPass456!")
            );
        } catch (BusinessException exception) {
            return exception.getErrorCode();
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

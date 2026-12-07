package com.skuad.user.auth.service;

import com.skuad.user.auth.dto.AuthResponse;
import com.skuad.user.auth.dto.LoginRequest;
import com.skuad.user.auth.token.RefreshTokenGenerator;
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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.doThrow;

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

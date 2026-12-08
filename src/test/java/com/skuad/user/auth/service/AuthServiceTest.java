package com.skuad.user.auth.service;

import com.skuad.user.auth.domain.RefreshToken;
import com.skuad.user.auth.dto.AuthResponse;
import com.skuad.user.auth.dto.LoginRequest;
import com.skuad.user.auth.dto.RefreshRequest;
import com.skuad.user.auth.repository.RefreshTokenRepository;
import com.skuad.user.auth.token.RefreshTokenGenerator;
import com.skuad.user.global.config.JwtProperties;
import com.skuad.user.global.exception.BusinessException;
import com.skuad.user.global.exception.ErrorCode;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import com.skuad.user.user.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

// 로그인 상태 분기, 더미 해시 비교와 저장할 세션 및 응답 검증
@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    // 로그인 기준 시각 (UTC 2026-12-04 09:00)
    private static final Instant NOW = Instant.parse("2026-12-04T09:00:00Z");

    // 사용자 Repository 대역: 사번에 따른 조회 결과 설정
    @Mock
    private UserRepository userRepository;

    // 세션 Repository 대역: 저장할 해시와 시각 확인
    @Mock
    private RefreshTokenRepository refreshTokenRepository;

    // Access 토큰 발급 대역: 세션 ID 전달과 응답 만료 시각 확인
    @Mock
    private AccessTokenService accessTokenService;

    // 비밀번호 해시 도구: 빠른 테스트용 강도와 실제 BCrypt 비교 사용
    private PasswordEncoder passwordEncoder;

    // Refresh 토큰 생성 도구: 응답 원문과 저장 해시 비교
    private final RefreshTokenGenerator generator = new RefreshTokenGenerator();

    // 인증 서비스: 고정 Clock과 Repository 대역으로 로그인 분기 검증
    private AuthService service;

    // 앱 시작과 같은 생성자 호출로 더미 해시를 한 번 준비
    @BeforeEach
    void setUp() {
        passwordEncoder = spy(new BCryptPasswordEncoder(4));
        service = new AuthService(
                userRepository,
                refreshTokenRepository,
                passwordEncoder,
                generator,
                accessTokenService,
                Clock.fixed(NOW, ZoneOffset.UTC),
                new JwtProperties(
                        "http://user-auth:8080",
                        "unused-key",
                        Duration.ofHours(12)
                )
        );
    }

    // 허용된 상태의 로그인 시각, 세션 해시와 고정 유효기간 및 인증 결과 확인
    @ParameterizedTest
    @EnumSource(value = UserStatus.class, names = {"ACTIVE", "PENDING"})
    @DisplayName("ACTIVE와 PENDING 로그인 및 세션 생성")
    void ACTIVE와_PENDING_로그인_및_세션_생성(UserStatus status) {
        User user = user(status);
        when(userRepository.findByEmployeeNumberForUpdate("BR002")).thenReturn(Optional.of(user));
        RefreshToken saved = mock(RefreshToken.class);
        when(saved.getId()).thenReturn(42L);
        when(refreshTokenRepository.save(any(RefreshToken.class))).thenReturn(saved);
        Jwt token = Jwt.withTokenValue("test-access-token")
                .header("alg", "RS256")
                .subject("BR002")
                .issuedAt(NOW)
                .expiresAt(NOW.plusSeconds(1800))
                .build();
        when(accessTokenService.issue(user, 42L)).thenReturn(token);

        AuthResponse response = service.login(new LoginRequest(" BR002 ", "Example123!"));

        ArgumentCaptor<RefreshToken> session = ArgumentCaptor.forClass(RefreshToken.class);
        verify(refreshTokenRepository).save(session.capture());
        assertThat(session.getValue().getUser()).isSameAs(user);
        assertThat(session.getValue().getTokenHash()).isEqualTo(generator.hash(response.refreshToken()));
        assertThat(session.getValue().getCreatedAt()).isEqualTo(NOW);
        assertThat(session.getValue().getExpiresAt()).isEqualTo(NOW.plusSeconds(43200));
        assertThat(user.getLastLoginAt()).isEqualTo(NOW);
        assertThat(response.accessToken()).isEqualTo(token.getTokenValue());
        assertThat(response.accessTokenExpiresAt()).isEqualTo(token.getExpiresAt());
        assertThat(response.refreshTokenExpiresAt()).isEqualTo(session.getValue().getExpiresAt());
        assertThat(response.user().status()).isEqualTo(status);
        assertThat(response.user().tenancyType()).isEqualTo("BRANCH");
        assertThat(response.user().passwordChangeRequired()).isEqualTo(status == UserStatus.PENDING);
    }

    // 사번이 없어도 현재 설정으로 만든 더미 해시와 비교하고 저장 없이 동일 실패 반환
    @Test
    @DisplayName("없는 사번의 더미 해시 비교와 로그인 거부")
    void 없는_사번의_더미_해시_비교와_로그인_거부() {
        when(userRepository.findByEmployeeNumberForUpdate("UNKNOWN")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.login(new LoginRequest("UNKNOWN", "Example123!")))
                .isInstanceOfSatisfying(BusinessException.class, exception ->
                        assertThat(exception.getErrorCode()).isEqualTo(ErrorCode.AUTH_LOGIN_FAILED));

        verify(passwordEncoder).encode("unavailable-account-password");
        verify(passwordEncoder).matches(eq("Example123!"), anyString());
        verifyNoInteractions(refreshTokenRepository, accessTokenService);
    }

    // 정지 계정도 비밀번호가 틀리면 계정 상태 대신 동일 로그인 실패 반환
    @ParameterizedTest
    @EnumSource(UserStatus.class)
    @DisplayName("상태와 관계없는 비밀번호 불일치 거부")
    void 상태와_관계없는_비밀번호_불일치_거부(UserStatus status) {
        User user = user(status);
        when(userRepository.findByEmployeeNumberForUpdate("BR002")).thenReturn(Optional.of(user));

        assertThatThrownBy(() -> service.login(new LoginRequest("BR002", "Wrong123!")))
                .isInstanceOfSatisfying(BusinessException.class, exception ->
                        assertThat(exception.getErrorCode()).isEqualTo(ErrorCode.AUTH_LOGIN_FAILED));

        assertThat(user.getLastLoginAt()).isNull();
        verify(refreshTokenRepository, never()).save(any());
        verifyNoInteractions(accessTokenService);
    }

    // 비밀번호가 일치한 정지 계정은 토큰과 세션 생성 없이 별도 오류 반환
    @Test
    @DisplayName("비밀번호가 일치하는 정지 계정 거부")
    void 비밀번호가_일치하는_정지_계정_거부() {
        User user = user(UserStatus.SUSPENDED);
        when(userRepository.findByEmployeeNumberForUpdate("BR002")).thenReturn(Optional.of(user));

        assertThatThrownBy(() -> service.login(new LoginRequest("BR002", "Example123!")))
                .isInstanceOfSatisfying(BusinessException.class, exception ->
                        assertThat(exception.getErrorCode()).isEqualTo(ErrorCode.AUTH_ACCOUNT_SUSPENDED));

        assertThat(user.getLastLoginAt()).isNull();
        verifyNoInteractions(refreshTokenRepository, accessTokenService);
    }

    // 등록되지 않은 토큰은 사용자 락 획득 (행 잠금)이나 토큰 발급 없이 재발급 거부
    @Test
    @DisplayName("없는 Refresh 토큰의 재발급 거부")
    void 없는_Refresh_토큰의_재발급_거부() {
        assertThatThrownBy(() -> service.refresh(new RefreshRequest("unknown")))
                .isInstanceOfSatisfying(BusinessException.class, error ->
                        assertThat(error.getErrorCode()).isEqualTo(ErrorCode.AUTH_REFRESH_TOKEN_INVALID));
        verifyNoInteractions(userRepository, accessTokenService);
    }

    // 다른 사용자 소유의 sid는 삭제하지 않고 무효 세션으로 거부
    @Test
    @DisplayName("다른 사용자 세션의 로그아웃 거부")
    void 다른_사용자_세션의_로그아웃_거부() {
        User user = user(UserStatus.ACTIVE);
        ReflectionTestUtils.setField(user, "id", 1L);
        when(userRepository.findByEmployeeNumberForUpdate("BR002")).thenReturn(Optional.of(user));
        assertThatThrownBy(() -> service.logout("BR002", 42L))
                .isInstanceOfSatisfying(BusinessException.class, error ->
                        assertThat(error.getErrorCode()).isEqualTo(ErrorCode.AUTH_ACCESS_TOKEN_INVALID));
        verify(refreshTokenRepository).findByIdAndUser_Id(42L, 1L);
        verify(refreshTokenRepository, never()).delete(any(RefreshToken.class));
    }

    // 상태 분기 검증에 필요한 실제 사용자와 BCrypt 해시 생성
    private User user(UserStatus status) {
        return new User(
                "BR002",
                "정민수",
                null,
                passwordEncoder.encode("Example123!"),
                UserRole.BRANCH_STAFF,
                "WH-BR-001",
                status,
                status == UserStatus.PENDING,
                Instant.EPOCH
        );
    }
}

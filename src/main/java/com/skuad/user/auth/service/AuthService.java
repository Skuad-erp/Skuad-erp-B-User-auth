package com.skuad.user.auth.service;

import com.skuad.user.auth.domain.RefreshToken;
import com.skuad.user.auth.dto.AuthResponse;
import com.skuad.user.auth.dto.LoginRequest;
import com.skuad.user.auth.repository.RefreshTokenRepository;
import com.skuad.user.auth.token.RefreshTokenGenerator;
import com.skuad.user.global.config.JwtProperties;
import com.skuad.user.global.exception.BusinessException;
import com.skuad.user.global.exception.ErrorCode;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserStatus;
import com.skuad.user.user.repository.UserRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

// 로그인 자격과 상태를 확인하고 로그인 시각 갱신 및 세션과 인증 토큰 생성
@Service
public class AuthService {

    // 사용자 Repository: 사용자 행 잠금과 현재 인증 정보 조회
    private final UserRepository userRepository;

    // 세션 Repository: Refresh 토큰 해시와 고정 만료 시각 저장
    private final RefreshTokenRepository refreshTokenRepository;

    // 비밀번호 해시 도구: 실제 계정과 더미 해시의 BCrypt 비교
    private final PasswordEncoder passwordEncoder;

    // Refresh 토큰 생성 도구: 무작위 원문 생성과 저장용 해시 변환
    private final RefreshTokenGenerator refreshTokenGenerator;

    // Access 토큰 발급 서비스: 저장한 세션 ID를 포함한 서명 토큰 발급
    private final AccessTokenService accessTokenService;

    // Clock: 잠금 후 로그인 시각과 세션 만료 시각 계산
    private final Clock clock;

    // 인증 설정: Refresh 토큰 유효기간 조회
    private final JwtProperties properties;

    // 더미 비밀번호 해시: 사번 유무에 따른 응답 시간 차이를 완화하기 위해 사용 (시작 시 한 번 생성)
    private final String dummyPasswordHash;

    // 생성자: 인증 의존성과 현재 BCrypt 설정으로 만든 더미 해시 준비
    public AuthService(
            UserRepository userRepository,
            RefreshTokenRepository refreshTokenRepository,
            PasswordEncoder passwordEncoder,
            RefreshTokenGenerator refreshTokenGenerator,
            AccessTokenService accessTokenService,
            Clock clock,
            JwtProperties properties
    ) {
        this.userRepository = userRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.passwordEncoder = passwordEncoder;
        this.refreshTokenGenerator = refreshTokenGenerator;
        this.accessTokenService = accessTokenService;
        this.clock = clock;
        this.properties = properties;
        this.dummyPasswordHash = passwordEncoder.encode("unavailable-account-password");
    }

    // 사용자 인증, 로그인 시각 갱신, 로그인 세션 생성 및 인증 토큰 발급
    // 단일 트랜잭션: 세션 저장 또는 토큰 발급 실패 시 로그인 시각과 세션 저장을 함께 롤백
    @Transactional
    public AuthResponse login(LoginRequest request) {
        // 사번으로 사용자 조회 및 해당 DB 행 잠금
        // 비밀번호 변경과 로그인이 동시에 발생할 때 변경 이전 비밀번호로 세션이 생성되는 것을 방지
        User user = userRepository.findByEmployeeNumberForUpdate(request.employeeNumber())
                .orElse(null);

        // 사번이 존재하지 않는 경우에도 더미 해시와 비밀번호 비교
        // 인증 처리 시간 차이를 이용한 계정 존재 여부 추측 가능성 완화
        if (user == null) {
            passwordEncoder.matches(request.password(), dummyPasswordHash);
            throw new BusinessException(ErrorCode.AUTH_LOGIN_FAILED);
        }

        // 입력한 비밀번호와 DB에 저장된 BCrypt 해시 비교 (불일치 시 로그인 거부)
        if (!passwordEncoder.matches(request.password(), user.getPasswordHash())) {
            throw new BusinessException(ErrorCode.AUTH_LOGIN_FAILED);
        }

        // 비밀번호 일치 확인 후 계정 상태 검사 (정지 계정은 로그인 거부)
        // 비밀번호가 일치하지 않는 요청에 계정 상태가 노출되는 것을 방지
        if (user.getStatus() == UserStatus.SUSPENDED) {
            throw new BusinessException(ErrorCode.AUTH_ACCOUNT_SUSPENDED);
        }

        // 사용자 인증 완료 시점의 UTC 시각 조회 (초 단위 기록)
        Instant loggedInAt = clock.instant().truncatedTo(ChronoUnit.SECONDS);

        // Refresh 토큰 만료 시각 계산 (로그인 시각 + 유효기간)
        Instant expiresAt = loggedInAt.plus(properties.refreshTokenTtl());

        // 무작위 Refresh 토큰 생성
        String refreshToken = refreshTokenGenerator.generate();

        // 사용자의 마지막 로그인 시각 갱신 (Dirty Checking: JPA 변경 감지로 DB에 반영)
        user.recordLogin(loggedInAt);

        // 로그인 세션 생성 및 저장 (Refresh 토큰 원문 대신 SHA-256 해시 저장)
        RefreshToken session = refreshTokenRepository.save(new RefreshToken(
                user,
                refreshTokenGenerator.hash(refreshToken),
                expiresAt,
                loggedInAt
        ));

        // 저장된 로그인 세션 ID를 sid 클레임으로 사용하여 Access 토큰 발급
        Jwt accessToken = accessTokenService.issue(user, session.getId());

        // 사용자 정보와 인증 토큰 및 만료 시각을 응답 DTO로 구성하여 반환
        return AuthResponse.of(user, accessToken, refreshToken, expiresAt);
    }
}

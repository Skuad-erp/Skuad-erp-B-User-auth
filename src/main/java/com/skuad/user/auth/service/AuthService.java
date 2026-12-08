package com.skuad.user.auth.service;

import com.skuad.user.auth.domain.RefreshToken;
import com.skuad.user.auth.dto.AuthResponse;
import com.skuad.user.auth.dto.LoginRequest;
import com.skuad.user.auth.dto.PasswordChangeRequest;
import com.skuad.user.auth.dto.RefreshRequest;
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
import java.util.Map;

// 로그인과 토큰 재발급, 비밀번호 변경 및 현재 로그인 세션 종료
@Service
public class AuthService {

    // 사용자 Repository: 사용자 락 획득 (행 잠금)과 현재 인증 정보 조회
    private final UserRepository userRepository;

    // 세션 Repository: Refresh 토큰 해시와 고정 만료 시각 저장
    private final RefreshTokenRepository refreshTokenRepository;

    // 비밀번호 해시 도구: 실제 계정과 더미 해시의 BCrypt 비교
    private final PasswordEncoder passwordEncoder;

    // Refresh 토큰 생성 도구: 무작위 원문 생성과 저장용 해시 변환
    private final RefreshTokenGenerator refreshTokenGenerator;

    // Access 토큰 발급 서비스: 저장한 세션 ID를 포함한 서명 토큰 발급
    private final AccessTokenService accessTokenService;

    // Clock: 락 획득 (행 잠금) 후 로그인 시각과 세션 만료 시각 계산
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
        // 사번으로 사용자 조회 및 락 획득 (행 잠금)
        // 비밀번호 변경과 로그인이 동시에 발생할 때 변경 전 비밀번호로 세션이 생성되는 것을 방지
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

    // Refresh 토큰 검증 및 교체, 현재 사용자 정보로 Access 토큰 재발급
    // 단일 트랜잭션: 토큰 발급 실패 시 Refresh 토큰 해시 변경을 롤백하여 기존 토큰 유지
    @Transactional
    public AuthResponse refresh(RefreshRequest request) {
        // 요청받은 Refresh 토큰 원문을 SHA-256 해시로 변환
        String hash = refreshTokenGenerator.hash(request.refreshToken());

        // Refresh 토큰 해시로 세션 ID와 사용자 ID 조회 (일치하는 해시가 없으면 재발급 거부)
        // 식별자만 조회(Projection): 락 획득 전에 RefreshToken 엔티티가 영속성 컨텍스트에 등록되는 것을 방지
        var reference = refreshTokenRepository.findReferenceByTokenHash(hash)
                .orElseThrow(() -> new BusinessException(ErrorCode.AUTH_REFRESH_TOKEN_INVALID));

        // 사용자 ID로 사용자 조회 및 락 획득 (행 잠금)
        // 동일 사용자의 동시 재발급, 로그아웃 및 비밀번호 변경 간 동시성 문제 방지
        User user = userRepository.findByIdForUpdate(reference.getUserId())
                .orElseThrow(() -> new BusinessException(ErrorCode.AUTH_REFRESH_TOKEN_INVALID));

        // 사용자 락 획득 (행 잠금) 이후 세션 ID와 사용자 ID로 현재 세션 조회 (세션 존재 여부와 소유자 확인)
        RefreshToken session = refreshTokenRepository.findByIdAndUser_Id(reference.getSessionId(), user.getId())
                .orElseThrow(() -> new BusinessException(ErrorCode.AUTH_REFRESH_TOKEN_INVALID));

        // 사용자 락 획득 (행 잠금) 이후의 현재 UTC 시각 조회
        Instant now = clock.instant();

        // 요청받은 Refresh 토큰 해시와 DB에 저장된 해시 비교 및 만료 시각 검사
        // 다른 요청에서 이미 교체한 토큰이거나 만료된 토큰이면 재발급 거부 (기존 세션 유지)
        if (!hash.equals(session.getTokenHash()) || !now.isBefore(session.getExpiresAt())) {
            throw new BusinessException(ErrorCode.AUTH_REFRESH_TOKEN_INVALID);
        }

        // Refresh 토큰 검증 완료 후 계정 상태 검사 (정지 계정은 재발급 거부)
        if (user.getStatus() == UserStatus.SUSPENDED) {
            throw new BusinessException(ErrorCode.AUTH_ACCOUNT_SUSPENDED);
        }

        // 새 Refresh 토큰 생성
        String refreshToken = refreshTokenGenerator.generate();

        // 기존 세션의 Refresh 토큰 해시 교체 (세션 ID, 생성 시각과 만료 시각 유지)
        // Dirty Checking: JPA 변경 감지로 DB에 반영
        session.changeTokenHash(refreshTokenGenerator.hash(refreshToken));

        // 현재 사용자 정보와 기존 세션 ID를 사용하여 새로운 Access 토큰 발급
        Jwt accessToken = accessTokenService.issue(user, session.getId());

        // 사용자 정보와 새 인증 토큰 및 만료 시각을 응답 DTO로 구성하여 반환
        return AuthResponse.of(user, accessToken, refreshToken, session.getExpiresAt());
    }

    // 현재 Access 토큰의 사번과 sid에 해당하는 로그인 세션 삭제
    // 단일 트랜잭션: 세션 검증 및 삭제 과정에서 사용자 락을 유지하여 동시성 문제 방지
    @Transactional
    public void logout(String employeeNumber, long sessionId) {
        // Access 토큰의 sub 클레임(사번)으로 사용자 조회 및 락 획득 (행 잠금)
        // 동일 사용자의 토큰 재발급과 로그아웃 간 동시성 문제 방지
        User user = userRepository.findByEmployeeNumberForUpdate(employeeNumber)
                .orElseThrow(() -> new BusinessException(ErrorCode.AUTH_ACCESS_TOKEN_INVALID));

        // Access 토큰의 sid 클레임(세션 ID)과 사용자 ID로 세션 조회
        // 세션 존재 여부와 소유자 확인 (다른 사용자의 세션 삭제 방지)
        RefreshToken session = refreshTokenRepository.findByIdAndUser_Id(sessionId, user.getId())
                .orElseThrow(() -> new BusinessException(ErrorCode.AUTH_ACCESS_TOKEN_INVALID));

        // 세션 만료 여부와 계정 정지 여부 검사 (만료된 세션 또는 정지 계정은 거부)
        if (!clock.instant().isBefore(session.getExpiresAt()) || user.getStatus() == UserStatus.SUSPENDED) {
            throw new BusinessException(ErrorCode.AUTH_ACCESS_TOKEN_INVALID);
        }

        // 현재 로그인 세션만 삭제 (동일 사용자의 다른 로그인 세션 유지)
        refreshTokenRepository.delete(session);
    }

    // 본인 비밀번호 변경과 기존 모든 세션 삭제 및 새 인증 토큰 발급
    // 단일 트랜잭션: 비밀번호 갱신, 세션 삭제 및 저장, 토큰 발급 중 실패 시 전체 롤백
    @Transactional
    public AuthResponse changePassword(
            String employeeNumber,
            long sessionId,
            PasswordChangeRequest request
    ) {
        // 새 비밀번호와 확인값의 일치 여부 검사 (DB 조회가 필요 없는 입력 검증이므로 사용자 행 락 획득 전에 수행)
        // 불일치 시 요청 필드명(newPasswordConfirm)을 기준으로 검증 오류 반환
        if (!request.newPassword().equals(request.newPasswordConfirm())) {
            throw new BusinessException(
                    ErrorCode.VALIDATION_ERROR,
                    ErrorCode.VALIDATION_ERROR.getMessage(),
                    Map.of("newPasswordConfirm", "새 비밀번호가 일치하지 않습니다.")
            );
        }

        // 인증된 사번으로 사용자 조회 및 락 획득 (행 잠금)
        // 비밀번호 변경과 로그인, 재발급, 로그아웃 간 동시성 문제 방지
        User user = userRepository.findByEmployeeNumberForUpdate(employeeNumber)
                .orElseThrow(() -> new BusinessException(ErrorCode.AUTH_ACCESS_TOKEN_INVALID));

        // 락 획득 (행 잠금) 후 세션 ID와 사용자 ID로 현재 로그인 세션 조회
        // 세션 존재 여부와 소유자 확인, 삭제되었거나 다른 사용자의 세션이면 변경 거부
        RefreshToken session = refreshTokenRepository.findByIdAndUser_Id(sessionId, user.getId())
                .orElseThrow(() -> new BusinessException(ErrorCode.AUTH_ACCESS_TOKEN_INVALID));


        // 세션 만료 여부 검사, 현재 시각이 세션 만료 시각 이상이면 변경 거부
        if (!clock.instant().isBefore(session.getExpiresAt())) {
            throw new BusinessException(ErrorCode.AUTH_ACCESS_TOKEN_INVALID);
        }

        // 유효한 세션이 남아 있어도 정지 계정은 비밀번호 변경 거부
        if (user.getStatus() == UserStatus.SUSPENDED) {
            throw new BusinessException(ErrorCode.AUTH_ACCOUNT_SUSPENDED);
        }

        // 세션과 계정 상태 검증 완료 후 현재 비밀번호와 DB에 저장된 비밀번호 해시 비교, 불일치 시 변경 거부
        if (!passwordEncoder.matches(request.currentPassword(), user.getPasswordHash())) {
            throw new BusinessException(ErrorCode.AUTH_CURRENT_PASSWORD_MISMATCH);
        }

        // 새 비밀번호와 DB에 저장된 비밀번호 해시의 일치 여부 검사 (현재 비밀번호 재사용 방지)
        if (passwordEncoder.matches(request.newPassword(), user.getPasswordHash())) {
            throw new BusinessException(ErrorCode.AUTH_PASSWORD_SAME_AS_CURRENT);
        }

        // 새 비밀번호를 BCrypt 해시로 변환
        String passwordHash = passwordEncoder.encode(request.newPassword());
        // 비밀번호 변경 시점의 UTC 시각 조회 (초 단위 기록)
        Instant changedAt = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        // 새 세션의 만료 시각 계산 (비밀번호 변경 시각 + 유효기간)
        Instant expiresAt = changedAt.plus(properties.refreshTokenTtl());

        // 비밀번호 해시와 변경 시각 갱신 (Dirty Checking: JPA 변경 감지로 DB에 반영)
        // PENDING 계정은 ACTIVE로 전환하고 비밀번호 변경 의무 해제
        // 비밀번호 변경은 로그인과 별개이므로 lastLoginAt(마지막 로그인 시각) 유지
        user.changePassword(passwordHash, changedAt);

        // 현재 세션을 포함한 사용자의 기존 로그인 세션 전체 삭제
        // 비밀번호 변경 이전에 발급된 모든 Refresh 토큰의 재사용 차단
        refreshTokenRepository.deleteAllByUser_Id(user.getId());

        // 새 Refresh 토큰 생성
        String refreshToken = refreshTokenGenerator.generate();

        // 새 로그인 세션 생성 및 저장
        RefreshToken newSession = refreshTokenRepository.save(new RefreshToken(
                user,
                refreshTokenGenerator.hash(refreshToken), // 원문 대신 SHA-256 해시 저장
                expiresAt,
                changedAt
        ));

        // 변경된 사용자 정보와 새 로그인 세션 ID를 기준으로 Access 토큰 발급
        Jwt accessToken = accessTokenService.issue(user, newSession.getId());

        // 변경된 사용자 정보와 인증 토큰 및 만료 시각을 응답 DTO로 구성하여 반환
        return AuthResponse.of(user, accessToken, refreshToken, expiresAt);
    }
}

package com.skuad.user.auth.service;

import com.skuad.user.auth.dto.SessionVerificationRequest;
import com.skuad.user.auth.dto.SessionVerificationResponse;
import com.skuad.user.auth.repository.RefreshTokenRepository;
import com.skuad.user.user.domain.UserStatus;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;

// Gateway가 전달한 세션 ID와 사번으로 로그인 세션 유효 여부 확인
@Service
@RequiredArgsConstructor
public class SessionVerificationService {

    // Refresh 토큰 Repository: 세션 소유자, 계정 상태 및 만료 시각 조회
    private final RefreshTokenRepository refreshTokenRepository;

    // Clock: UTC 기준 세션 만료 판정
    private final Clock clock;

    // 저장된 세션과 요청 사번을 비교하고 만료 및 계정 상태 검사
    @Transactional(readOnly = true)
    public SessionVerificationResponse verify(SessionVerificationRequest request) {
        return refreshTokenRepository
                // 세션 ID로 DB에 저장된 로그인 세션 조회 (Optional로 반환)
                .findVerificationById(request.sid())
                // 소유자 사번, 계정 상태, 만료 시각 검사 (모든 조건을 만족하는 세션만 유지)
                .filter(session ->
                        session.getEmployeeNumber().equals(request.employeeNumber()) // Access 토큰 사번 = DB 로그인 세션 사번
                        && session.getStatus() != UserStatus.SUSPENDED               // 정지 계정(SUSPENDED) X
                        && clock.instant().isBefore(session.getExpiresAt()))         // 현재 시각 DB < 로그인 세션 만료 시각
                // 유효한 세션 존재 → 응답 DTO로 변환
                .map(session ->
                        new SessionVerificationResponse(true, session.getExpiresAt()))
                // 세션 없음 또는 무효 → 무효 응답 DTO 생성
                .orElseGet(() ->
                        new SessionVerificationResponse(false, null));
    }
}

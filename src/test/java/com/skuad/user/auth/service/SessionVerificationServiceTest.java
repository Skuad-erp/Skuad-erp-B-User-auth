package com.skuad.user.auth.service;

import com.skuad.user.auth.dto.SessionVerificationRequest;
import com.skuad.user.auth.dto.SessionVerificationResponse;
import com.skuad.user.auth.repository.RefreshTokenRepository;
import com.skuad.user.auth.repository.RefreshTokenRepository.SessionVerification;
import com.skuad.user.user.domain.UserStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

// 세션 소유자, 계정 상태와 고정 만료 시각에 따른 유효성 검증
class SessionVerificationServiceTest {

    // 기준 시각, 세션 ID와 요청 사번: 검증 사례에서 공통으로 사용하는 고정값
    private static final Instant NOW = Instant.parse("2026-12-10T09:00:00Z");
    private static final long SESSION_ID = 1024L;
    private static final String EMPLOYEE_NUMBER = "BR002";

    // Refresh 토큰 Repository: 조회 결과에 따른 세션 판정 설정
    private final RefreshTokenRepository repository = mock(RefreshTokenRepository.class);

    // 세션 확인 서비스: 고정 Clock으로 만료 경계 검증
    private final SessionVerificationService service = new SessionVerificationService(
            repository,
            Clock.fixed(NOW, ZoneOffset.UTC)
    );

    // 유효한 두 상태와 소유자 불일치, 정지 및 만료 사례의 응답 비교
    @ParameterizedTest
    @CsvSource({
            "BR002, ACTIVE, 1, true",
            "BR002, PENDING, 1, true",
            "BR003, ACTIVE, 1, false",
            "BR002, SUSPENDED, 1, false",
            "BR002, ACTIVE, 0, false",
            "BR002, ACTIVE, -1, false"
    })
    @DisplayName("세션 소유자와 계정 상태 및 만료 경계에 따른 유효성 판정")
    void 세션_소유자와_계정_상태_및_만료_경계에_따른_유효성_판정(
            String owner,
            UserStatus status,
            long remainingSeconds,
            boolean valid
    ) {
        Instant expiresAt = NOW.plusSeconds(remainingSeconds);
        SessionVerification session = mock(SessionVerification.class);
        when(session.getEmployeeNumber()).thenReturn(owner);
        when(session.getStatus()).thenReturn(status);
        when(session.getExpiresAt()).thenReturn(expiresAt);
        when(repository.findVerificationById(SESSION_ID)).thenReturn(Optional.of(session));

        assertThat(service.verify(new SessionVerificationRequest(SESSION_ID, EMPLOYEE_NUMBER)))
                .isEqualTo(new SessionVerificationResponse(valid, valid ? expiresAt : null));
    }

    // 조회 결과가 없으면 무효 응답과 null 만료 시각 반환
    @Test
    @DisplayName("존재하지 않는 세션의 무효 응답")
    void 존재하지_않는_세션의_무효_응답() {
        when(repository.findVerificationById(SESSION_ID)).thenReturn(Optional.empty());

        assertThat(service.verify(new SessionVerificationRequest(SESSION_ID, EMPLOYEE_NUMBER)))
                .isEqualTo(new SessionVerificationResponse(false, null));
    }
}

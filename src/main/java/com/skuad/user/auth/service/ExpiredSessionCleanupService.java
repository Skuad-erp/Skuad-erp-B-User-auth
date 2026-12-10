package com.skuad.user.auth.service;

import com.skuad.user.auth.repository.RefreshTokenRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.util.concurrent.TimeUnit;

// 만료된 로그인 세션의 주기적 정리
@Service
@RequiredArgsConstructor
public class ExpiredSessionCleanupService {

    // 실행 간격: 첫 실행과 후속 실행의 대기 시간 (분)
    private static final long INTERVAL_MINUTES = 10;

    // 삭제 한도: 한 트랜잭션에서 정리할 최대 세션 수
    private static final int BATCH_SIZE = 500;

    // Refresh 토큰 Repository: 사용자 락 획득 후 만료 세션 삭제
    private final RefreshTokenRepository refreshTokenRepository;

    // Clock: UTC 기준 세션 만료 판정
    private final Clock clock;

    // 10분 간격 실행, 실행당 한 batch(최대 500 세션) 정리
    @Scheduled( // 메서드의 자동 실행 시각 또는 주기를 지정하는 어노테이션
            initialDelay = INTERVAL_MINUTES,
            fixedDelay = INTERVAL_MINUTES,
            timeUnit = TimeUnit.MINUTES
    )
    @Transactional
    public void cleanupExpiredSessions() {
        Instant cutoff = clock.instant();
        refreshTokenRepository.deleteExpiredBatch(cutoff, BATCH_SIZE);
    }
}

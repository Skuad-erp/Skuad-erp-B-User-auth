package com.skuad.user.auth.repository;

import com.skuad.user.auth.domain.RefreshToken;
import com.skuad.user.user.domain.UserStatus;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Optional;

// Refresh 토큰 Repository (로그인 세션별 토큰 해시와 고정 만료 시각 저장)
public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Long> {

    // 사용자 ID에 해당하는 모든 Refresh 토큰 삭제 (사용자 역할/소속/비밀번호 변경, 정지/비밀번호 초기화 시 기존 세션 종료)
    void deleteAllByUser_Id(Long userId);

    // 토큰 해시로 세션과 사용자 식별자(ID)만 조회 (Projection)
    // 사용자 락 획득 (행 잠금) 전 RefreshToken 엔티티가 영속성 컨텍스트에 등록되는 것을 방지
    @Query("""
            SELECT r.id AS sessionId,
                   r.user.id AS userId
            FROM RefreshToken r
            WHERE r.tokenHash = :hash
            """)
    Optional<SessionReference> findReferenceByTokenHash(@Param("hash") String hash);

    // 세션 ID와 사용자 ID로 세션 재조회 (세션 존재 여부와 소유자 확인)
    // 사용자 락 획득 (행 잠금) 이후 조회
    Optional<RefreshToken> findByIdAndUser_Id(Long id, Long userId);

    // 세션 ID로 소유자 사번, 계정 상태와 만료 시각만 조회 (Projection)
    @Query("""
            SELECT u.employeeNumber AS employeeNumber,
                   u.status AS status,
                   r.expiresAt AS expiresAt
            FROM RefreshToken r
            JOIN r.user u
            WHERE r.id = :id
            """)
    Optional<SessionVerification> findVerificationById(@Param("id") Long id);

    // 만료 시각, 세션 ID 순으로 삭제 대상 선택 (락이 잡힌 사용자 제외)
    // 인증 변경과 같은 순서로 사용자 락 획득 (행 잠금) 후 세션 삭제
    @Modifying // 데이터 조회가 아닌 변경 또는 삭제 쿼리임을 지정
    @Query(value = """
            DELETE FROM refresh_tokens
            WHERE id IN (
                /* refresh_tokens와 users 테이블을 사용자 ID로 연결 (추후 세션 소유자의 사용자 행에 락을 걸기 위한 목적) */
                SELECT r.id
                FROM refresh_tokens r
                JOIN users u ON u.id = r.user_id
                /* 만료된 세션(세션 만료 시각이 기준 시각과 같거나 이전인 경우)만 삭제 대상으로 선택 */
                WHERE r.expires_at <= :cutoff
                /* 삭제 대상의 순서 지정(1. 만료 시각이 빠른 순서 / 2. 세션 ID가 작은 순서) */
                ORDER BY r.expires_at, r.id
                /* 한 번의 정리작업 당 최대 삭제 건수 제한 */
                LIMIT :limit
                /* 사용자 행 잠금(쓰기 락 획득) 및 이미 잠긴 사용자 건너뛰기 */
                FOR UPDATE OF u SKIP LOCKED
            )
            """, nativeQuery = true)
    int deleteExpiredBatch(@Param("cutoff") Instant cutoff, @Param("limit") int limit);

    // 세션 유효성 판정에 필요한 값만 반환하는 인터페이스 기반 Projection
    interface SessionVerification {

        // getter: 세션 소유자 사번 조회
        String getEmployeeNumber();

        // getter: 세션 소유자의 계정 상태 조회
        UserStatus getStatus();

        // getter: 세션의 고정 만료 시각 조회
        Instant getExpiresAt();
    }

    // 세션 ID와 사용자 ID만 반환하기 위한 인터페이스 기반 Projection
    interface SessionReference {

        // getter: 로그인 세션 식별자 조회
        Long getSessionId();

        // getter: 세션 소유자 식별자 조회
        Long getUserId();
    }
}

package com.skuad.user.user.repository;

import com.skuad.user.auth.domain.RefreshToken;
import com.skuad.user.auth.repository.RefreshTokenRepository;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import org.hibernate.exception.ConstraintViolationException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.jpa.test.autoconfigure.TestEntityManager;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.sql.SQLException;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

// 실제 PostgreSQL에서 V1과 V2의 스키마, 엔티티 매핑, 제약조건 및 만료 세션 정리 검증
// 기본 롤백 대상에서 제외한 락 테스트의 데이터는 해당 테스트에서 직접 정리

// JPA 저장과 조회에 필요한 구성만 로드하고 기본적으로 테스트 데이터 변경을 롤백
@DataJpaTest
// 내장 DB(ex. H2)로 교체하지 않고 환경변수로 지정한 PostgreSQL 사용
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
class UserPersistenceTest {

    // 등록 시각 (서울 2026-01-01 00:00)
    private static final Instant CREATED_AT = Instant.parse("2025-12-31T15:00:00Z");

    // 만료 기준 시각: 다른 테스트의 세션 데이터와 분리한 고정 시각
    private static final Instant CLEANUP_CUTOFF = Instant.parse("2000-01-01T00:00:00Z");

    // Refresh 토큰 Repository: 만료 세션 삭제와 잔존 여부 확인
    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    // 트랜잭션 관리자: 사용자 락 획득과 만료 세션 정리를 별도 트랜잭션으로 검증
    @Autowired
    private PlatformTransactionManager transactionManager;

    // SQL 실행 도구: 락 대기 시간 제한과 커밋된 테스트 데이터 정리
    @Autowired
    private JdbcTemplate jdbcTemplate;

    // 사용자 Repository: 사번 기준 조회와 저장 제약 검증에 사용
    @Autowired
    private UserRepository userRepository;

    // JPA 테스트 보조 객체: 엔티티 저장, DB 반영과 재조회에 사용
    @Autowired
    private TestEntityManager entityManager;

    // 저장 후 영속성 컨텍스트를 비운 재조회에서 전체 필드와 null 컬럼 유지
    @Test
    @DisplayName("사용자 전체 필드의 저장과 재조회")
    void 사용자_전체_필드의_저장과_재조회() {
        // persistAndFlush(): 엔티티 저장과 flush로 즉시 DB 반영
        Long id = entityManager.persistAndFlush(user("HQ001", null)).getId();
        // 메모리에 보관된 엔티티를 비워 다음 조회가 실제 DB 값을 읽도록 처리
        entityManager.clear();

        User found = entityManager.find(User.class, id);

        assertThat(found.getEmployeeNumber()).isEqualTo("HQ001");
        assertThat(found.getName()).isEqualTo("김영희");
        assertThat(found.getPosition()).isNull();
        assertThat(found.getPasswordHash()).isEqualTo("hash");
        assertThat(found.getRole()).isEqualTo(UserRole.HQ_MANAGER);
        assertThat(found.getTenancyCode()).isEqualTo("HQ");
        assertThat(found.getStatus()).isEqualTo(UserStatus.ACTIVE);
        assertThat(found.getCreatedAt()).isEqualTo(CREATED_AT);
        assertThat(found.getLastLoginAt()).isNull();
        assertThat(found.getPasswordChangedAt()).isNull();
        assertThat(found.isPasswordChangeRequired()).isFalse();
    }

    // 역할과 상태의 enum 이름 문자열 저장
    @Test
    @DisplayName("역할과 상태의 문자열 저장")
    void 역할과_상태의_문자열_저장() {
        Long id = entityManager.persistAndFlush(user("HQ001", "부장")).getId();

        Object[] row = (Object[]) entityManager.getEntityManager()
                .createNativeQuery("""
                        SELECT role,
                               status
                        FROM users
                        WHERE id = :id
                        """)
                .setParameter("id", id)
                .getSingleResult();

        assertThat(row).containsExactly("HQ_MANAGER", "ACTIVE");
    }

    // 직접 SQL로 정의되지 않은 역할을 저장할 때 CHECK 제약 위반
    @Test
    @DisplayName("정의되지 않은 역할 저장 거부")
    void 정의되지_않은_역할_저장_거부() {
        Long id = entityManager.persistAndFlush(user("HQ001", "부장")).getId();

        // DB 메시지 언어와 무관한 SQLState 23514로 CHECK 제약 위반 확인
        assertThatThrownBy(() -> entityManager.getEntityManager()
                .createNativeQuery("UPDATE users SET role = :role WHERE id = :id")
                .setParameter("role", "INVALID_ROLE")
                .setParameter("id", id)
                .executeUpdate())
                .isInstanceOf(ConstraintViolationException.class)
                .rootCause()
                .isInstanceOfSatisfying(SQLException.class, exception ->
                        assertThat(exception.getSQLState()).isEqualTo("23514"));
    }

    // 직접 SQL로 정의되지 않은 상태를 저장할 때 CHECK 제약 위반
    @Test
    @DisplayName("정의되지 않은 계정 상태 저장 거부")
    void 정의되지_않은_계정_상태_저장_거부() {
        Long id = entityManager.persistAndFlush(user("HQ001", "부장")).getId();

        // SQLState 23514: CHECK 제약 위반
        assertThatThrownBy(() -> entityManager.getEntityManager()
                .createNativeQuery("UPDATE users SET status = :status WHERE id = :id")
                .setParameter("status", "INVALID_STATUS")
                .setParameter("id", id)
                .executeUpdate())
                .isInstanceOf(ConstraintViolationException.class)
                .rootCause()
                .isInstanceOfSatisfying(SQLException.class, exception ->
                        assertThat(exception.getSQLState()).isEqualTo("23514"));
    }

    // 사번 기준 조회와 존재 확인
    @Test
    @DisplayName("사번 기준 사용자 조회와 존재 확인")
    void 사번_기준_사용자_조회와_존재_확인() {
        userRepository.saveAndFlush(user("HQ001", "부장"));

        assertThat(userRepository.findByEmployeeNumber("HQ001")).isPresent();
        assertThat(userRepository.existsByEmployeeNumber("HQ001")).isTrue();
        assertThat(userRepository.findByEmployeeNumber("HQ999")).isEmpty();
        assertThat(userRepository.existsByEmployeeNumber("HQ999")).isFalse();
    }

    // 같은 사번의 두 번째 저장 시 UNIQUE 제약 위반
    @Test
    @DisplayName("사번 중복 저장 거부")
    void 사번_중복_저장_거부() {
        userRepository.saveAndFlush(user("HQ001", "부장"));

        assertThatThrownBy(() -> userRepository.saveAndFlush(user("HQ001", "과장")))
                .isInstanceOf(DataIntegrityViolationException.class)
                .rootCause()
                .hasMessageContaining("uk_users_employee_number");
    }

    // 세션의 사용자 참조와 만료 시각 저장 및 재조회
    @Test
    @DisplayName("세션의 사용자 참조 저장과 재조회")
    void 세션의_사용자_참조_저장과_재조회() {
        User user = entityManager.persist(user("HQ001", "부장"));
        Instant expiresAt = CREATED_AT.plusSeconds(12 * 60 * 60);
        Long sessionId = entityManager.persistAndFlush(
                new RefreshToken(user, "a".repeat(64), expiresAt, CREATED_AT)
        ).getId();
        entityManager.clear();

        RefreshToken found = entityManager.find(RefreshToken.class, sessionId);

        assertThat(found.getUser().getId()).isEqualTo(user.getId());
        assertThat(found.getTokenHash()).isEqualTo("a".repeat(64));
        assertThat(found.getExpiresAt()).isEqualTo(expiresAt);
        assertThat(found.getCreatedAt()).isEqualTo(CREATED_AT);
    }

    // 같은 사용자의 서로 다른 Refresh 토큰 해시를 가진 세션 두 개 저장과 재조회
    @Test
    @DisplayName("같은 사용자의 여러 로그인 세션 저장")
    void 같은_사용자의_여러_로그인_세션_저장() {
        User user = entityManager.persist(user("HQ001", "부장"));
        Long firstId = entityManager.persistAndFlush(session(user, "a".repeat(64))).getId();
        Long secondId = entityManager.persistAndFlush(session(user, "b".repeat(64))).getId();
        entityManager.clear();

        RefreshToken first = entityManager.find(RefreshToken.class, firstId);
        RefreshToken second = entityManager.find(RefreshToken.class, secondId);

        assertThat(firstId).isNotEqualTo(secondId);
        assertThat(first.getUser().getId()).isEqualTo(user.getId());
        assertThat(second.getUser().getId()).isEqualTo(user.getId());
        assertThat(first.getTokenHash()).isEqualTo("a".repeat(64));
        assertThat(second.getTokenHash()).isEqualTo("b".repeat(64));
    }

    // 서로 다른 사용자라도 같은 Refresh 토큰 해시의 세션 저장 시 UNIQUE 제약 위반
    @Test
    @DisplayName("Refresh 토큰 해시 중복 저장 거부")
    void Refresh_토큰_해시_중복_저장_거부() {
        User firstUser = entityManager.persist(user("HQ001", "부장"));
        User secondUser = entityManager.persist(user("HQ002", "과장"));
        entityManager.persistAndFlush(session(firstUser, "a".repeat(64)));

        // SQLState 23505: UNIQUE 제약 위반
        assertThatThrownBy(() -> entityManager.persistAndFlush(session(secondUser, "a".repeat(64))))
                .isInstanceOf(ConstraintViolationException.class)
                .rootCause()
                .isInstanceOfSatisfying(SQLException.class, exception ->
                        assertThat(exception.getSQLState()).isEqualTo("23505"));
    }

    // 존재하지 않는 사용자를 참조하는 세션 저장 시 FK 제약 위반
    @Test
    @DisplayName("존재하지 않는 사용자의 세션 저장 거부")
    void 존재하지_않는_사용자의_세션_저장_거부() {
        // SQLState 23503: FK 제약 위반
        assertThatThrownBy(() -> entityManager.getEntityManager()
                .createNativeQuery("""
                        INSERT INTO refresh_tokens (user_id, token_hash, expires_at, created_at)
                        VALUES (-1, :tokenHash, now(), now())
                        """)
                .setParameter("tokenHash", "b".repeat(64))
                .executeUpdate())
                .isInstanceOf(ConstraintViolationException.class)
                .rootCause()
                .isInstanceOfSatisfying(SQLException.class, exception ->
                        assertThat(exception.getSQLState()).isEqualTo("23503"));
    }

    // 삭제 대상 선택 순서(만료 시각, 세션 ID), 실행당 삭제 한도와 유효 세션 보존 검증
    @Test
    @DisplayName("만료 경계와 배치 한도에 따른 세션 정리")
    void 만료_경계와_배치_한도에_따른_세션_정리() {
        User owner = entityManager.persist(user("CLEANUP-BATCH", "부장"));
        Long before = entityManager.persist(expiringSession(owner, "a", CLEANUP_CUTOFF.minusSeconds(1)))
                .getId();
        Long firstAt = entityManager.persist(expiringSession(owner, "b", CLEANUP_CUTOFF))
                .getId();
        Long secondAt = entityManager.persist(expiringSession(owner, "c", CLEANUP_CUTOFF))
                .getId();
        Long after = entityManager.persist(expiringSession(owner, "d", CLEANUP_CUTOFF.plusSeconds(1)))
                .getId();
        entityManager.flush();
        entityManager.clear();

        assertThat(refreshTokenRepository.deleteExpiredBatch(CLEANUP_CUTOFF, 2)).isEqualTo(2);
        assertThat(refreshTokenRepository.findAllById(List.of(before, firstAt, secondAt, after)))
                .extracting(RefreshToken::getId)
                .containsExactlyInAnyOrder(secondAt, after);

        assertThat(refreshTokenRepository.deleteExpiredBatch(CLEANUP_CUTOFF, 2)).isEqualTo(1);
        assertThat(refreshTokenRepository.findAllById(List.of(before, firstAt, secondAt, after)))
                .extracting(RefreshToken::getId)
                .containsExactly(after);
    }

    // 사용자 락을 유지한 별도 트랜잭션과 세션 정리의 동시 실행 검증
    @Test
    @DisplayName("락이 잡힌 사용자의 세션 보존과 락 해제 후 정리")
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    void 락이_잡힌_사용자의_세션_보존과_락_해제_후_정리() {
        TransactionTemplate transaction = new TransactionTemplate(transactionManager);
        TransactionTemplate cleanupTransaction = new TransactionTemplate(transactionManager);
        cleanupTransaction.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);

        // 두 트랜잭션에서 조회할 수 있도록 계정과 세션을 먼저 커밋
        List<RefreshToken> sessions = transaction.execute(status -> {
            User lockedUser = entityManager.persist(user("CLEANUP-LOCKED", "부장"));
            User availableUser = entityManager.persist(user("CLEANUP-AVAILABLE", "과장"));
            RefreshToken locked = entityManager.persist(
                    expiringSession(lockedUser, "e", CLEANUP_CUTOFF.minusSeconds(1))
            );
            RefreshToken available = entityManager.persist(
                    expiringSession(availableUser, "f", CLEANUP_CUTOFF)
            );
            return List.of(locked, available);
        });
        RefreshToken locked = sessions.get(0);
        RefreshToken available = sessions.get(1);

        try {
            transaction.executeWithoutResult(lockStatus -> {
                assertThat(userRepository.findByIdForUpdate(locked.getUser().getId())).isPresent();

                cleanupTransaction.executeWithoutResult(cleanupStatus -> {
                    // SKIP LOCKED 누락으로 대기하는 경우 테스트를 빠르게 실패 처리
                    jdbcTemplate.execute("SET LOCAL lock_timeout = '2s'");
                    assertThat(refreshTokenRepository.deleteExpiredBatch(CLEANUP_CUTOFF, 2)).isEqualTo(1);
                    assertThat(refreshTokenRepository.existsById(locked.getId())).isTrue();
                    assertThat(refreshTokenRepository.existsById(available.getId())).isFalse();
                });
            });

            transaction.executeWithoutResult(status -> {
                assertThat(refreshTokenRepository.deleteExpiredBatch(CLEANUP_CUTOFF, 2)).isEqualTo(1);
                assertThat(refreshTokenRepository.existsById(locked.getId())).isFalse();
            });
        } finally {
            // 자동 롤백 대상이 아닌 테스트 계정과 세션만 삭제
            transaction.executeWithoutResult(status -> {
                for (RefreshToken session : sessions) {
                    Long userId = session.getUser().getId();
                    jdbcTemplate.update("DELETE FROM refresh_tokens WHERE user_id = ?", userId);
                    jdbcTemplate.update("DELETE FROM users WHERE id = ?", userId);
                }
            });
        }
    }

    // 사용자별 세션 조회와 만료 세션 정리에 필요한 인덱스 생성
    @Test
    @DisplayName("세션 사용자 ID와 만료 시각 인덱스 생성")
    void 세션_사용자_ID와_만료_시각_인덱스_생성() {
        List<?> indexNames = entityManager.getEntityManager()
                .createNativeQuery("SELECT indexname FROM pg_indexes WHERE tablename = 'refresh_tokens'")
                .getResultList();

        assertThat(indexNames).anyMatch("idx_refresh_tokens_user_id"::equals);
        assertThat(indexNames).anyMatch("idx_refresh_tokens_expires_at_id"::equals);
    }

    // 전달한 사번과 직급으로 ACTIVE 본사 매니저 계정 생성
    private static User user(String employeeNumber, String position) {
        return new User(
                employeeNumber,
                "김영희",
                position,
                "hash",
                UserRole.HQ_MANAGER,
                "HQ",
                UserStatus.ACTIVE,
                false,
                CREATED_AT
        );
    }

    // 지정한 만료 시각으로 테스트 세션 생성
    private static RefreshToken expiringSession(User user, String hashCharacter, Instant expiresAt) {
        return new RefreshToken(user, hashCharacter.repeat(64), expiresAt, expiresAt.minusSeconds(60));
    }

    // 전달한 사용자와 Refresh 토큰 해시로 테스트 세션 생성
    private static RefreshToken session(User user, String tokenHash) {
        return new RefreshToken(user, tokenHash, CREATED_AT.plusSeconds(60), CREATED_AT);
    }
}

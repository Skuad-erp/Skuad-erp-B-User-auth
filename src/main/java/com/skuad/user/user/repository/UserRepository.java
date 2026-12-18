package com.skuad.user.user.repository;

import com.skuad.user.user.domain.User;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;

// 사용자 계정 Repository (계정 저장, 사번 기준 조회)
public interface UserRepository extends JpaRepository<User, Long>, JpaSpecificationExecutor<User> {

    // 사번으로 사용자 계정 조회 (없으면 빈 Optional 반환)
    Optional<User> findByEmployeeNumber(String employeeNumber);

    // 사번으로 사용자 조회 및 락 획득 (행 잠금)
    // 로그인/로그아웃/비밀번호 변경과 사용자 정보 수정, 정지/해제/비밀번호 초기화 간 동시성 문제 방지
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
            SELECT u
            FROM User u
            WHERE u.employeeNumber = :employeeNumber
            """)
    Optional<User> findByEmployeeNumberForUpdate(@Param("employeeNumber") String employeeNumber);

    // 사용자 ID로 사용자 조회 및 락 획득 (행 잠금)
    // 동시 재발급과 세션 삭제 간 동시성 문제 방지
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
            SELECT u
            FROM User u
            WHERE u.id = :id
            """)
    Optional<User> findByIdForUpdate(@Param("id") Long id);

    // 사번으로 사용자 계정 존재 여부 조회 (등록할 사번의 중복 확인 용도)
    boolean existsByEmployeeNumber(String employeeNumber);
}

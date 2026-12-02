package com.skuad.user.user.repository;

import com.skuad.user.user.domain.User;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

// 사용자 계정 저장과 사번 기준 조회를 담당하는 Repository
public interface UserRepository extends JpaRepository<User, Long> {

    // 사번으로 사용자 계정 조회 (없으면 빈 Optional 반환)
    Optional<User> findByEmployeeNumber(String employeeNumber);

    // 사번으로 사용자 계정 존재 여부 조회 (등록할 사번의 중복 확인 용도)
    boolean existsByEmployeeNumber(String employeeNumber);
}

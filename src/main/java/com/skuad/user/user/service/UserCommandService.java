package com.skuad.user.user.service;

import com.skuad.user.global.exception.BusinessException;
import com.skuad.user.global.exception.ErrorCode;
import com.skuad.user.user.client.InventoryTenancyClient;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import com.skuad.user.user.dto.UserCreateRequest;
import com.skuad.user.user.dto.UserCreateResponse;
import com.skuad.user.user.password.TemporaryPasswordGenerator;
import com.skuad.user.user.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.hibernate.exception.ConstraintViolationException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Clock;

// ADMIN의 사용자 등록 (역할과 소속 조합 확인, Inventory 지점 확인, 비밀번호 발급과 저장)
@Service
@RequiredArgsConstructor
public class UserCommandService {

    // 본사 소속 코드: 본사 역할의 고정 소속
    private static final String HQ_TENANCY_CODE = "HQ";

    // 사번 UNIQUE 제약 이름: DB 저장 오류 발생시 어떤 제약조건을 위반한 것인지 식별하기 위해 사용(동시 등록의 중복 사번만 구분)
    private static final String EMPLOYEE_NUMBER_UNIQUE = "uk_users_employee_number";

    // 사용자 Repository: 사번 중복 확인과 신규 계정 저장
    private final UserRepository userRepository;

    // Inventory 소속 확인 클라이언트: 지점 역할의 소속 존재와 활성 여부 확인
    private final InventoryTenancyClient inventoryTenancyClient;

    // 임시 비밀번호 생성기: 자동 발급 원문 생성
    private final TemporaryPasswordGenerator temporaryPasswordGenerator;

    // 비밀번호 해시 도구: 발급하거나 입력한 원문을 BCrypt 해시로 저장
    private final PasswordEncoder passwordEncoder;

    // Clock: UTC 기준 등록 시각 계산
    private final Clock clock;

    // 사용자 등록 (PENDING/강제 비밀번호 변경 의무 + AUTO일 경우 임시 비밀번호 원문 1회 반환)
    // Inventory 호출 동안 DB 연결을 잡지 않도록 전체 트랜잭션 없이 저장 단계만 Repository 트랜잭션 사용
    public UserCreateResponse register(UserCreateRequest request) {
        // 역할과 소속 조합 확인: 본사 역할은 HQ만(둘 다 true인 경우), 지점 역할은 HQ가 아닌 코드만(둘 다 false인 경우) 허용
        // (실제 지점 코드의 존재와 활성 여부는 Inventory에서 확인)

        // 역할: UserRole Enum으로 변환
        UserRole role = UserRole.valueOf(request.role());
        // 역할이 본사 역할인지 확인
        boolean hqRole = HQ_TENANCY_CODE.equals(role.getTenancyType());
        // 요청 소속이 본사인지 확인
        boolean hqTenancy = HQ_TENANCY_CODE.equals(request.tenancyCode());
        // 역할과 소속의 본사 여부가 일치하지 않으면 오류 발생
        if (hqRole != hqTenancy) {
            throw new BusinessException(ErrorCode.USER_ROLE_TENANCY_MISMATCH);
        }

        // 사번 중복 사전 확인 (동시 등록은 저장 단계의 UNIQUE 제약으로 다시 확인)
        if (userRepository.existsByEmployeeNumber(request.employeeNumber())) {
            throw new BusinessException(ErrorCode.USER_EMPLOYEE_NUMBER_DUPLICATED);
        }

        // 지점 역할만 Inventory로 확인하고 Inventory가 반환한 정규 코드로 저장
        String tenancyCode = hqRole
                ? HQ_TENANCY_CODE   // 본사 역할이면 고정 소속 코드 사용
                : inventoryTenancyClient.verifyActiveBranch(request.tenancyCode()); // 지점 역할이면 Inventory에서 소속 확인

        // 임시 비밀번호를 담는 변수
        String temporaryPassword = request.autoIssue()
                ? temporaryPasswordGenerator.generate() // AUTO: 임시 비밀번호 생성 및 반환
                : null;                                 // MANUAL: null (입력 비밀번호를 사용하므로)

        // 실제 사용자 비밀번호를 담는 변수
        String rawPassword = temporaryPassword != null  // 임시 비밀번호의 존재 여부 확인
                ? temporaryPassword                     // 임시 비밀번호가 있으면 임시 비밀번호 사용
                : request.password();                   // 임시 비밀번호가 없으면 직접 입력한 비밀번호 사용

        // 신규 사용자 엔티티 객체 생성 (앞에서 검증하고 결정한 값들을 적용)
        User user = new User(
                request.employeeNumber(),               // 사번 (ADMIN 입력)
                request.name(),                         // 이름 (ADMIN 입력)
                request.position(),                     // 직급 (ADMIN 입력)
                passwordEncoder.encode(rawPassword),    // 비밀번호 해시
                role,                                   // 역할 (변환한 UserRole Enum)
                tenancyCode,                            // 소속 코드 (본사는 HQ, 지점은 Inventory가 반환한 정규 코드)
                UserStatus.PENDING,                     // 신규 계정 상태 PENDING
                true,                                   // 강제 비밀번호 변경 의무
                clock.instant()                         // 현재 계정 등록 시각
        );

        // 저장 즉시 INSERT해 사번 UNIQUE 위반을 이 메서드 안에서 확인
        try {
            // 사용자 엔티티 저장 요청과 즉시 flush(아직 DB에 반영되지 않은 변경사항을 SQL로 실행해 반영) 수행
            userRepository.saveAndFlush(user);
        } catch (DataIntegrityViolationException e) {
            // DataIntegrityViolationException: 데이터 무결성 제약조건 위반 등의 오류를 표현하는 예외 (무조건 사번이 중복됐다는 뜻 X)

            // 사번 UNIQUE 위반만 중복 사번으로 변환, 다른 오류는 그대로 전달
            if (isEmployeeNumberDuplicate(e)) {
                throw new BusinessException(ErrorCode.USER_EMPLOYEE_NUMBER_DUPLICATED);
            }
            throw e;
        }

        // 사용자 등록 응답 반환
        // Spring Security 기본 보안 헤더: 모든 응답 'Cache-Control: no-cache, no-store, max-age=0, must-revalidate' 포함
        return UserCreateResponse.of(
                user,               // 사용자 엔티티
                temporaryPassword   // 임시 비밀번호 (1회 확인용): no-store로 브라우저/프록시 기록 X, 로그에도 *** 마스킹, 원문도 저장 X
        );
    }

    // 무결성 오류의 원인 중 사번 UNIQUE 제약 위반 여부 확인
    private boolean isEmployeeNumberDuplicate(DataIntegrityViolationException e) {
        for (Throwable cause = e;       // 처음 발생한 예외부터 검사 시작
             cause != null;             // 검사할 예외가 남아 있는 동안 반복
             cause = cause.getCause()   // 현재 예외를 발생시킨 원인 예외로 이동
        ) {

            if (
                    // 현재 검사 중인 예외가 Hibernate의 ConstraintViolationException(제약조건 위반 예외)인지 확인
                    cause instanceof ConstraintViolationException violation
                    // 사번 UNIQUE 제약조건 이름인지 확인
                    && EMPLOYEE_NUMBER_UNIQUE.equalsIgnoreCase(violation.getConstraintName())) {
                // 사번 UNIQUE 제약 위반을 찾으면 즉시 반복을 종료하고 true를 반환
                return true;
            }
        }
        return false;
    }
}

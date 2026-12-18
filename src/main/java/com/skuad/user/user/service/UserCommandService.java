package com.skuad.user.user.service;

import com.skuad.user.auth.repository.RefreshTokenRepository;
import com.skuad.user.global.exception.BusinessException;
import com.skuad.user.global.exception.ErrorCode;
import com.skuad.user.user.client.InventoryTenancyClient;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import com.skuad.user.user.dto.UserCreateRequest;
import com.skuad.user.user.dto.UserCreateResponse;
import com.skuad.user.user.dto.UserDetailResponse;
import com.skuad.user.user.dto.UserPasswordResetResponse;
import com.skuad.user.user.dto.UserStatusResponse;
import com.skuad.user.user.dto.UserUpdateRequest;
import com.skuad.user.user.password.TemporaryPasswordGenerator;
import com.skuad.user.user.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.hibernate.exception.ConstraintViolationException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.util.Optional;

// ADMIN의 사용자 등록, 정보 수정, 정지/해제/비밀번호 초기화 (역할과 소속 조합 확인, Inventory 지점 확인, 비밀번호 발급/변경과 세션 삭제)
@Service
@RequiredArgsConstructor
public class UserCommandService {

    // 본사 소속 코드: 본사 역할의 고정 소속
    private static final String HQ_TENANCY_CODE = "HQ";

    // 사번 UNIQUE 제약 이름: DB 저장 오류 발생시 어떤 제약조건을 위반한 것인지 식별하기 위해 사용(동시 등록의 중복 사번만 구분)
    private static final String EMPLOYEE_NUMBER_UNIQUE = "uk_users_employee_number";

    // 사용자 Repository: 사번 중복 확인, 신규 계정 저장, 수정, 정지/해제/비밀번호 초기화 대상의 조회 및 락 획득
    private final UserRepository userRepository;

    // Inventory 소속 확인 클라이언트: 지점 역할의 소속 존재와 활성 여부 확인
    private final InventoryTenancyClient inventoryTenancyClient;

    // 임시 비밀번호 생성기: 자동 발급 원문 생성
    private final TemporaryPasswordGenerator temporaryPasswordGenerator;

    // 비밀번호 해시 도구: 발급하거나 입력한 원문을 BCrypt 해시로 저장
    private final PasswordEncoder passwordEncoder;

    // Clock: UTC 기준 등록 시각 계산
    private final Clock clock;

    // Refresh 토큰 Repository: 역할/소속 변경, 정지/비밀번호 초기화 시 대상 사용자의 기존 세션 삭제
    private final RefreshTokenRepository refreshTokenRepository;

    // 트랜잭션 실행 도구 (Spring Boot 자동 등록 빈): 수정의 락 이후 구간만 트랜잭션으로 실행
    private final TransactionTemplate transactionTemplate;



    // === 사용자 등록 ===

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



    // === 사용자 정보 수정 ===

    // 사용자 정보 수정 전에 필요한 검증, 준비 작업 (전달한 필드만 변경, 사번/상태/비밀번호 관련 값은 변경 불가)
    // Inventory 확인은 트랜잭션/락 적용 전 update에서만 하고,
    // applyUpdate에서 트랜잭션/락 적용 후 최신 상태로 다시 검증한 뒤, 변경과 세션 삭제를 한 트랜잭션에서 처리
    public UserDetailResponse update(
            String employeeNumber,      // 수정 대상 사용자의 사번
            UserUpdateRequest request   // ADMIN이 입력한 사용자 수정 정보
    ) {
        // 수정 대상 사용자 조회: 사전 검증용으로만 사용하고 이 엔티티에는 변경을 적용하지 않음
        User current = userRepository.findByEmployeeNumber(employeeNumber)
                .orElseThrow(() -> new BusinessException(ErrorCode.USER_NOT_FOUND));

        // 최종 수정 내용 결정: 수정 요청(request)에 값이 없으면 현재 값(current), 값이 있다면 요청 값 적용
        UserRole role = finalRole(current, request);
        String requestedTenancyCode = finalTenancyCode(current, request);

        // 사전 검증: ADMIN 보호와 역할/소속 조합 위반은 Inventory 호출 전에 거부
        validateAffiliation(current, role, requestedTenancyCode);

        // (필요한 경우) Inventory 소속 사전 확인: 지점 역할인 사용자의 소속이 바뀔 때만 락 전에 Inventory 호출
        String verifiedTenancyCode =
                // // Inventory 소속 확인이 필요한지 검사
                needsBranchCheck(current, role, requestedTenancyCode)
                        // 소속 확인이 필요한 경우: Inventory 내부 API를 호출해서 해당 지점의 존재 여부와 활성 여부를 확인
                        ? inventoryTenancyClient.verifyActiveBranch(requestedTenancyCode)
                        // 소속 확인이 필요하지 않은 경우: Inventory 확인 X
                        : null;

        // 락 이후 변경: 사전 조회 이후 다른 수정으로 소속 확인이 새로 필요해지면 변경 없이 빈 결과 반환
        // 락 유지 구간의 외부 호출을 피하려고 락 해제 후 요청 소속을 확인하고 한 번 다시 처리 (확인 결과가 있으므로 재시도는 한 번으로 종료)
        return applyUpdate(employeeNumber, request, verifiedTenancyCode)
                // 수정이 완료되지 않았다면 재시도
                .orElseGet(() -> applyUpdate(
                        employeeNumber,
                        request,
                        inventoryTenancyClient.verifyActiveBranch(request.getTenancyCode().orElseThrow())
                ).orElseThrow());
    }

    // 사용자 락 이후 사용자 정보 수정 (전달한 필드만 변경, 사번/상태/비밀번호 관련 값은 변경 불가)
    // 예외가 발생하면 사용자 변경과 세션 삭제 모두 롤백
    private Optional<UserDetailResponse> applyUpdate(
            String employeeNumber,      // 수정 대상 사번
            UserUpdateRequest request,  // ADMIN이 입력한 사용자 수정 정보
            String verifiedTenancyCode  // 앞에서 Inventory로 확인한 정규 소속 코드 (미확인시 null)
    ) {
        // transactionTemplate: @Transactional과 같은 기능 + 원하는 코드 구간을 status로 직접 지정 가능
        return transactionTemplate.execute(status -> {
            // 사용자 락 획득(ForUpdate): 같은 사용자의 로그인, 재발급, 비밀번호 변경과 충돌하지 않도록 같은 순서로 처리
            // (수정 전 역할/소속으로 새 토큰 발급 방지)
            User user = userRepository.findByEmployeeNumberForUpdate(employeeNumber)
                    .orElseThrow(() -> new BusinessException(ErrorCode.USER_NOT_FOUND));

            // 최신 상태 재검증: current(락 획득 전)가 아닌 최신 정보 user(락 획득 후)로 재검증
            // 사전 조회 이후 다른 수정이 끝났어도 생략한 필드는 최신 값 유지
            UserRole lockedRole = finalRole(user, request);
            String lockedTenancyCode = finalTenancyCode(user, request);
            validateAffiliation(user, lockedRole, lockedTenancyCode);

            // 최신 사용자 정보를 기준으로 Inventory 소속 확인이 필요한지 다시 검사
            if (needsBranchCheck(user, lockedRole, lockedTenancyCode)) {
                // Inventory 확인이 필요한 상황인데 앞에서 확인한 소속 코드가 없는 경우
                if (verifiedTenancyCode == null) {
                    // 수정 작업 X (락 해제 후 update()의 orElseGet() 실행됨)
                    return Optional.empty();
                }
                // 확인 결과가 이미 있다면 검증된 정규 소속 코드를 최종 저장 값으로 사용
                lockedTenancyCode = verifiedTenancyCode;
            }

            // 이름/직급 수정: 사용자 엔티티의 updateProfile() 메서드 호출 (Dirty Checking: JPA 변경 감지로 DB에 반영)
            user.updateProfile(
                    // 이름 필드가 생략되었다면 기존 이름 유지, 전달되었다면 해당 값으로 변경
                    request.getName() == null ? user.getName() : request.getName().orElseThrow(),
                    // 직급 필드가 생략되었다면 기존 직급 유지, 전달되었다면 해당 값으로 변경, 명시적으로 null로 전달했다면 직급 제거
                    request.getPosition() == null ? user.getPosition() : request.getPosition().orElse(null)
            );

            // 역할/소속 변경 및 기존 세션 삭제: Inventory 정규 코드 기준으로 역할이나 소속이 실제로 바뀐 경우만 전체 세션 삭제
            if (
                    lockedRole != user.getRole()                            // 최종 역할과 기존 역할이 다른지 검사
                    || !lockedTenancyCode.equals(user.getTenancyCode())     // 최종 소속 코드와 기존 소속 코드가 다른지 검사
            ) {
                // 사용자 엔티티에 최종 역할/소속 코드를 적용 (Dirty Checking: JPA 변경 감지로 DB에 반영)
                user.changeAffiliation(lockedRole, lockedTenancyCode);

                // 수정 대상 사용자의 모든 로그인 세션 삭제 (토큰 내부 클레임이 수정 전이기 때문)
                refreshTokenRepository.deleteAllByUser_Id(user.getId());
            }

            // 응답 변환: 트랜잭션 안에서 변환하고 커밋 성공 후 반환
            return Optional.of(UserDetailResponse.from(user));
        });
    }

    // 최종 역할 결정 (요청에서 역할을 전달하면 요청 값 사용, 생략하면 현재 값 유지)
    private UserRole finalRole(User user, UserUpdateRequest request) {
        // 수정 요청의 역할 조회
        Optional<String> role = request.getRole();

        return role == null
                ? user.getRole() // 역할을 생략한 경우 기존 역할 유지
                : UserRole.valueOf(role.orElseThrow()); // 아니면 요청 역할을 UserRole Enum으로 변환하여 반환
    }

    // 최종 소속 코드 결정 (요청에서 소속 코드를 전달하면 요청 값 사용, 생략하면 현재 값 유지)
    private String finalTenancyCode(User user, UserUpdateRequest request) {
        // 수정 요청의 소속 코드 조회
        Optional<String> tenancyCode = request.getTenancyCode();

        return tenancyCode == null
                ? user.getTenancyCode() // 소속 코드를 생략한 경우 기존 소속 유지
                : tenancyCode.orElseThrow(); // 아니면 요청 소속 코드 반환
    }

    // ADMIN 계정 보호와 역할/소속 조합 검증
    private void validateAffiliation(User user, UserRole role, String tenancyCode) {
        // 수정 대상이 ADMIN 계정인지 확인
        if (user.getRole() == UserRole.ADMIN
                // 기존 ADMIN 역할 또는 소속을 변경하려는 경우
                && (role != UserRole.ADMIN || !tenancyCode.equals(user.getTenancyCode()))) {
            // ADMIN 계정은 이름과 직급만 수정할 수 있으므로 예외 발생
            throw new BusinessException(ErrorCode.USER_ADMIN_PROTECTED);
        }

        // 수정 후 적용할 역할이 본사 역할인지 확인
        boolean hqRole = HQ_TENANCY_CODE.equals(role.getTenancyType());
        // 수정 후 적용할 소속이 본사인지 확인
        boolean hqTenancy = HQ_TENANCY_CODE.equals(tenancyCode);

        // 역할과 소속의 본사 여부가 일치하지 않으면 예외 발생
        if (hqRole != hqTenancy) {
            throw new BusinessException(ErrorCode.USER_ROLE_TENANCY_MISMATCH);
        }
    }

    // Inventory 확인 필요 여부: 최종 역할이 지점이고 소속 코드가 현재 값과 다른 경우
    // (소속이 유지되는 역할 변경과 같은 소속 재전송은 미확인)
    private boolean needsBranchCheck(
            User user,          // 현재 DB에서 조회한 사용자 엔티티
            UserRole role,      // 수정 후 적용할 최종 역할
            String tenancyCode  // 수정 후 적용할 최종 소속 코드
    ) {
        // 두 조건을 모두 만족하면 true
        return
                // 수정 후 적용할 역할이 지점 역할
                !HQ_TENANCY_CODE.equals(role.getTenancyType())
                // 수정 후 적용할 소속 코드가 현재 소속 코드와 불일치
                && !tenancyCode.equals(user.getTenancyCode());
    }



    // === 사용자 정지/해제/비밀번호 초기화 ===

    // 사용자 정지 (이미 정지된 대상은 변경 없이 현재 상태 반환)
    // 단일 트랜잭션: 세션 삭제나 커밋이 실패하면 상태 변경도 함께 롤백
    @Transactional
    public UserStatusResponse suspend(String employeeNumber) {
        // 사용자 락 획득(ForUpdate): 같은 사용자의 로그인, 재발급, 비밀번호 변경과 충돌하지 않도록 같은 순서로 처리
        // (정지 후 새 세션 생성 방지)
        User user = userRepository.findByEmployeeNumberForUpdate(employeeNumber)
                .orElseThrow(() -> new BusinessException(ErrorCode.USER_NOT_FOUND));

        // 단일 관리자 계정 보호: 정지 대상이 ADMIN 계정이라면 예외 발생 및 작업 수행 X
        rejectAdmin(user);

        // 현재 사용자 상태가 이미 정지 상태인지 확인 (이미 정지된 사용자는 변경 생략)
        if (user.getStatus() != UserStatus.SUSPENDED) {
            // 계정 정지: 사용자 상태를 SUSPENDED로 변경 (Dirty Checking: JPA 변경 감지로 DB에 반영)
            user.suspend();
            // 정지 대상 사용자의 모든 로그인 세션 삭제
            refreshTokenRepository.deleteAllByUser_Id(user.getId());
        }

        // 정지 결과(현재 사용자 엔티티)를 UserStatusResponse 응답 DTO로 변환하여 반환
        return UserStatusResponse.from(user);
    }

    // 사용자 정지 해제 (정지 상태가 아니면 변경 없이 현재 상태 반환, 기존 세션 복구와 토큰 발급 없음)
    @Transactional
    public UserStatusResponse resume(String employeeNumber) {
        // 사용자 락 획득(ForUpdate): 같은 사용자의 정지/비밀번호 초기화와 충돌하지 않도록 같은 순서로 처리
        // (상태 변경 덮어쓰기 방지)
        User user = userRepository.findByEmployeeNumberForUpdate(employeeNumber)
                .orElseThrow(() -> new BusinessException(ErrorCode.USER_NOT_FOUND));

        // 현재 사용자 상태가 정지 상태가 맞는지 확인 (정지 상태가 아니면 변경 생략)
        if (user.getStatus() == UserStatus.SUSPENDED) {
            // 정지 해제: 강제 비밀번호 변경 의무에 따라 PENDING/ACTIVE로 변경E (Dirty Checking: JPA 변경 감지로 DB에 반영)
            user.resume();
        }

        // 정지 해제 결과(현재 사용자 엔티티)를 UserStatusResponse 응답 DTO로 변환하여 반환
        return UserStatusResponse.from(user);
    }

    // 사용자 비밀번호 초기화 (호출할 때마다 새 임시 비밀번호 발급, 원문은 응답에서만 1회 반환)
    // 단일 트랜잭션: 세션 삭제나 커밋이 실패하면 비밀번호와 상태 변경도 함께 롤백
    @Transactional
    public UserPasswordResetResponse resetPassword(String employeeNumber) {
        // 사용자 락 획득(ForUpdate): 같은 사용자의 로그인, 재발급, 비밀번호 변경과 충돌하지 않도록 같은 순서로 처리
        // (이전 비밀번호로 새 세션 생성 또는 임시 비밀번호 덮어쓰기 방지)
        User user = userRepository.findByEmployeeNumberForUpdate(employeeNumber)
                .orElseThrow(() -> new BusinessException(ErrorCode.USER_NOT_FOUND));

        // 단일 관리자 계정 보호: 초기화 대상이 ADMIN 계정이라면 예외 발생 및 작업 수행 X
        rejectAdmin(user);

        // 새 임시 비밀번호 발급: 원문은 응답에만 담고 DB에는 해시만 저장
        String temporaryPassword = temporaryPasswordGenerator.generate();

        // 비밀번호 초기화
        user.resetPassword(                                 // 2. 사용자 엔티티에 적용 (Dirty Checking: JPA 변경 감지로 DB에 반영)
                passwordEncoder.encode(temporaryPassword)   // 1. 임시 비밀번호 해시 생성
        );

        // 초기화 대상 사용자의 모든 로그인 세션 삭제 (이전 비밀번호로 만든 세션을 모두 종료)
        refreshTokenRepository.deleteAllByUser_Id(user.getId());

        // 비밀번호 초기화 결과를 응답 DTO로 변환하여 반환
        // Spring Security 기본 보안 헤더: 모든 응답 'Cache-Control: no-cache, no-store, max-age=0, must-revalidate' 포함
        return UserPasswordResetResponse.of(
                user,               // 사용자 엔티티
                temporaryPassword   // 임시 비밀번호 (1회 확인용): no-store로 브라우저/프록시 기록 X, 로그에도 *** 마스킹, 원문도 저장 X
        );
    }

    // ADMIN 계정의 정지/비밀번호 초기화 거부
    private void rejectAdmin(User user) {
        if (user.getRole() == UserRole.ADMIN) {
            throw new BusinessException(ErrorCode.USER_ADMIN_PROTECTED);
        }
    }
}

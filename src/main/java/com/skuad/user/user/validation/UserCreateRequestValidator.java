package com.skuad.user.user.validation;

import com.skuad.user.global.validation.PasswordValidator;
import com.skuad.user.user.dto.UserCreateRequest;
import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

// 사용자 등록 요청 Validator(검증기): 사번 접두어와 역할의 소속 유형, 발급 방식별 비밀번호 조건 확인
// 각 필드의 형식과 필수값은 필드 검증에 맡기고, 다른 필드가 null이어도 예외 없이 해당 검사만 생략
public class UserCreateRequestValidator implements ConstraintValidator<ValidUserCreateRequest, UserCreateRequest> {

    // 필드 간 조건을 모두 확인하고 위반마다 해당 필드에 오류 등록
    @Override
    public boolean isValid(
            UserCreateRequest request,              // 검증 대상 (사용자 등록 요청 객체)
            ConstraintValidatorContext context      // 검증 오류와 메시지를 등록하기 위한 객체
    ) {
        // 요청 객체 자체가 null이라면 내부 필드를 검사할 수 없으므로 이 검증을 생략
        if (request == null) {
            return true;
        }

        // 기본 오류 메시지 비활성화
        context.disableDefaultConstraintViolation();

        // 검증 결과를 true로 초기화 (우선 모든 검증을 통과했다고 가정)
        boolean valid = true;

        // 요청 DTO에서 사번과 역할을 가져와 각각 변수에 저장
        String employeeNumber = request.employeeNumber();
        String role = request.role();

        // 두 필드가 모두 존재하는지 확인
        if (employeeNumber != null && role != null) {
            // 사번 접두어 검사
            boolean hqNumber = employeeNumber.startsWith("HQ");
            boolean branchNumber = employeeNumber.startsWith("BR");
            // 역할 접두어 검사
            boolean hqRole = role.startsWith("HQ_");
            boolean branchRole = role.startsWith("BRANCH_");

            // 잘못된 조합 검사
            if ((hqNumber && branchRole) || (branchNumber && hqRole)) {
                addViolation(
                        context,
                        "employeeNumber",
                        "사번 접두어가 역할과 일치하지 않습니다."
                );
                // 검증 실패 저장
                valid = false;
            }
        }

        // 발급 방식별 비밀번호: AUTO는 생략 또는 null만 허용, MANUAL은 신규 비밀번호 정책 적용

        // 요청 DTO에서 비밀번호 원문을 가져와 변수에 저장
        String password = request.password();

        // AUTO(임시 비밀번호 자동 발급) 방식 검사
        if ("AUTO".equals(request.passwordIssueType())  // 비밀번호 발급 방식 AUTO
                && password != null                     // 비밀번호 값 존재
        ) {
            addViolation(
                    context,
                    "password", // 비밀번호 필드에 오류 등록
                    "자동 발급에서는 비밀번호를 입력하지 않습니다."
            );
            // 검증 실패 저장
            valid = false;

        // MANUAL(ADMIN 직접 입력) 방식 검사
        } else if ("MANUAL".equals(request.passwordIssueType())) {
            // 비밀번호 정책 위반 메시지를 저장하는 변수 (violation() 메서드가 반환한 결과를 저장)
            String message = PasswordValidator.violation(password, true);

            // 비밀번호 정책 위반 확인(message가 null이 아니라는 것은 violation() 메서드에서 위반 조건을 발견했다는 의미)
            if (message != null) {
                addViolation(
                        context,
                        "password", // 비밀번호 필드에 오류 등록
                        message
                );
                // 검증 실패 저장
                valid = false;
            }
        }

        // 검증 결과 반환
        return valid;
    }

    // 지정한 요청 필드에 오류 메시지 등록 (공통 오류 응답의 details에 필드명으로 표시)
    private void addViolation(
            ConstraintValidatorContext context, // 검증 오류 등록 도구
            String field,                       // 오류를 연결할 실제 요청 필드명
            String message                      // 해당 필드에 표시할 오류 메시지
    ) {
        context
                // 전달받은 문자열을 오류 메시지로 사용하는 검증 오류를 구성
                .buildConstraintViolationWithTemplate(message)
                // 발견한 오류를 지정한 필드에 연결
                .addPropertyNode(field)
                // 앞에서 구성한 오류 메시지와 필드 정보를 최종적으로 등록
                .addConstraintViolation();
    }
}

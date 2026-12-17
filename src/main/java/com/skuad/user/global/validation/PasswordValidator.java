package com.skuad.user.global.validation;

import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

import java.nio.charset.StandardCharsets;

// 비밀번호 Validator(검증기): 로그인 및 신규 비밀번호의 유효성 검증과 오류 메시지 등록
// 사용자 정의 어노테이션 ValidPassword 연결, 검증할 데이터의 자료형으로 문자열 설정
public class PasswordValidator implements ConstraintValidator<ValidPassword, String> {

    // 신규 비밀번호 정책(최소 8자, 영문 및 숫자 포함)을 적용할지 저장하는 변수
    private boolean newPassword;
    // 신규 비밀번호 정책 적용 여부 설정 (@ValidPassword의 newPassword 속성)
    @Override
    public void initialize(ValidPassword annotation) {
        newPassword = annotation.newPassword();
    }

    // 실제 검증 요청 처리: 정해진 순서에 따라 비밀번호를 검증하고 첫 번째 오류 메시지만 등록
    @Override
    public boolean isValid(
            String value,                       // 검증 대상 비밀번호
            ConstraintValidatorContext context  // 검증 실패 시 오류 메시지 등을 설정하는 객체
    ) {
        // violation() 메서드 호출: 비밀번호 정책 위반 여부 검사
        String message = violation(value, newPassword);

        // 오류 메시지가 없으면 모든 검사에 통과한 것이므로 true를 반환 (유효한 비밀번호로 판단)
        if (message == null) {
            return true;
        }

        // 어노테이션의 기본 오류 메시지 비활성화
        context.disableDefaultConstraintViolation();

        // 실제 오류 메시지 등록: 검증 과정에서 확인한 첫 번째 오류 메시지 등록
        context.buildConstraintViolationWithTemplate(message).addConstraintViolation();

        // 검증에 실패했음을 Jakarta Validation에 전달
        return false;
    }

    // 비밀번호 정책 검사: 비밀번호와 신규 정책 적용 여부를 받아서 위반 조건의 오류 메시지를 반환
    // (위반이 없으면 null, 사용자 등록의 직접 입력 비밀번호 검증에도 사용)
    public static String violation(String value, boolean newPassword) {
        String message = null;

        // 첫 번째: 필수값 검사 (빈 값 금지: null, 빈 문자열, 공백으로만 구성된 문자열)
        if (value == null || value.isBlank()) {
            message = "비밀번호를 입력해 주세요.";

        // 두 번째: 최대 길이 검사 (64자)
        } else if (value.length() > 64) {
            message = "비밀번호는 64자 이하여야 합니다.";

        // 세 번째: 최소 길이 검사 (8자) - newPassword(신규 비밀번호)만 해당
        } else if (newPassword && value.length() < 8) {
            message = "비밀번호는 8자 이상이어야 합니다.";

        // 네 번째: BCrypt의 입력 제한에 따른 UTF-8 바이트 수 검사 (최대 72바이트)
        } else if (value.getBytes(StandardCharsets.UTF_8).length > 72) {
            message = "비밀번호는 UTF-8 기준 72바이트 이하여야 합니다.";

        // 다섯 번째: 영문 및 숫자 포함 여부 검사 (각각 1자 이상)  - newPassword(신규 비밀번호)만 해당
        } else if (newPassword
                && (!value.matches("(?s).*[A-Za-z].*")
                || !value.matches("(?s).*[0-9].*"))) {
            message = "비밀번호는 영문과 숫자를 각각 1자 이상 포함해야 합니다.";
        }


        // 검사 결과(첫 번째 오류메시지, 오류 없으면 null) 반환
        return message;
    }
}

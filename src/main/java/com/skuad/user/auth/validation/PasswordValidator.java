package com.skuad.user.auth.validation;

import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

import java.nio.charset.StandardCharsets;

// 비밀번호 Validator(검증기): 로그인 및 신규 비밀번호의 유효성 검증과 오류 메시지 등록
public class PasswordValidator implements ConstraintValidator<ValidPassword, String> {

    // 신규 비밀번호 정책 적용 여부 (최소 8자, 영문 및 숫자 포함)
    private boolean newPassword;

    // @ValidPassword에서 신규 비밀번호 정책 적용 여부 조회
    @Override
    public void initialize(ValidPassword annotation) {
        newPassword = annotation.newPassword();
    }

    // 정해진 순서에 따라 비밀번호를 검증하고 첫 번째 오류 메시지만 등록
    @Override
    public boolean isValid(String value, ConstraintValidatorContext context) {
        String message = null;

        // 필수값 검사 (빈 값 금지: null, 빈 문자열, 공백으로만 구성된 문자열)
        if (value == null || value.isBlank()) {
            message = "비밀번호를 입력해 주세요.";

        // 최대 길이 검사 (64자)
        } else if (value.length() > 64) {
            message = "비밀번호는 64자 이하여야 합니다.";

        // 신규 비밀번호의 최소 길이 검사 (8자)
        } else if (newPassword && value.length() < 8) {
            message = "비밀번호는 8자 이상이어야 합니다.";

        // BCrypt의 입력 제한에 따른 UTF-8 바이트 수 검사 (최대 72바이트)
        } else if (value.getBytes(StandardCharsets.UTF_8).length > 72) {
            message = "비밀번호는 UTF-8 기준 72바이트 이하여야 합니다.";

        // 신규 비밀번호의 영문 및 숫자 포함 여부 검사 (각각 1자 이상)
        } else if (newPassword && (!value.matches("(?s).*[A-Za-z].*") || !value.matches("(?s).*[0-9].*"))) {
            message = "비밀번호는 영문과 숫자를 각각 1자 이상 포함해야 합니다.";
        }

        // 모든 검증 조건을 충족하면 유효한 비밀번호로 판단
        if (message == null) {
            return true;
        }

        // 어노테이션의 기본 오류 메시지 비활성화
        context.disableDefaultConstraintViolation();

        // 검증 과정에서 확인한 첫 번째 오류 메시지 등록
        context.buildConstraintViolationWithTemplate(message).addConstraintViolation();

        return false;
    }
}

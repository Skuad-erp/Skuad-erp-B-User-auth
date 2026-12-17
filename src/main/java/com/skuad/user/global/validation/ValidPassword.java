package com.skuad.user.global.validation;

import jakarta.validation.Constraint;
import jakarta.validation.Payload;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

// 사용자 정의 어노테이션 (로그인 및 신규 비밀번호 검증)
// 비밀번호 길이와 UTF-8 바이트 수, 신규 비밀번호 정책을 순서대로 검사
@Documented
@Constraint(validatedBy = PasswordValidator.class)
@Target({ElementType.FIELD, ElementType.PARAMETER, ElementType.RECORD_COMPONENT})
@Retention(RetentionPolicy.RUNTIME)
public @interface ValidPassword {

    // 기본 오류 메시지 (PasswordValidator에서 실제 위반 조건에 맞는 메시지로 변경)
    String message() default "비밀번호가 올바르지 않습니다.";

    // 신규 비밀번호 정책 적용 여부 (최소 8자, 영문과 숫자 각각 1자 이상 포함)
    // 기존 비밀번호 검증 시 false 지정
    boolean newPassword() default true;

    // 검증 그룹 지정 (Jakarta Validation의 필수 속성)
    Class<?>[] groups() default {};

    // 검증 오류에 추가 정보를 연결하기 위한 속성 (Jakarta Validation의 필수 속성)
    Class<? extends Payload>[] payload() default {};
}

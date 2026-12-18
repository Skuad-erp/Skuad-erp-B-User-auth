package com.skuad.user.user.validation;

import jakarta.validation.Constraint;
import jakarta.validation.Payload;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

// 사용자 정보 수정 요청의 빈 요청 검증 (수정할 필드를 하나 이상 전달)
// 특정 필드에 연결하지 않아 오류 응답의 details는 null
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@Constraint(validatedBy = UserUpdateRequestValidator.class)
public @interface ValidUserUpdateRequest {

    // 기본 안내 (특정 필드에 연결하지 않아 오류 응답의 message와 details에는 표시되지 않음)
    String message() default "수정할 항목을 하나 이상 입력해 주세요.";

    // 검증 그룹 (기본 그룹 사용)
    Class<?>[] groups() default {};

    // 검증 부가 정보 (별도 지정 없음)
    Class<? extends Payload>[] payload() default {};
}

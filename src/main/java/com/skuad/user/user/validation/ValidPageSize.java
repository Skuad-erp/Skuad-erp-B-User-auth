package com.skuad.user.user.validation;

import jakarta.validation.Constraint;
import jakarta.validation.Payload;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

// 사용자 목록의 페이지 크기 검증 (오류를 요청 필드 size에 연결)
@Target(ElementType.FIELD)
@Retention(RetentionPolicy.RUNTIME)
@Constraint(validatedBy = PageSizeValidator.class)
public @interface ValidPageSize {

    // 허용된 페이지 크기 위반 안내
    String message() default "페이지 크기는 10, 20, 50 중 하나여야 합니다.";

    // 검증 그룹 (기본 그룹 사용)
    Class<?>[] groups() default {};

    // 검증 부가 정보 (별도 지정 없음)
    Class<? extends Payload>[] payload() default {};
}

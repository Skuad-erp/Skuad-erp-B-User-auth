package com.skuad.user.user.validation;

import jakarta.validation.Constraint;
import jakarta.validation.Payload;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

// 사용자 등록 요청의 필드 간 조건 검증 (사번 접두어와 역할, 발급 방식과 비밀번호)
// 오류는 실제 요청 필드 employeeNumber, password에 연결
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@Constraint(validatedBy = UserCreateRequestValidator.class)
public @interface ValidUserCreateRequest {

    // 기본 안내 (UserCreateRequestValidator에서 위반 조건별 메시지로 변경)
    String message() default "요청 값이 올바르지 않습니다.";

    // 검증 그룹 (기본 그룹 사용)
    Class<?>[] groups() default {};

    // 검증 부가 정보 (별도 지정 없음)
    Class<? extends Payload>[] payload() default {};
}

package com.skuad.user.user.validation;

import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

// 페이지 크기 Validator(검증기): 사용자 목록의 허용 크기 확인
public class PageSizeValidator implements ConstraintValidator<ValidPageSize, Integer> {

    // null은 필수값 검증에 위임하고 10, 20, 50만 허용
    @Override
    public boolean isValid(Integer value, ConstraintValidatorContext context) {
        return value == null || value == 10 || value == 20 || value == 50;
    }
}

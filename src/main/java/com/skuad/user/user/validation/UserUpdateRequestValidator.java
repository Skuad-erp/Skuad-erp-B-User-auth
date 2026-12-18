package com.skuad.user.user.validation;

import com.skuad.user.user.dto.UserUpdateRequest;
import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

// 사용자 정보 수정 요청 Validator(검증기): 이름, 직급, 역할, 소속 중 수정할 필드가 하나 이상 전달되었는지 확인
// 각 필드의 값 조건은 필드 검증에 맡김
public class UserUpdateRequestValidator implements ConstraintValidator<ValidUserUpdateRequest, UserUpdateRequest> {

    // 요청 객체가 없으면 검증 생략, 있으면 전달한 필드 존재 여부 반환
    @Override
    public boolean isValid(UserUpdateRequest request, ConstraintValidatorContext context) {
        return
                request == null             // 요청 객체 자체가 null이라면 true (이번 검증 생략)
                || request.hasAnyField();   // 수정할 필드가 하나라도 있으면 true
    }
}

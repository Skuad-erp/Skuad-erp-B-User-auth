package com.skuad.user.user.dto;

import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserStatus;
import io.swagger.v3.oas.annotations.media.Schema;

// 비밀번호 초기화 응답 (사번, 계정 상태, 강제 비밀번호 변경 의무, 새 임시 비밀번호)
@Schema(requiredProperties = {"employeeNumber", "status", "passwordChangeRequired", "temporaryPassword"})
public record UserPasswordResetResponse(
        // 사번
        @Schema(description = "사번", example = "BR002")
        String employeeNumber,

        // 계정 상태 (SUSPENDED는 유지, 그 외는 PENDING)
        @Schema(description = "계정 상태 (SUSPENDED는 유지, 그 외는 PENDING)", example = "PENDING")
        UserStatus status,

        // 강제 비밀번호 변경 의무 (초기화 후 true)
        @Schema(description = "강제 비밀번호 변경 의무 (초기화 후 true)", example = "true")
        boolean passwordChangeRequired,

        // 임시 비밀번호 (발급 원문을 이 응답에서만 1회 반환)
        @Schema(description = "임시 비밀번호 (발급 원문 1회만 반환)", example = "Ab3dEf7hJk9m")
        String temporaryPassword
) {

    // 초기화한 사용자와 발급 원문으로 초기화 응답 생성
    public static UserPasswordResetResponse of(User user, String temporaryPassword) {
        return new UserPasswordResetResponse(
                user.getEmployeeNumber(),
                user.getStatus(),
                user.isPasswordChangeRequired(),
                temporaryPassword
        );
    }

    // 응답 객체의 문자열 출력에서 임시 비밀번호 원문 제외 (***로 마스킹, JSON 응답은 원문 유지)
    @Override
    public String toString() {
        return "UserPasswordResetResponse["
                + "employeeNumber=" + employeeNumber + ", "
                + "status=" + status + ", "
                + "passwordChangeRequired=" + passwordChangeRequired + ", "
                + "temporaryPassword=***]";
    }
}

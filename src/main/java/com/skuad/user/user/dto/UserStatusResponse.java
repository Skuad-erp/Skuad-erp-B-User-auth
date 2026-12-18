package com.skuad.user.user.dto;

import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserStatus;
import io.swagger.v3.oas.annotations.media.Schema;

// 사용자 상태 응답 (정지/해제 후 사번, 계정 상태, 강제 비밀번호 변경 의무)
@Schema(requiredProperties = {"employeeNumber", "status", "passwordChangeRequired"})
public record UserStatusResponse(
        // 사번
        @Schema(description = "사번", example = "BR002")
        String employeeNumber,

        // 계정 상태 (처리 후 상태)
        @Schema(description = "계정 상태 (처리 후 상태)", example = "SUSPENDED")
        UserStatus status,

        // 강제 비밀번호 변경 의무 (정지/해제에서는 유지)
        @Schema(description = "강제 비밀번호 변경 의무 (정지/해제에서는 유지)", example = "false")
        boolean passwordChangeRequired
) {

    // 처리한 사용자로 상태 응답 생성
    public static UserStatusResponse from(User user) {
        return new UserStatusResponse(
                user.getEmployeeNumber(),
                user.getStatus(),
                user.isPasswordChangeRequired()
        );
    }
}

package com.skuad.user.auth.dto;

import com.skuad.user.global.validation.ValidPassword;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;

// 비밀번호 변경 요청 (현재 비밀번호, 새 비밀번호와 확인값)
public record PasswordChangeRequest(
        // 현재 비밀번호: 원문 유지, 신규 비밀번호 정책 미적용
        @ValidPassword(newPassword = false)
        @Schema(
                description = "현재 비밀번호 (원문 유지, 빈 값 금지, 최대 64자와 UTF-8 72바이트)",
                example = "OldPass123!", format = "password", minLength = 1, maxLength = 64,
                requiredMode = Schema.RequiredMode.REQUIRED
        )
        String currentPassword,

        // 새 비밀번호: 길이와 바이트 한도 및 신규 비밀번호 정책 적용
        @ValidPassword
        @Schema(
                description = "새 비밀번호 (8~64자, 영문과 숫자 각각 1자 이상, UTF-8 72바이트 이하, 현재 비밀번호와 다른 값)",
                example = "NewPass456!", format = "password", minLength = 8, maxLength = 64,
                requiredMode = Schema.RequiredMode.REQUIRED
        )
        String newPassword,

        // 새 비밀번호 확인: 원문 유지 (newPassword와 일치 여부는 Service에서 확인)
        @NotBlank(message = "새 비밀번호 확인을 입력해 주세요.")
        @Schema(
                description = "새 비밀번호 확인 (빈 값 금지, newPassword와 일치)",
                example = "NewPass456!", format = "password",
                requiredMode = Schema.RequiredMode.REQUIRED
        )
        String newPasswordConfirm
) {

    // 요청 객체의 문자열 출력에서 비밀번호 원문 제외 (***로 마스킹)
    @Override
    public String toString() {
        return "PasswordChangeRequest["
                + "currentPassword=***, "
                + "newPassword=***, "
                + "newPasswordConfirm=***]";
    }
}

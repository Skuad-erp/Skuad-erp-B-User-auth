package com.skuad.user.auth.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.Size;

// 로그인 세션 확인 요청 (세션 ID, 사번 - Gateway가 사용자 Access 토큰에서 추출)
@Schema(requiredProperties = {"sid", "employeeNumber"})
public record SessionVerificationRequest(

        // sid: Access 토큰의 로그인 세션 ID (세션 조회에 사용)
        @NotNull(message = "세션 ID를 입력해 주세요.")
        @Positive(message = "세션 ID는 0보다 커야 합니다.")
        @Schema(description = "Access 토큰의 sid", example = "1024", minimum = "1")
        Long sid,

        // employeeNumber: Access 토큰의 sub (세션 소유자 확인에 사용)
        @NotBlank(message = "사번을 입력해 주세요.")
        @Size(max = 32, message = "사번은 32자 이하여야 합니다.")
        @Schema(description = "Access 토큰의 sub에 포함된 사번", example = "BR002", maxLength = 32)
        String employeeNumber
) {
}

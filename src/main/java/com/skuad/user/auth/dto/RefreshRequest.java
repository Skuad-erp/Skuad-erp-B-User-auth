package com.skuad.user.auth.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;

// 토큰 재발급 요청 (Refresh 토큰 원문)
public record RefreshRequest(
        // Refresh 토큰: 원문을 유지하여 저장된 해시와 비교
        @NotBlank(message = "Refresh 토큰을 입력해 주세요.")
        @Schema(description = "Refresh 토큰 (원문, 빈 값 금지)", example = "example-refresh-token",
                requiredMode = Schema.RequiredMode.REQUIRED)
        String refreshToken
) {
}

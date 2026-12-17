package com.skuad.user.auth.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import io.swagger.v3.oas.annotations.media.Schema;

import java.time.Instant;

// 로그인 세션 확인 응답 (유효 여부, 세션 만료 시각)
@JsonInclude(JsonInclude.Include.ALWAYS)
@Schema(requiredProperties = {"valid", "expiresAt"})
public record SessionVerificationResponse(
        // 로그인 세션 유효 여부
        @Schema(description = "로그인 세션 유효 여부", example = "true")
        boolean valid,

        // 세션 만료 시각: 유효 세션의 고정 만료 시각 (무효 세션은 null)
        @Schema(
                description = "세션 만료 시각 (유효 세션의 고정 만료 시각, 무효 세션은 null)",
                types = {"string", "null"},
                format = "date-time",
                example = "2026-12-10T21:00:00Z"
        )
        Instant expiresAt
) {
}

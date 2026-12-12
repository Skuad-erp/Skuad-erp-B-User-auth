package com.skuad.user.auth.dto;

import io.swagger.v3.oas.annotations.media.Schema;

import java.time.Instant;

// 웹 인증 응답 (Refresh 토큰 원문은 쿠키로만 전달하고 본문에서 제외)
@Schema(requiredProperties = {
        "tokenType", "accessToken", "accessTokenExpiresAt", "refreshTokenExpiresAt", "user"
})
public record WebAuthResponse(
        // 토큰 유형: Authorization 헤더의 인증 방식
        @Schema(description = "토큰 유형", example = "Bearer", allowableValues = "Bearer")
        String tokenType,

        // Access 토큰: 업무 API 인증에 사용하는 서명 토큰
        @Schema(description = "RS256 Access 토큰", example = "example-access-token")
        String accessToken,

        // Access 토큰 만료 시각: 실제 JWT의 exp와 동일한 UTC 시점
        @Schema(description = "발급 후 30분인 Access 토큰 만료 시각", example = "2026-12-04T09:30:00Z")
        Instant accessTokenExpiresAt,

        // 세션 만료 시각: 로그인부터 계산한 고정 만료 시점
        @Schema(
                description = "로그인부터 12시간인 세션 만료 시각, 재발급에 따른 연장 없음",
                example = "2026-12-04T21:00:00Z"
        )
        Instant refreshTokenExpiresAt,

        // 사용자 정보: 화면 이동과 접근 조건 판단에 필요한 신원 및 상태
        @Schema(description = "로그인 사용자 정보")
        AuthResponse.UserInfo user
) {

    // 공통 인증 결과에서 Refresh 토큰 원문만 제외한 웹 응답 생성
    public static WebAuthResponse from(AuthResponse auth) {
        return new WebAuthResponse(
                auth.tokenType(),
                auth.accessToken(),
                auth.accessTokenExpiresAt(),
                auth.refreshTokenExpiresAt(),
                auth.user()
        );
    }
}

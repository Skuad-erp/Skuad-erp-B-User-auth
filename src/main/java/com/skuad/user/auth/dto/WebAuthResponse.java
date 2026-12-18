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
        @Schema(description = "Access 토큰 (RS256 서명)", example = "example-access-token")
        String accessToken,

        // Access 토큰 만료 시각: 실제 JWT의 exp와 동일한 UTC 시점
        @Schema(description = "Access 토큰 만료 시각 (발급 후 30분)", example = "2026-12-04T09:30:00Z")
        Instant accessTokenExpiresAt,

        // 세션 만료 시각: 로그인부터 계산한 고정 만료 시점
        @Schema(
                description = "세션 만료 시각 (로그인부터 12시간, 재발급으로 연장 없음)",
                example = "2026-12-04T21:00:00Z"
        )
        Instant refreshTokenExpiresAt,

        // 로그인한 사용자 정보: 사번, 이름, 역할, 소속, 계정 상태와 강제 비밀번호 변경 의무 (역할별 화면 구분, 비밀번호 변경 화면 이동에 사용)
        @Schema(description = "로그인한 사용자 정보")
        AuthResponse.UserInfo user
) {

    // 공통 인증 결과를 웹 인증 응답으로 변환 (Refresh 토큰 원문 제외)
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

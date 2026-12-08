package com.skuad.user.auth.dto;

import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import io.swagger.v3.oas.annotations.media.Schema;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Instant;

// 인증 응답 (토큰 원문과 만료 시각, 로그인 사용자의 신원 및 계정 상태)
@Schema(requiredProperties = {
        "tokenType", "accessToken", "accessTokenExpiresAt", "refreshToken", "refreshTokenExpiresAt", "user"
})
public record AuthResponse(
        // 토큰 유형: Authorization 헤더의 인증 방식
        @Schema(description = "토큰 유형", example = "Bearer", allowableValues = "Bearer")
        String tokenType,

        // Access 토큰: 업무 API 인증에 사용하는 서명 토큰
        @Schema(description = "RS256 Access 토큰", example = "example-access-token")
        String accessToken,

        // Access 토큰 만료 시각: 실제 JWT의 exp와 동일한 UTC 시점
        @Schema(description = "발급 후 30분인 Access 토큰 만료 시각", example = "2026-12-04T09:30:00Z")
        Instant accessTokenExpiresAt,

        // Refresh 토큰: 이 응답에서 전달하는 원문 (DB에는 해시만 저장)
        @Schema(description = "Refresh 토큰 원문", example = "example-refresh-token")
        String refreshToken,

        // 세션 만료 시각: 로그인부터 계산한 고정 만료 시점
        @Schema(
                description = "로그인부터 12시간인 세션 만료 시각, 재발급에 따른 연장 없음",
                example = "2026-12-04T21:00:00Z"
        )
        Instant refreshTokenExpiresAt,

        // 사용자 정보: 화면 이동과 접근 조건 판단에 필요한 신원 및 상태
        @Schema(description = "로그인 사용자 정보")
        UserInfo user
) {

    // 실제 발급 결과와 사용자에서 해시를 제외한 인증 응답 생성
    public static AuthResponse of(
            User user,
            Jwt accessToken,
            String refreshToken,
            Instant expiresAt
    ) {
        return new AuthResponse(
                "Bearer",
                accessToken.getTokenValue(),
                accessToken.getExpiresAt(),
                refreshToken,
                expiresAt,
                new UserInfo(
                        user.getEmployeeNumber(),
                        user.getName(),
                        user.getRole(),
                        user.getRole().getTenancyType(),
                        user.getTenancyCode(),
                        user.getStatus(),
                        user.isPasswordChangeRequired()
                )
        );
    }

    // 로그인 사용자 정보 (화면 분기에 사용, DB 내부 식별자와 비밀번호 해시 제외)
    @Schema(requiredProperties = {
            "employeeNumber", "name", "role", "tenancyType", "tenancyCode", "status", "passwordChangeRequired"
    })
    public record UserInfo(
            // 사번: 다른 서비스에서도 사용하는 사용자 식별 값
            @Schema(description = "사번", example = "BR002")
            String employeeNumber,

            // 이름: 로그인 사용자의 화면 표시 이름
            @Schema(description = "사용자 이름", example = "정민수")
            String name,

            // 역할: 사용자 API 접근 권한 구분
            @Schema(description = "역할")
            UserRole role,

            // 소속 유형: 역할에서 계산한 본사 또는 지점
            @Schema(description = "소속 유형", allowableValues = {"HQ", "BRANCH"}, example = "BRANCH")
            String tenancyType,

            // 소속 코드: 본사 HQ 또는 지점 창고 코드
            @Schema(description = "소속 코드", example = "WH-BR-001")
            String tenancyCode,

            // 계정 상태: 로그인에 허용된 비밀번호 변경 대기 또는 사용 가능 상태
            @Schema(description = "계정 상태", allowableValues = {"PENDING", "ACTIVE"})
            UserStatus status,

            // 비밀번호 변경 의무: 업무 이용 전 변경 필요 여부
            @Schema(description = "강제 비밀번호 변경 의무", example = "false")
            boolean passwordChangeRequired
    ) {
    }
}

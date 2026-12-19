package com.skuad.user.user.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import io.swagger.v3.oas.annotations.media.Schema;

// 사용자 목록 항목 응답 (목록 화면에 표시할 사용자 한 명의 요약 정보)
@JsonInclude(JsonInclude.Include.ALWAYS)
@Schema(requiredProperties = {
        "employeeNumber", "name", "tenancyCode", "role", "status", "lastLoginAt"
})
public record UserSummaryResponse(
        // 사번
        @Schema(description = "사번", example = "BR002")
        String employeeNumber,

        // 이름
        @Schema(description = "이름", example = "정민수")
        String name,

        // 소속 코드
        @Schema(description = "소속 코드", example = "WH-BR-001")
        String tenancyCode,

        // 역할
        @Schema(description = "역할")
        UserRole role,

        // 계정 상태
        @Schema(description = "계정 상태")
        UserStatus status,

        // 마지막 로그인 일시 (서울 기준, 로그인 이력 없으면 null)
        @Schema(
                description = "마지막 로그인 일시 (서울 기준, 로그인 이력 없으면 null)",
                example = "2026-12-16 09:30", types = {"string", "null"}
        )
        String lastLoginAt
) {
    // 사용자 엔티티를 목록 항목 응답으로 변환 (비밀번호 해시와 DB 내부 식별자 제외)
    public static UserSummaryResponse from(User user) {
        return new UserSummaryResponse(
                user.getEmployeeNumber(),
                user.getName(),
                user.getTenancyCode(),
                user.getRole(),
                user.getStatus(),
                UserDetailResponse.formatDateTime(user.getLastLoginAt())
        );
    }
}

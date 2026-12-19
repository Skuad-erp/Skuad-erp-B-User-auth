package com.skuad.user.user.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import io.swagger.v3.oas.annotations.media.Schema;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

// 사용자 상세 응답 (본인 정보 조회와 ADMIN의 사용자 상세 조회에 공통 사용)
@JsonInclude(JsonInclude.Include.ALWAYS)
@Schema(requiredProperties = {
        "employeeNumber", "name", "position", "role", "tenancyType", "tenancyCode", "status", "createdAt",
        "lastLoginAt", "passwordChangedAt", "passwordChangeRequired"
})
public record UserDetailResponse(
        // 사번
        @Schema(description = "사번", example = "BR002")
        String employeeNumber,

        // 이름
        @Schema(description = "이름", example = "정민수")
        String name,

        // 직급 (미입력 시 null)
        @Schema(description = "직급 (미입력 시 null)", example = "직원", types = {"string", "null"})
        String position,

        // 역할
        @Schema(description = "역할")
        UserRole role,

        // 소속 유형 (역할에서 계산)
        @Schema(description = "소속 유형 (역할에서 계산)", example = "BRANCH", allowableValues = {"HQ", "BRANCH"})
        String tenancyType,

        // 소속 코드
        @Schema(description = "소속 코드", example = "WH-BR-001")
        String tenancyCode,

        // 계정 상태
        @Schema(description = "계정 상태")
        UserStatus status,

        // 등록일 (서울 기준)
        @Schema(description = "등록일 (서울 기준)", example = "2026-12-16", format = "date")
        String createdAt,

        // 마지막 로그인 일시 (서울 기준, 이력 없으면 null)
        @Schema(
                description = "마지막 로그인 일시 (서울 기준, 이력 없으면 null)",
                example = "2026-12-16 09:00", types = {"string", "null"}
        )
        String lastLoginAt,

        // 비밀번호 마지막 변경일 (서울 기준, 이력 없으면 null)
        @Schema(
                description = "비밀번호 마지막 변경일 (서울 기준, 이력 없으면 null)",
                example = "2026-12-16", types = {"string", "null"}, format = "date"
        )
        String passwordChangedAt,

        // 강제 비밀번호 변경 의무
        @Schema(description = "강제 비밀번호 변경 의무")
        boolean passwordChangeRequired
) {

    // 서울 시간대: UTC로 저장한 시각을 응답 날짜로 변환할 때 사용
    private static final ZoneId SEOUL = ZoneId.of("Asia/Seoul");

    // 날짜 형식 (서울 기준 yyyy-MM-dd): 등록일과 비밀번호 마지막 변경일에 사용
    private static final DateTimeFormatter DATE = DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(SEOUL);

    // 일시 형식 (서울 기준 yyyy-MM-dd HH:mm): 마지막 로그인 일시에 사용
    private static final DateTimeFormatter DATE_TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(SEOUL);

    // 사용자 엔티티를 상세 응답으로 변환 (비밀번호 해시와 DB 내부 식별자 제외, 날짜는 서울 기준 변환)
    public static UserDetailResponse from(User user) {
        return new UserDetailResponse(
                user.getEmployeeNumber(),
                user.getName(),
                user.getPosition(),
                user.getRole(),
                user.getRole().getTenancyType(),
                user.getTenancyCode(),
                user.getStatus(),
                formatDate(user.getCreatedAt()),
                formatDateTime(user.getLastLoginAt()),
                formatDate(user.getPasswordChangedAt()),
                user.isPasswordChangeRequired()
        );
    }

    // 날짜 문자열 변환 (서울 기준 yyyy-MM-dd, 값이 없으면 null, 등록일과 비밀번호 마지막 변경일에 사용)
    private static String formatDate(Instant value) {
        return value == null ? null : DATE.format(value);
    }

    // 일시 문자열 변환 (서울 기준 yyyy-MM-dd HH:mm, 값이 없으면 null, 사용자 상세/목록 조회 응답에 공통 적용)
    static String formatDateTime(Instant value) {
        return value == null ? null : DATE_TIME.format(value);
    }
}

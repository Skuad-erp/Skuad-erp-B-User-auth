package com.skuad.user.user.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserStatus;
import io.swagger.v3.oas.annotations.media.Schema;

// 사용자 등록 응답 (사번, 계정 상태, 강제 비밀번호 변경 의무, 자동 발급 임시 비밀번호)
@JsonInclude(JsonInclude.Include.ALWAYS)
@Schema(requiredProperties = {"employeeNumber", "status", "passwordChangeRequired", "temporaryPassword"})
public record UserCreateResponse(
        // 사번
        @Schema(description = "사번", example = "BR006")
        String employeeNumber,

        // 계정 상태 (신규 등록은 PENDING)
        @Schema(description = "계정 상태 (신규 등록은 PENDING)", example = "PENDING")
        UserStatus status,

        // 강제 비밀번호 변경 의무 (신규 등록은 true)
        @Schema(description = "강제 비밀번호 변경 의무 (신규 등록은 true)", example = "true")
        boolean passwordChangeRequired,

        // 임시 비밀번호 (발급 원문을 이 응답에서만 1회 반환) - AUTO에만 해당, MANUAL은 null
        @Schema(
                description = "임시 비밀번호 (발급 원문 1회만 반환) - AUTO에만 해당, MANUAL은 null", example = "Ab3dEf7hJk9m",
                types = {"string", "null"}
        )
        String temporaryPassword
) {

    // 저장한 사용자와 자동 발급 원문으로 등록 응답 생성 (MANUAL은 temporaryPassword null)
    public static UserCreateResponse of(User user, String temporaryPassword) {
        return new UserCreateResponse(
                user.getEmployeeNumber(),
                user.getStatus(),
                user.isPasswordChangeRequired(),
                temporaryPassword
        );
    }

    // 응답 객체의 문자열 출력에서 임시 비밀번호 원문 제외 (***로 마스킹, JSON 응답은 원문 유지)
    @Override
    public String toString() {
        return "UserCreateResponse["
                + "employeeNumber=" + employeeNumber + ", "
                + "status=" + status + ", "
                + "passwordChangeRequired=" + passwordChangeRequired + ", "
                + "temporaryPassword=***]";
    }
}

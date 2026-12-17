package com.skuad.user.auth.dto;

import com.skuad.user.global.validation.ValidPassword;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

// 로그인 요청 (사번, 원문 비밀번호)
public record LoginRequest(
        // 사번: 앞뒤 공백 제거 후 최대 32자 입력 허용
        @NotBlank(message = "사번을 입력해 주세요.")
        @Size(max = 32, message = "사번은 32자 이하여야 합니다.")
        @Schema(
                description = "사번 (앞뒤 공백 제거 후 빈 값 금지, 최대 32자)",
                example = "BR002", minLength = 1, maxLength = 32,
                requiredMode = Schema.RequiredMode.REQUIRED
        )
        String employeeNumber,

        // 비밀번호: 원문 유지, 신규 비밀번호 정책 미적용
        @ValidPassword(newPassword = false)
        @Schema(
                description = "비밀번호 (원문 유지, 빈 값 금지, 최대 64자와 UTF-8 72바이트, 최소 8자와 영문 및 숫자 조합 정책 미적용)",
                example = "Example123!", format = "password", minLength = 1, maxLength = 64,
                requiredMode = Schema.RequiredMode.REQUIRED
        )
        String password
) {

    // 생성자: 비밀번호는 유지하고 사번의 앞뒤 공백만 제거
    public LoginRequest {
        employeeNumber = employeeNumber == null ? null : employeeNumber.strip();
    }

    // 요청 객체의 문자열 출력에서 비밀번호 원문 제외 (***로 마스킹)
    @Override
    public String toString() {
        return "LoginRequest["
                + "employeeNumber=" + employeeNumber + ", "
                + "password=***]";
    }
}

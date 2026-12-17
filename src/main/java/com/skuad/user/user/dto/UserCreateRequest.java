package com.skuad.user.user.dto;

import com.skuad.user.user.validation.ValidUserCreateRequest;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

// 사용자 등록 요청 (사번, 이름, 직급, 역할, 소속, 비밀번호 발급 방식과 직접 입력 비밀번호)
@ValidUserCreateRequest
@Schema(requiredProperties = {"employeeNumber", "name", "role", "tenancyCode", "passwordIssueType"})
public record UserCreateRequest(
        // 사번: HQ 또는 BR 뒤 숫자 3자리 이상 (최대 32자, 접두어는 역할의 소속 유형과 일치)
        @NotBlank(message = "사번을 입력해 주세요.")
        @Size(max = 32, message = "사번은 32자 이하여야 합니다.")
        @Pattern(regexp = "^(HQ|BR)[0-9]{3,}$", message = "사번은 HQ 또는 BR 뒤에 숫자 3자리 이상이어야 합니다.")
        @Schema(
                description = "사번 (HQ 또는 BR 뒤 숫자 3자리 이상, 최대 32자, 본사 역할은 HQ, 지점 역할은 BR 접두어)",
                example = "BR006", maxLength = 32
        )
        String employeeNumber,

        // 이름: 화면 표시와 업무 처리자 기록에 사용 (최대 30자)
        @NotBlank(message = "이름을 입력해 주세요.")
        @Size(max = 30, message = "이름은 30자 이하여야 합니다.")
        @Schema(description = "이름 (최대 30자)", example = "김현장", maxLength = 30)
        String name,

        // 직급 (선택, 최대 20자, 생략하거나 null이면 직급 없음)
        @Size(max = 20, message = "직급은 20자 이하여야 합니다.")
        @Schema(
                description = "직급 (선택, 최대 20자, 생략하거나 null이면 직급 없음)", example = "직원",
                maxLength = 20, types = {"string", "null"}
        )
        String position,

        // 역할: ADMIN을 제외한 본사와 지점 역할 4종 (ADMIN 제외를 위해 UserRole Enum 사용 X)
        @NotNull(message = "역할을 입력해 주세요.")
        @Pattern(regexp = "HQ_MANAGER|HQ_STAFF|BRANCH_MANAGER|BRANCH_STAFF", message = "역할이 올바르지 않습니다.")
        @Schema(
                description = "역할 (ADMIN 제외)", example = "BRANCH_STAFF",
                allowableValues = {"HQ_MANAGER", "HQ_STAFF", "BRANCH_MANAGER", "BRANCH_STAFF"}
        )
        String role,

        // 소속 코드: 본사 역할은 HQ, 지점 역할은 활성 지점 창고 코드 (최대 20자)
        @NotBlank(message = "소속 코드를 입력해 주세요.")
        @Size(max = 20, message = "소속 코드는 20자 이하여야 합니다.")
        @Schema(
                description = "소속 코드 (본사 역할은 HQ, 지점 역할은 활성 지점 창고 코드, 최대 20자)",
                example = "WH-BR-001", maxLength = 20
        )
        String tenancyCode,

        // 비밀번호 발급 방식: AUTO(임시 비밀번호 자동 발급), MANUAL(ADMIN 직접 입력)
        @NotNull(message = "비밀번호 발급 방식을 입력해 주세요.")
        @Pattern(regexp = "AUTO|MANUAL", message = "비밀번호 발급 방식은 AUTO 또는 MANUAL이어야 합니다.")
        @Schema(
                description = "비밀번호 발급 방식 (AUTO 자동 발급, MANUAL 직접 입력)", example = "AUTO",
                allowableValues = {"AUTO", "MANUAL"}
        )
        String passwordIssueType,

        // 직접 입력 비밀번호 (신규 비밀번호 정책 적용) - MANUAL은 필수, AUTO는 생략 또는 null
        @Schema(
                description = "직접 입력 비밀번호 (8~64자, 영문과 숫자 각각 1자 이상, UTF-8 72바이트 이하) - MANUAL은 필수, AUTO는 생략 또는 null",
                types = {"string", "null"}
        )
        String password
) {

    // 비밀번호 자동 발급 여부
    public boolean autoIssue() {
        return "AUTO".equals(passwordIssueType);
        // "AUTO"가 앞에 와야 passwordIssueType이 null이어도 안전하게 false를 반환
    }

    // 요청 객체의 문자열 출력에서 비밀번호 원문 제외 (***로 마스킹)
    @Override
    public String toString() {
        return "UserCreateRequest["
                + "employeeNumber=" + employeeNumber + ", "
                + "name=" + name + ", "
                + "position=" + position + ", "
                + "role=" + role + ", "
                + "tenancyCode=" + tenancyCode + ", "
                + "passwordIssueType=" + passwordIssueType + ", "
                + "password=***]";
    }
}

package com.skuad.user.user.dto;

import com.fasterxml.jackson.annotation.JsonAnySetter;
import com.skuad.user.user.validation.ValidUserUpdateRequest;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Getter;

import java.util.Optional;
import java.util.Set;

// 사용자 정보 수정 요청 (이름, 직급, 역할, 소속 중 전달한 필드만 변경)
// 필드를 초기화하지 않아 생략은 null, 명시적인 null은 빈 Optional로 구분
// 검증 애너테이션은 Optional 안의 값에 적용 (생략하면 검사 생략, null이면 null 값으로 검사)
@ValidUserUpdateRequest
@Getter
public class UserUpdateRequest {

    // 수정 금지 필드: 사번, 비밀번호, 상태와 강제 변경 의무 (null을 포함해 전달 자체를 요청 형식 오류로 처리)
    private static final Set<String> FORBIDDEN_FIELDS = Set.of(
            "employeeNumber",
            "password",
            "status",
            "passwordChangeRequired"
    );

    // 이름 (전달 시: 빈 값과 null 금지, 최대 30자)
    @Schema(
            description = "이름 (선택, 최대 30자, 생략하면 유지, null과 빈 값 불가)",
            example = "문채이", maxLength = 30, implementation = String.class,
            requiredMode = Schema.RequiredMode.NOT_REQUIRED
    )
    private Optional<
            @NotBlank(message = "이름을 입력해 주세요.")
            @Size(max = 30, message = "이름은 30자 이하여야 합니다.")
                    String> name;

    // 직급 (전달 시: 최대 20자 / null일 시: 직급 제거)
    @Schema(
            description = "직급 (선택, 최대 20자, 생략하면 유지, null이면 직급 제거)",
            example = "주임", maxLength = 20, types = {"string", "null"}
    )
    private Optional<@Size(max = 20, message = "직급은 20자 이하여야 합니다.") String> position;

    // 역할: ADMIN을 제외한 본사와 지점 역할 4종 (전달 시: null 불가)
    @Schema(
            description = "역할 (선택, ADMIN 제외, 생략하면 유지, null 불가)", example = "HQ_STAFF",
            allowableValues = {"HQ_MANAGER", "HQ_STAFF", "BRANCH_MANAGER", "BRANCH_STAFF"},
            implementation = String.class, requiredMode = Schema.RequiredMode.NOT_REQUIRED
    )
    private Optional<
            @NotNull(message = "역할을 입력해 주세요.")
            @Pattern(regexp = "HQ_MANAGER|HQ_STAFF|BRANCH_MANAGER|BRANCH_STAFF", message = "역할이 올바르지 않습니다.")
                    String> role;

    // 소속 코드: 본사 역할은 HQ, 지점 역할은 활성 지점 창고 코드 (전달 시: 빈 값과 null 금지, 최대 20자)
    @Schema(
            description = "소속 코드 (선택, 본사 역할은 HQ, 지점 역할은 활성 지점 창고 코드, 최대 20자, 생략하면 유지, null과 빈 값 불가)",
            example = "HQ", maxLength = 20, implementation = String.class,
            requiredMode = Schema.RequiredMode.NOT_REQUIRED
    )
    private Optional<
            @NotBlank(message = "소속 코드를 입력해 주세요.")
            @Size(max = 20, message = "소속 코드는 20자 이하여야 합니다.")
                    String> tenancyCode;

    // 수정할 필드의 전달 여부 (빈 요청 검증에 사용)
    public boolean hasAnyField() {
        return name != null || position != null || role != null || tenancyCode != null;
    }

    // 정의하지 않은 JSON 필드 처리: 수정 금지 필드는 요청 형식 오류, 그 밖의 필드는 무시
    // @JsonAnySetter: 클래스에 없는 필드를 이 메서드로 전달 (예외는 JSON 변환 실패로 처리되어 400 REQUEST_INVALID_FORMAT)
    @JsonAnySetter
    void rejectForbiddenField(String field, Object value) {
        if (FORBIDDEN_FIELDS.contains(field)) {
            throw new IllegalArgumentException("수정할 수 없는 필드입니다: " + field);
        }
    }
}

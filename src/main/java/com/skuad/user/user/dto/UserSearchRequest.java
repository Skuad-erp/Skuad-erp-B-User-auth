package com.skuad.user.user.dto;

import com.skuad.user.user.validation.ValidPageSize;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Getter;
import lombok.Setter;

// 사용자 목록 조회 요청 (생략한 페이지와 정렬은 기본값 적용)
@Getter
@Setter
public class UserSearchRequest {

    // 이름/사번 검색어: 앞뒤 공백 제거 후 부분 일치 (대소문자 구분 없음)
    @Size(max = 100, message = "검색어는 100자 이하여야 합니다.")
    @Schema(description = "이름/사번 검색어 (부분 일치, 대소문자 구분 없음, 빈 값이면 검색 생략)", maxLength = 100)
    private String keyword;

    // 역할 필터: 생략하면 ADMIN을 포함한 전체 역할 조회
    @Pattern(regexp = "ADMIN|HQ_MANAGER|HQ_STAFF|BRANCH_MANAGER|BRANCH_STAFF", message = "역할이 올바르지 않습니다.")
    @Schema(
            description = "역할 필터 (생략하면 전체)",
            allowableValues = {"ADMIN", "HQ_MANAGER", "HQ_STAFF", "BRANCH_MANAGER", "BRANCH_STAFF"}
    )
    private String role;

    // 소속 코드 필터: 지정한 코드와 완전 일치
    @Size(max = 20, message = "소속 코드는 20자 이하여야 합니다.")
    @Schema(description = "소속 코드 필터 (완전 일치, 미등록 코드는 빈 결과)", maxLength = 20)
    private String tenancyCode;

    // 계정 상태 필터: 생략하면 전체 상태 조회
    @Pattern(regexp = "PENDING|ACTIVE|SUSPENDED", message = "상태가 올바르지 않습니다.")
    @Schema(description = "계정 상태 필터 (생략하면 전체)", allowableValues = {"PENDING", "ACTIVE", "SUSPENDED"})
    private String status;

    // 페이지 번호: 외부 요청은 1부터 시작
    @NotNull(message = "페이지 번호를 입력해 주세요.")
    @Min(value = 1, message = "페이지 번호는 1 이상이어야 합니다.")
    @Schema(description = "페이지 번호", defaultValue = "1", minimum = "1")
    private Integer page = 1;

    // 페이지 크기: 한 페이지에 반환할 사용자 수 (10, 20, 50 중 선택, 생략하면 20)
    @NotNull(message = "페이지 크기를 입력해 주세요.")
    @ValidPageSize
    @Schema(description = "페이지 크기", defaultValue = "20", allowableValues = {"10", "20", "50"})
    private Integer size = 20;

    // 정렬 항목: 저장된 값 기준 정렬 (역할과 상태는 코드 문자열 순, 로그인 이력 없는 계정은 가장 오래된 값으로 취급, 같은 값은 사번 오름차순)
    @NotNull(message = "정렬 항목을 입력해 주세요.")
    @Pattern(regexp = "employeeNumber|name|tenancyCode|role|status|lastLoginAt", message = "정렬 항목이 올바르지 않습니다.")
    @Schema(
            description = "정렬 항목", defaultValue = "employeeNumber",
            allowableValues = {"employeeNumber", "name", "tenancyCode", "role", "status", "lastLoginAt"}
    )
    private String sort = "employeeNumber";

    // 정렬 순서: 오름차순 asc 또는 내림차순 desc (소문자만 허용, 생략하면 오름차순)
    @NotNull(message = "정렬 순서를 입력해 주세요.")
    @Pattern(regexp = "asc|desc", message = "정렬 순서는 asc(오름차순) 또는 desc(내림차순)여야 합니다.")
    @Schema(
            description = "정렬 순서 (asc 오름차순, desc 내림차순)", defaultValue = "asc",
            allowableValues = {"asc", "desc"}
    )
    private String direction = "asc";

    // setter: 검색어의 앞뒤 공백만 제거하고 필드 검증에 전달
    public void setKeyword(String keyword) {
        this.keyword = keyword == null ? null : keyword.strip();
    }
}

package com.skuad.user.global.response;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.List;

// 공통 목록 응답 (목록 항목, 전체 건수, 페이지 목록의 전체 페이지 수)
// 전역 제외 설정과 관계없이 빈 배열과 전체 건수, 전체 페이지 수 0 유지
@JsonInclude(JsonInclude.Include.ALWAYS)
public record ListResponse<T>(
        List<T> items,
        long totalCount,
        // 전체 목록에서는 필드 생략, 페이지 목록에서는 0을 포함한 전체 페이지 수 제공
        @JsonInclude(JsonInclude.Include.NON_NULL) Integer totalPages
) {

    // 전달된 항목 전체를 반환하는 페이지 없는 목록 응답 생성
    public static <T> ListResponse<T> of(List<T> items) {
        return new ListResponse<>(items, items.size(), null);
    }

    // 조회 결과의 전체 건수와 전체 페이지 수를 보존하는 페이지 목록 응답 생성
    // items.size()는 현재 페이지 항목 수이므로 전체 건수 계산에 사용하지 않는 기준
    public static <T> ListResponse<T> page(
            List<T> items,
            long totalCount,
            int totalPages
    ) {
        return new ListResponse<>(items, totalCount, totalPages);
    }
}

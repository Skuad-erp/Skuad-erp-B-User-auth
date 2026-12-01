package com.skuad.user.global.response;

import com.fasterxml.jackson.annotation.JsonInclude;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

// 페이지 목록과 전체 목록의 JSON 구조, 전체 건수와 페이지 정보 검증
class ListResponseTest {

    // JSON 변환 도구 (전역 null 제외 설정에서 목록 응답 필드 검증)
    private final JsonMapper mapper = JsonMapper.builder()
            .changeDefaultPropertyInclusion(inclusion ->
                    inclusion.withValueInclusion(JsonInclude.Include.NON_NULL))
            .build();

    // 전체 목록의 항목 수와 totalPages 생략 검증
    @Test
    @DisplayName("전체 목록의 항목과 전체 건수 반환 및 페이지 수 생략")
    void 전체_목록의_항목과_전체_건수_반환_및_페이지_수_생략() {
        assertJson(
                ListResponse.of(List.of("HQ001", "BR001")),
                """
                {"items":["HQ001","BR001"],"totalCount":2}
                """
        );
    }

    // 페이지 없는 빈 목록의 빈 배열과 전체 건수 0 검증
    @Test
    @DisplayName("전체 빈 목록의 빈 배열과 전체 건수 0 유지")
    void 전체_빈_목록의_빈_배열과_전체_건수_0_유지() {
        assertJson(
                ListResponse.of(List.of()),
                """
                {"items":[],"totalCount":0}
                """
        );
    }

    // 현재 페이지 항목 수와 조회 조건의 전체 건수 구분 검증
    @Test
    @DisplayName("페이지 목록의 현재 항목 수와 전체 건수 구분")
    void 페이지_목록의_현재_항목_수와_전체_건수_구분() {
        assertJson(
                ListResponse.page(List.of("HQ001", "BR001"), 53L, 3),
                """
                {"items":["HQ001","BR001"],"totalCount":53,"totalPages":3}
                """
        );
    }

    // 조회 조건에 맞는 데이터가 없는 페이지의 0 값 유지 검증
    @Test
    @DisplayName("조회 결과 없는 페이지의 빈 배열과 전체 건수 및 페이지 수 0 유지")
    void 조회_결과_없는_페이지의_빈_배열과_건수_및_페이지_수_0_유지() {
        assertJson(
                ListResponse.page(List.of(), 0L, 0),
                """
                {"items":[],"totalCount":0,"totalPages":0}
                """
        );
    }

    // 범위 밖 페이지의 실제 전체 건수와 전체 페이지 수 보존 검증
    @Test
    @DisplayName("범위 밖 페이지의 빈 배열과 실제 전체 건수 및 페이지 수 유지")
    void 범위_밖_페이지의_빈_배열과_실제_전체_건수_및_페이지_수_유지() {
        assertJson(
                ListResponse.page(List.of(), 53L, 3),
                """
                {"items":[],"totalCount":53,"totalPages":3}
                """
        );
    }

    // int 범위를 넘는 전체 건수의 손실 없는 JSON 반환 검증
    @Test
    @DisplayName("int 범위를 넘는 전체 건수의 long 값 유지")
    void int_범위를_넘는_전체_건수의_long_값_유지() {
        assertJson(
                ListResponse.page(List.of("HQ001"),3_000_000_000L,150_000_000),
                """
                {"items":["HQ001"],"totalCount":3000000000,"totalPages":150000000}
                """
        );
    }

    // 공통 응답으로 감싼 목록의 data 구조와 error null 유지 검증
    @Test
    @DisplayName("공통 응답으로 감싼 페이지 목록의 data 구조 유지")
    void 공통_응답으로_감싼_페이지_목록의_data_구조_유지() {
        assertJson(
                CommonResponse.success(ListResponse.page(List.of("HQ001"), 53L, 3)),
                """
                {
                  "success":true,
                  "data":{"items":["HQ001"],"totalCount":53,"totalPages":3},
                  "error":null
                }
                """
        );
    }

    // 실제 목록 응답을 JSON으로 변환한 후 예상 JSON과 비교
    private void assertJson(Object response, String expected) {
        JsonNode actual = mapper.readTree(mapper.writeValueAsString(response));

        assertThat(actual).isEqualTo(mapper.readTree(expected));
    }
}

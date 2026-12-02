package com.skuad.user.global.response;

import com.skuad.user.global.exception.ErrorCode;
import com.skuad.user.global.exception.ErrorResponse;
import com.fasterxml.jackson.annotation.JsonInclude;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

// 성공과 실패 공통 응답의 JSON 구조와 null 필드 유지 검증
class CommonResponseTest {

    // JSON 변환 도구 (전역 null 제외 설정에서도 공통 응답의 null 필드 유지 검증)
    private final JsonMapper mapper = JsonMapper.builder()
            .changeDefaultPropertyInclusion(inclusion ->
                    inclusion.withValueInclusion(JsonInclude.Include.NON_NULL))
            .build();

    // 성공 응답의 처리 결과와 error null 유지 검증
    @Test
    @DisplayName("성공 응답의 데이터와 error null 유지")
    void 성공_응답의_데이터와_오류_null_유지() {
        CommonResponse<Map<String, String>> response = CommonResponse.success(Map.of("name", "문채이"));

        assertJson(
                response,
                """
                {"success":true,"data":{"name":"문채이"},"error":null}
                """
        );
    }

    // 데이터 없는 성공 응답의 data와 error null 유지 검증
    @Test
    @DisplayName("데이터 없는 성공 응답의 data와 error null 유지")
    void 데이터_없는_성공_응답의_null_필드_유지() {
        assertJson(
                CommonResponse.noData(),
                """
                {"success":true,"data":null,"error":null}
                """
        );
    }

    // 실패 응답의 기본 오류 정보와 data, details null 유지 검증
    @Test
    @DisplayName("실패 응답의 오류 코드, 기본 안내와 null 필드 유지")
    void 실패_응답의_기본_오류_정보와_null_필드_유지() {
        CommonResponse<Void> response = CommonResponse.failure(ErrorResponse.of(ErrorCode.REQUEST_INVALID_FORMAT));

        assertJson(
                response,
                """
                {
                  "success":false,
                  "data":null,
                  "error":{
                    "code":"REQUEST_INVALID_FORMAT",
                    "message":"요청 형식이 올바르지 않습니다.",
                    "details":null
                  }
                }
                """
        );
    }

    // 검증 오류의 지정 안내 문구와 필드별 details 유지 검증
    @Test
    @DisplayName("검증 오류 응답의 입력별 상세 안내 유지")
    void 검증_오류_응답의_입력별_상세_안내_유지() {
        ErrorResponse error = ErrorResponse.of(
                ErrorCode.VALIDATION_ERROR,
                "입력값을 확인해 주세요.",
                Map.of("name", "이름을 입력해 주세요.")
        );

        assertJson(
                CommonResponse.failure(error),
                """
                {
                  "success":false,
                  "data":null,
                  "error":{
                    "code":"VALIDATION_ERROR",
                    "message":"입력값을 확인해 주세요.",
                    "details":{"name":"이름을 입력해 주세요."}
                  }
                }
                """
        );
    }

    // 실제 응답 객체를 JSON으로 변환한 후 예상 JSON과 비교
    private void assertJson(Object response, String expected) {
        JsonNode actual = mapper.readTree(mapper.writeValueAsString(response));

        assertThat(actual).isEqualTo(mapper.readTree(expected));
    }
}

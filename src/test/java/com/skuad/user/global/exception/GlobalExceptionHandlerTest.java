package com.skuad.user.global.exception;

import com.skuad.user.global.config.SecurityConfig;
import com.skuad.user.global.response.CommonResponse;
import com.skuad.user.global.security.SecurityExceptionHandler;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.Valid;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestComponent;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// 공통 예외 처리의 HTTP 상태, 응답 헤더와 JSON 본문 검증
// @WebMvcTest: 테스트용 Controller와 예외 처리 등 웹 계층 구성 로딩
@WebMvcTest(GlobalExceptionHandlerTest.TestController.class)
// 인증된 테스트 사용자 요청으로 보안 필터와 MVC 예외 처리의 연결 검증
@WithMockUser
@Import({
        GlobalExceptionHandlerTest.TestController.class,
        GlobalExceptionHandler.class,
        SecurityConfig.class,
        SecurityExceptionHandler.class
})
class GlobalExceptionHandlerTest {

    // HTTP 테스트 도구: 요청과 응답 검증에 사용
    @Autowired
    private MockMvc mockMvc;

    // JWT 검증 대역: 인증된 MVC 요청의 예외 처리만 검증하기 위한 의존성
    @MockitoBean
    private JwtDecoder jwtDecoder;

    // === 1. 예외별 HTTP 응답 검증 ===

    // 기본 안내를 쓰는 서비스 예외: 404, 기본 message, data와 details의 null 유지
    @Test
    @DisplayName("서비스에서 예상한 오류의 HTTP 상태와 기본 안내 반환")
    void 서비스에서_예상한_오류의_HTTP_상태와_기본_안내_반환() throws Exception {
        // ErrorCode만 지정한 BusinessException 발생 경로 호출
        mockMvc.perform(get("/test/errors/business"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.success").value(false))
                // hasJsonPath()로 data 키 존재, nullValue()로 값이 null인지 확인
                .andExpect(jsonPath("$.data").hasJsonPath())
                .andExpect(jsonPath("$.data").value(nullValue()))
                .andExpect(jsonPath("$.error.code").value("ENDPOINT_NOT_FOUND"))
                .andExpect(jsonPath("$.error.message").value("요청한 주소를 찾을 수 없습니다."))
                .andExpect(jsonPath("$.error.details").hasJsonPath())
                .andExpect(jsonPath("$.error.details").value(nullValue()));
    }

    // 안내와 상세 정보를 지정한 서비스 예외: 404와 지정한 message, details 반환
    @Test
    @DisplayName("서비스에서 지정한 오류 안내와 상세 정보 반환")
    void 서비스에서_지정한_오류_안내와_상세_정보_반환() throws Exception {
        // BusinessException에 지정한 message와 details가 응답에 포함되는지 확인
        mockMvc.perform(get("/test/errors/business-details"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error.code").value("ENDPOINT_NOT_FOUND"))
                .andExpect(jsonPath("$.error.message").value("선택한 사용자를 찾을 수 없습니다."))
                .andExpect(jsonPath("$.error.details.userId").value(1));
    }

    // 서비스에서 종료된 Access 세션을 발견한 경우에도 필터와 같은 invalid_token 헤더 반환
    @Test
    @DisplayName("서비스의 Access 세션 오류에 invalid_token 인증 헤더 반환")
    void 서비스의_Access_세션_오류에_invalid_token_인증_헤더_반환() throws Exception {
        mockMvc.perform(get("/test/errors/business-auth/AUTH_ACCESS_TOKEN_INVALID"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"invalid_token\""))
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.data").value(nullValue()))
                .andExpect(jsonPath("$.error.code").value("AUTH_ACCESS_TOKEN_INVALID"))
                .andExpect(jsonPath("$.error.message").value(ErrorCode.AUTH_ACCESS_TOKEN_INVALID.getMessage()));
    }

    // 요청 본문 검증 실패: 400과 name, employeeNumber의 필드별 안내 반환
    @Test
    @DisplayName("요청 본문 검증 실패의 필드별 안내 반환")
    void 요청_본문_검증_실패의_필드별_안내_반환() throws Exception {
        // name과 employeeNumber에 빈 문자열을 보내 두 필드의 @NotBlank 검증 실패 재현
        mockMvc.perform(post("/test/errors/body")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"","employeeNumber":""}
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value("VALIDATION_ERROR"))
                .andExpect(jsonPath("$.error.details.name").value("이름을 입력해 주세요."))
                .andExpect(jsonPath("$.error.details.employeeNumber").value("사번을 입력해 주세요."));
    }

    // 경로 변수와 쿼리 검증 실패: details에 실제 요청 이름 사용
    @Test
    @DisplayName("파라미터 검증 실패의 실제 요청 이름 사용")
    void 파라미터_검증_실패의_실제_요청_이름_사용() throws Exception {
        // 경로 변수와 쿼리 파라미터에 0을 보내 @Min(1) 검증 실패 재현
        mockMvc.perform(get("/test/errors/inputs/0").param("page_size", "0").param("page", "0"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value("VALIDATION_ERROR"))
                // 명시한 요청 이름(user_id, page_size)과 이름을 생략한 Java 매개변수명(page) 사용 확인
                .andExpect(jsonPath("$.error.details.user_id").value("사용자 번호는 1 이상이어야 합니다."))
                .andExpect(jsonPath("$.error.details.page_size").value("페이지 크기는 1 이상이어야 합니다."))
                .andExpect(jsonPath("$.error.details.page").value("페이지는 1 이상이어야 합니다."));
    }

    // 본문과 쿼리의 동시 검증 실패: 하나의 details에 두 오류 반환
    @Test
    @DisplayName("본문과 쿼리 파라미터의 검증 실패 동시 반환")
    void 본문과_쿼리_파라미터의_검증_실패_동시_반환() throws Exception {
        // 본문의 빈 name과 쿼리의 page_size=0에 대한 오류를 같은 details에 담는지 확인
        mockMvc.perform(post("/test/errors/combined").param("page_size", "0")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"","employeeNumber":"HQ001"}
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value("VALIDATION_ERROR"))
                .andExpect(jsonPath("$.error.details.name").value("이름을 입력해 주세요."))
                .andExpect(jsonPath("$.error.details.page_size").value("페이지 크기는 1 이상이어야 합니다."));
    }

    // 잘못된 JSON: 400 REQUEST_INVALID_FORMAT과 고정 안내 반환
    @Test
    @DisplayName("잘못된 JSON에 대한 400과 고정 안내 반환")
    void 잘못된_JSON에_대한_400과_고정_안내_반환() throws Exception {
        // Content-Type은 JSON으로 지정하고, 문법이 깨진 본문을 전송
        mockMvc.perform(post("/test/errors/body")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value("REQUEST_INVALID_FORMAT"))
                .andExpect(jsonPath("$.error.message").value("요청 형식이 올바르지 않습니다."));
    }

    // 필수 쿼리 파라미터 page_size 누락: 400 REQUEST_INVALID_FORMAT 반환
    @Test
    @DisplayName("필수 쿼리 파라미터 누락에 대한 400 반환")
    void 필수_쿼리_파라미터_누락에_대한_400_반환() throws Exception {
        // 필수 쿼리 파라미터 page_size 누락
        mockMvc.perform(get("/test/errors/inputs/1").param("page", "1"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value("REQUEST_INVALID_FORMAT"));
    }

    // 경로 변수 user_id의 타입 변환 실패: 400 REQUEST_INVALID_FORMAT 반환
    @Test
    @DisplayName("경로 변수의 타입 변환 실패에 대한 400 반환")
    void 경로_변수의_타입_변환_실패에_대한_400_반환() throws Exception {
        // 정수로 변환해야 하는 경로 변수 user_id에 문자열 전달
        mockMvc.perform(get("/test/errors/inputs/text").param("page_size", "1").param("page", "1"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value("REQUEST_INVALID_FORMAT"));
    }

    // 등록되지 않은 주소: 404 ENDPOINT_NOT_FOUND 반환
    @Test
    @DisplayName("미존재 주소에 대한 404 공통 응답")
    void 미존재_주소에_대한_404_공통_응답() throws Exception {
        // 등록된 API나 정적 리소스가 없는 주소 요청
        mockMvc.perform(get("/test/errors/missing"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error.code").value("ENDPOINT_NOT_FOUND"));
    }

    // 허용되지 않은 HTTP 메서드: 405와 Allow 헤더 반환
    @Test
    @DisplayName("지원하지 않는 메서드의 405와 Allow 헤더 반환")
    void 지원하지_않는_메서드의_405와_Allow_헤더_반환() throws Exception {
        // POST만 허용하는 주소에 GET으로 요청
        mockMvc.perform(get("/test/errors/body"))
                .andExpect(status().isMethodNotAllowed())
                // Allow 헤더에 실제로 허용하는 메서드 POST 포함 확인
                .andExpect(header().string(HttpHeaders.ALLOW, containsString("POST")))
                .andExpect(jsonPath("$.error.code").value("REQUEST_METHOD_NOT_ALLOWED"));
    }

    // 지원하지 않는 요청 Content-Type: 415와 지원 형식 헤더 반환
    @Test
    @DisplayName("지원하지 않는 요청 형식의 415와 지원 형식 헤더 반환")
    void 지원하지_않는_요청_형식의_415와_지원_형식_헤더_반환() throws Exception {
        // JSON만 받는 주소에 Content-Type: text/plain으로 본문 전송
        mockMvc.perform(post("/test/errors/body").contentType(MediaType.TEXT_PLAIN).content("이름"))
                .andExpect(status().isUnsupportedMediaType())
                // 응답의 Accept 헤더에 서버가 받는 요청 형식인 JSON 포함 확인
                .andExpect(header().string(HttpHeaders.ACCEPT, containsString(MediaType.APPLICATION_JSON_VALUE)))
                .andExpect(jsonPath("$.error.code").value("REQUEST_MEDIA_TYPE_NOT_SUPPORTED"));
    }

    // Accept로 지정한 응답 형식 미지원: 406, 지원 형식 헤더, 빈 본문
    @Test
    @DisplayName("허용할 수 없는 응답 형식의 406과 헤더 반환 및 본문 제외")
    void 허용할_수_없는_응답_형식의_406과_헤더_반환_및_본문_제외() throws Exception {
        // 정상 JSON 본문을 보내되 Accept: application/xml로 XML 응답 요청
        mockMvc.perform(post("/test/errors/body")
                        .contentType(MediaType.APPLICATION_JSON)
                        .accept(MediaType.APPLICATION_XML)
                        .content("""
                                {"name":"문채이","employeeNumber":"HQ001"}
                                """))
                .andExpect(status().isNotAcceptable())
                // 제공 가능한 응답 형식은 헤더로 안내하고 응답 본문은 비워두는지 확인
                .andExpect(header().string(HttpHeaders.ACCEPT, containsString(MediaType.APPLICATION_JSON_VALUE)))
                .andExpect(content().string(""));
    }

    // 서버 반환값 검증 실패: 500과 고정 안내 반환, 검증 메시지 미노출
    @Test
    @DisplayName("반환값 검증 실패의 500과 내부 메시지 미노출")
    void 반환값_검증_실패의_500과_내부_메시지_미노출() throws Exception {
        // @NotNull 조건을 어긴 반환값이 HTTP 500으로 처리되는지 확인
        mockMvc.perform(get("/test/errors/invalid-result"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.error.code").value("INTERNAL_SERVER_ERROR"))
                .andExpect(jsonPath("$.error.message").value("서버 오류가 발생했습니다."))
                // 반환값 검증 메시지의 클라이언트 노출 방지 확인
                .andExpect(content().string(not(containsString("서버 내부 응답 제약"))));
    }

    // 예상하지 못한 예외: 500과 고정 안내 반환, 내부 메시지 미노출
    @Test
    @DisplayName("예상하지 못한 예외의 500과 내부 메시지 미노출")
    void 예상하지_못한_예외의_500과_내부_메시지_미노출() throws Exception {
        // 내부 메시지가 담긴 IllegalStateException 발생 경로 호출
        mockMvc.perform(get("/test/errors/unexpected"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.error.code").value("INTERNAL_SERVER_ERROR"))
                .andExpect(jsonPath("$.error.message").value("서버 오류가 발생했습니다."))
                .andExpect(content().string(not(containsString("서버 내부 상태 정보"))));
    }

    // 필수 헤더 누락을 내부 오류가 아닌 요청 형식 오류로 응답하는지 확인
    @Test
    @DisplayName("필수 요청 헤더 누락의 400 공통 응답")
    void 필수_요청_헤더_누락의_400_공통_응답() throws Exception {
        mockMvc.perform(get("/test/errors/headers"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value("REQUEST_INVALID_FORMAT"));
    }

    // MVC에서 발생한 권한 부족을 일반 예외 500 대신 Security의 403으로 처리하는지 확인
    @Test
    @DisplayName("MVC 권한 예외의 403 처리와 내부 메시지 미노출")
    void MVC_권한_예외의_403_처리와_내부_메시지_미노출() throws Exception {
        mockMvc.perform(get("/test/errors/access-denied"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error.code").value("AUTH_ACCESS_DENIED"))
                .andExpect(content().string(not(containsString("내부 권한 정보"))));
    }

    // MVC에서 발생한 인증 예외를 Security로 전달해 401과 Bearer 안내를 유지하는지 확인
    @Test
    @DisplayName("MVC 인증 예외의 401 처리와 Bearer 헤더 유지")
    void MVC_인증_예외의_401_처리와_Bearer_헤더_유지() throws Exception {
        mockMvc.perform(get("/test/errors/authentication"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"))
                .andExpect(jsonPath("$.error.code").value("AUTH_ACCESS_TOKEN_INVALID"))
                .andExpect(content().string(not(containsString("내부 인증 정보"))));
    }

    // 조회 조건의 숫자 변환 실패(형식 오류)와 변환 후 범위 위반(검증 오류) 구분
    @Test
    @DisplayName("조회 조건의 숫자 형식 오류와 범위 오류 구분")
    void 조회_조건의_숫자_형식_오류와_범위_오류_구분() throws Exception {
        mockMvc.perform(get("/test/errors/query").param("page", "abc"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value("REQUEST_INVALID_FORMAT"));
        mockMvc.perform(get("/test/errors/query").param("page", "0"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value("VALIDATION_ERROR"))
                .andExpect(jsonPath("$.error.details.page").exists());
    }

    // === 2. 예외 재현용 Controller ===

    // @TestComponent: 테스트에서만 등록하는 Controller
    @TestComponent
    @RestController
    @RequestMapping("/test/errors")
    static class TestController {

        // 모델 속성의 타입 변환 실패와 입력 검증 재현: GET /test/errors/query
        @GetMapping("/query")
        public CommonResponse<Void> query(@Valid @ModelAttribute TestQuery request) {
            return CommonResponse.noData();
        }

        // 서비스에서 예상한 오류 발생 (기본 message, details는 null)
        @GetMapping("/business")
        public CommonResponse<Void> business() {
            throw new BusinessException(ErrorCode.ENDPOINT_NOT_FOUND);
        }

        // 서비스에서 예상한 오류 발생 (message와 details 지정)
        @GetMapping("/business-details")
        public CommonResponse<Void> businessDetails() {
            throw new BusinessException(ErrorCode.ENDPOINT_NOT_FOUND,
                    "선택한 사용자를 찾을 수 없습니다.", Map.of("userId", 1));
        }

        // 인증 관련 BusinessException의 상태와 인증 헤더 재현
        @GetMapping("/business-auth/{errorCode}")
        public CommonResponse<Void> businessAuth(@PathVariable ErrorCode errorCode) {
            throw new BusinessException(errorCode);
        }

        // JSON 요청 본문 검증, 요청과 응답 미디어 타입을 JSON으로 제한
        @PostMapping(path = "/body", consumes = MediaType.APPLICATION_JSON_VALUE,
                produces = MediaType.APPLICATION_JSON_VALUE)
        public CommonResponse<Void> body(@Valid @RequestBody TestRequest request) {
            return CommonResponse.noData();
        }

        // 경로 변수와 쿼리 파라미터 검증 (명시한 요청 이름과 Java 매개변수명 사용)
        @GetMapping("/inputs/{user_id}")
        public CommonResponse<Void> inputs(
                @PathVariable("user_id") @Min(value = 1, message = "사용자 번호는 1 이상이어야 합니다.") int userId,
                @RequestParam(name = "page_size") @Min(value = 1, message = "페이지 크기는 1 이상이어야 합니다.") int pageSize,
                @RequestParam @Min(value = 1, message = "페이지는 1 이상이어야 합니다.") int page) {
            return CommonResponse.noData();
        }

        // 요청 본문 DTO와 쿼리 파라미터의 동시 검증
        @PostMapping("/combined")
        public CommonResponse<Void> combined(
                @Valid @RequestBody TestRequest request,
                @RequestParam("page_size") @Min(value = 1, message = "페이지 크기는 1 이상이어야 합니다.") int pageSize) {
            return CommonResponse.noData();
        }

        // 반환값에 선언한 @NotNull 검증 조건 위반 재현
        @GetMapping("/invalid-result")
        @NotNull(message = "서버 내부 응답 제약")
        public String invalidResult() {
            return null;
        }

        // 서버 내부 메시지를 담은 일반 예외 발생
        @GetMapping("/unexpected")
        public CommonResponse<Void> unexpected() {
            throw new IllegalStateException("서버 내부 상태 정보");
        }

        // 필수 헤더의 존재 여부 확인: GET /test/errors/headers
        @GetMapping("/headers")
        public CommonResponse<Void> headers(@RequestHeader("X-Test") String testHeader) {
            return CommonResponse.noData();
        }

        // MVC 권한 예외 전달 재현: GET /test/errors/access-denied
        @GetMapping("/access-denied")
        public CommonResponse<Void> accessDenied() {
            throw new AccessDeniedException("내부 권한 정보");
        }

        // MVC 인증 예외 전달 재현: GET /test/errors/authentication
        @GetMapping("/authentication")
        public CommonResponse<Void> authentication() {
            throw new AuthenticationCredentialsNotFoundException("내부 인증 정보");
        }
    }

    // === 3. 요청 본문 검증용 DTO ===

    // 숫자 조회 조건의 형식 변환과 최솟값 검증용 입력
    record TestQuery(@Min(value = 1, message = "페이지 번호는 1 이상이어야 합니다.") Integer page) {
    }

    // name과 employeeNumber 각각의 @NotBlank 오류를 재현하기 위한 요청 데이터
    record TestRequest(
            @NotBlank(message = "이름을 입력해 주세요.") String name,
            @NotBlank(message = "사번을 입력해 주세요.") String employeeNumber
    ) {
    }
}

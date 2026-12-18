package com.skuad.user.user.client;

import com.skuad.user.auth.service.ServiceTokenService;
import com.skuad.user.global.exception.BusinessException;
import com.skuad.user.global.exception.ErrorCode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.test.web.client.ResponseActions;
import org.springframework.test.web.client.ResponseCreator;
import org.springframework.web.client.RestClient;

import java.net.SocketTimeoutException;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withException;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;

// Inventory 소속 확인 응답의 정상, 잘못된 소속(400)과 확인 실패(503) 분류 검증
class InventoryTenancyClientTest {

    // 소속 확인 경로의 기본 주소
    private static final String BASE_URL = "http://inventory.test";

    // Inventory 응답 대역: 요청 헤더와 경로 확인 및 응답 지정
    private MockRestServiceServer server;

    // 소속 확인 클라이언트: 검증 대상
    private InventoryTenancyClient client;

    // 흉내 서버에 연결한 RestClient와 고정 서비스 토큰으로 클라이언트 구성
    @BeforeEach
    void setUp() {
        RestClient.Builder builder = RestClient.builder().baseUrl(BASE_URL);
        server = MockRestServiceServer.bindTo(builder).build();
        ServiceTokenService serviceTokenService = mock(ServiceTokenService.class);
        Jwt token = Jwt.withTokenValue("service-token").header("alg", "RS256").subject("user-auth").build();
        when(serviceTokenService.issueForInventory()).thenReturn(token);
        client = new InventoryTenancyClient(builder.build(), serviceTokenService);
    }

    // 활성 지점은 서비스 토큰을 Bearer로 보내고 Inventory가 반환한 정규 코드 사용
    @Test
    @DisplayName("활성 지점의 Bearer 호출과 정규 코드 반환")
    void 활성_지점의_Bearer_호출과_정규_코드_반환() {
        expectGet("wh-br-001")
                .andExpect(header(HttpHeaders.AUTHORIZATION, "Bearer service-token"))
                .andRespond(json(HttpStatus.OK, success("WH-BR-001", "BRANCH", "true")));

        assertThat(client.verifyActiveBranch("wh-br-001")).isEqualTo("WH-BR-001");
        server.verify();
    }

    // 계약에 맞는 소속 없음, 본사 유형, 비활성 지점은 잘못된 소속
    @ParameterizedTest(name = "{0}")
    @MethodSource("invalidTenancies")
    @DisplayName("소속 없음과 본사 및 비활성 응답의 잘못된 소속")
    void 소속_없음과_본사_및_비활성_응답의_잘못된_소속(String name, HttpStatus status, String body) {
        expectGet("WH-BR-999").andRespond(json(status, body));

        assertError("WH-BR-999", ErrorCode.USER_TENANCY_INVALID);
    }

    // 계약에 없는 404, 장애 상태, 응답 구조와 필수값 이상은 확인 실패
    @ParameterizedTest(name = "{0}")
    @MethodSource("unavailableResponses")
    @DisplayName("계약 외 오류와 응답 이상의 소속 확인 실패")
    void 계약_외_오류와_응답_이상의_소속_확인_실패(String name, HttpStatus status, String body) {
        expectGet("WH-BR-001").andRespond(json(status, body));

        assertError("WH-BR-001", ErrorCode.USER_TENANCY_SERVICE_UNAVAILABLE);
    }

    // 응답 시간 초과 등 응답을 받지 못한 경우도 확인 실패
    @Test
    @DisplayName("응답 시간 초과의 소속 확인 실패")
    void 응답_시간_초과의_소속_확인_실패() {
        expectGet("WH-BR-001").andRespond(withException(new SocketTimeoutException("read timed out")));

        assertError("WH-BR-001", ErrorCode.USER_TENANCY_SERVICE_UNAVAILABLE);
    }

    // 잘못된 소속으로 판단하는 정상 계약 응답
    static Stream<Arguments> invalidTenancies() {
        return Stream.of(
                Arguments.of("404 TENANCY_NOT_FOUND", HttpStatus.NOT_FOUND, failure("TENANCY_NOT_FOUND")),
                Arguments.of("본사 유형", HttpStatus.OK, success("HQ", "HQ", "true")),
                Arguments.of("비활성 지점", HttpStatus.OK, success("WH-BR-001", "BRANCH", "false"))
        );
    }

    // 확인 실패로 판단하는 계약 외 오류와 응답 이상
    static Stream<Arguments> unavailableResponses() {
        return Stream.of(
                Arguments.of("다른 코드의 404", HttpStatus.NOT_FOUND, failure("ENDPOINT_NOT_FOUND")),
                Arguments.of("오류 본문 없는 404", HttpStatus.NOT_FOUND, "<html>not found</html>"),
                Arguments.of("500", HttpStatus.INTERNAL_SERVER_ERROR, failure("INTERNAL_SERVER_ERROR")),
                Arguments.of("401", HttpStatus.UNAUTHORIZED, failure("AUTH_SERVICE_TOKEN_INVALID")),
                Arguments.of("success false", HttpStatus.OK,
                        "{\"success\":false,\"data\":{\"code\":\"WH-BR-001\",\"type\":\"BRANCH\",\"active\":true},\"error\":null}"),
                Arguments.of("success 누락", HttpStatus.OK,
                        "{\"data\":{\"code\":\"WH-BR-001\",\"type\":\"BRANCH\",\"active\":true},\"error\":null}"),
                Arguments.of("data 누락", HttpStatus.OK, "{\"success\":true,\"data\":null,\"error\":null}"),
                Arguments.of("빈 코드", HttpStatus.OK, success(" ", "BRANCH", "true")),
                Arguments.of("21자 코드", HttpStatus.OK, success("WH-BR-" + "1".repeat(15), "BRANCH", "true")),
                Arguments.of("활성 여부 누락", HttpStatus.OK, success("WH-BR-001", "BRANCH", "null")),
                Arguments.of("유형 누락", HttpStatus.OK,
                        "{\"success\":true,\"data\":{\"code\":\"WH-BR-001\",\"active\":true},\"error\":null}"),
                Arguments.of("알 수 없는 유형", HttpStatus.OK, success("WH-BR-001", "STORE", "true")),
                Arguments.of("JSON 변환 실패", HttpStatus.OK, "{\"success\":true,\"data\":")
        );
    }

    // 소속 확인 GET 요청 기대값 등록
    private ResponseActions expectGet(String tenancyCode) {
        return server.expect(requestTo(BASE_URL + "/internal/inventory/tenancies/" + tenancyCode))
                .andExpect(method(HttpMethod.GET));
    }

    // 지정한 상태와 JSON 본문의 응답 생성
    private static ResponseCreator json(HttpStatus status, String body) {
        return withStatus(status).contentType(MediaType.APPLICATION_JSON).body(body);
    }

    // Inventory 성공 응답 본문 (active는 true, false, null 문자열 그대로 삽입)
    private static String success(String code, String type, String active) {
        return "{\"success\":true,\"data\":{\"code\":\"" + code + "\",\"type\":\"" + type
                + "\",\"name\":\"지점\",\"active\":" + active + "},\"error\":null}";
    }

    // Inventory 실패 응답 본문
    private static String failure(String code) {
        return "{\"success\":false,\"data\":null,\"error\":{\"code\":\"" + code
                + "\",\"message\":\"오류\",\"details\":null}}";
    }

    // 지정한 오류 코드의 업무 예외 발생 확인
    private void assertError(String tenancyCode, ErrorCode errorCode) {
        assertThatThrownBy(() -> client.verifyActiveBranch(tenancyCode))
                .isInstanceOfSatisfying(BusinessException.class, exception ->
                        assertThat(exception.getErrorCode()).isEqualTo(errorCode));
    }
}

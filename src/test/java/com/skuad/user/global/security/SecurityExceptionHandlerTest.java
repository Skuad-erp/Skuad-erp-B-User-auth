package com.skuad.user.global.security;

import com.fasterxml.jackson.annotation.JsonInclude;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;

// Security 핸들러의 401과 403 응답, 인증 헤더와 내부 메시지 미노출 검증
class SecurityExceptionHandlerTest {

    // JSON 변환 도구 (전역 null 제외 설정에서도 공통 오류 필드 유지 검증)
    private final JsonMapper objectMapper = JsonMapper.builder()
            .changeDefaultPropertyInclusion(inclusion ->
                    inclusion.withValueInclusion(JsonInclude.Include.NON_NULL))
            .build();
    // 보안 오류 핸들러: 인증 실패와 권한 부족 응답 검증 대상
    private final SecurityExceptionHandler handler = new SecurityExceptionHandler(objectMapper);

    // 인증 정보 없는 요청의 기본 Bearer 안내와 401 공통 응답 검증
    @Test
    @DisplayName("미인증 요청의 401 응답과 기본 Bearer 헤더")
    void 미인증_요청의_401_응답과_기본_Bearer_헤더() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        handler.commence(
                new MockHttpServletRequest(),
                response,
                new InsufficientAuthenticationException("내부 인증 정보")
        );

        assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE)).isEqualTo("Bearer");
        assertAuthenticationError(response);
    }

    // invalid_token 오류만 토큰 검증 실패를 나타내는 인증 헤더로 구분하는지 확인
    @Test
    @DisplayName("무효 토큰 오류의 401 응답과 invalid_token 헤더")
    void 무효_토큰_오류의_401_응답과_invalid_token_헤더() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        handler.commence(
                new MockHttpServletRequest(),
                response,
                new OAuth2AuthenticationException(new OAuth2Error("invalid_token"), "내부 토큰 정보")
        );

        assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE))
                .isEqualTo("Bearer error=\"invalid_token\"");
        assertAuthenticationError(response);
    }

    // 내부 인증 실패의 공통 JSON 형식과 토큰 오류 헤더 검증
    @Test
    @DisplayName("백엔드 서비스 토큰 인증 실패의 공통 401 응답")
    void 백엔드_서비스_토큰_인증_실패의_공통_401_응답() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        handler.commenceServiceToken(
                new MockHttpServletRequest(),
                response,
                new OAuth2AuthenticationException(new OAuth2Error("invalid_token"), "내부 토큰 정보")
        );

        assertThat(response.getStatus()).isEqualTo(401);
        assertJsonContentType(response);
        assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE)).isEqualTo("Bearer error=\"invalid_token\"");
        assertThat(objectMapper.readTree(response.getContentAsString()))
                .isEqualTo(objectMapper.readTree("""
                        {"success":false,"data":null,"error":{"code":"AUTH_SERVICE_TOKEN_INVALID",
                        "message":"서비스 인증 정보가 유효하지 않습니다.","details":null}}
                        """));
    }

    // 다른 OAuth2 오류를 invalid_token으로 잘못 표시하지 않는지 확인
    @Test
    @DisplayName("다른 OAuth2 오류의 기본 Bearer 헤더 유지")
    void 다른_OAuth2_오류의_기본_Bearer_헤더_유지() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        handler.commence(
                new MockHttpServletRequest(),
                response,
                new OAuth2AuthenticationException(new OAuth2Error("invalid_request"), "내부 요청 정보")
        );

        assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE)).isEqualTo("Bearer");
        assertAuthenticationError(response);
    }

    // 별도 권한 제한 API 없이 핸들러의 403 응답과 내부 정보 비노출 검증
    @Test
    @DisplayName("권한 부족의 403 공통 응답과 내부 메시지 미노출")
    void 권한_부족의_403_공통_응답과_내부_메시지_미노출() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        handler.handle(
                new MockHttpServletRequest(),
                response,
                new AccessDeniedException("내부 권한 정보")
        );

        assertThat(response.getStatus()).isEqualTo(403);
        assertJsonContentType(response);
        assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE)).isNull();
        assertThat(objectMapper.readTree(response.getContentAsString()))
                .isEqualTo(objectMapper.readTree("""
                        {"success":false,"data":null,"error":{"code":"AUTH_ACCESS_DENIED",
                        "message":"접근 권한이 없습니다.","details":null}}
                        """));
    }

    // PENDING 업무 거부는 일반 권한 부족과 구분된 403으로 안내
    @Test
    @DisplayName("PENDING 업무 거부의 비밀번호 변경 안내")
    void PENDING_업무_거부의_비밀번호_변경_안내() throws Exception {
        Jwt jwt = Jwt.withTokenValue("pending-token").header("alg", "RS256")
                .subject("BR002").claim("status", "PENDING").build();
        try {
            SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(jwt));
            MockHttpServletResponse response = new MockHttpServletResponse();
            handler.handle(new MockHttpServletRequest(), response, new AccessDeniedException("내부 상태 정보"));
            assertThat(response.getStatus()).isEqualTo(403);
            assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE)).isNull();
            assertThat(objectMapper.readTree(response.getContentAsString())
                    .path("error")
                    .path("code")
                    .asString()).isEqualTo("AUTH_PASSWORD_CHANGE_REQUIRED");
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    // 인증 실패 응답의 고정 메시지와 null 필드 검증
    private void assertAuthenticationError(MockHttpServletResponse response) throws Exception {
        assertThat(response.getStatus()).isEqualTo(401);
        assertJsonContentType(response);
        assertThat(objectMapper.readTree(response.getContentAsString()))
                .isEqualTo(objectMapper.readTree("""
                        {"success":false,"data":null,"error":{"code":"AUTH_ACCESS_TOKEN_INVALID",
                        "message":"인증이 필요합니다. 다시 로그인해 주세요.","details":null}}
                        """));
    }

    // 한글 안내를 포함하는 JSON 응답의 미디어 타입과 UTF-8 검증
    private void assertJsonContentType(MockHttpServletResponse response) {
        assertThat(response.getCharacterEncoding()).isEqualTo("UTF-8");
        assertThat(response.getContentType()).startsWith("application/json");
    }
}

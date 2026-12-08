package com.skuad.user.global.config;

import com.skuad.user.global.response.CommonResponse;
import com.skuad.user.support.JwtTestInitializer;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestComponent;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.URI;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.nullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// 헬스 체크와 Swagger 및 JWKS의 미인증 접근 허용, 무상태 처리와 내장 서버의 오류 디스패치 검증
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureMockMvc
@Import(SecurityConfigTest.TestController.class)
@ContextConfiguration(initializers = JwtTestInitializer.class)
class SecurityConfigTest {

    // HTTP 테스트 도구: 요청과 응답 검증에 사용
    @Autowired
    private MockMvc mockMvc;

    // 테스트 서버 포트 (실제 HTTP 요청으로 내부 오류 전달 검증)
    @Value("${local.server.port}")
    private int port;

    // 정상 DB 연결 상태에서 인증 없는 Actuator의 기본 응답 확인
    @Test
    @DisplayName("헬스 체크의 미인증 200 응답과 UP 상태")
    void 헬스_체크의_미인증_200_응답과_UP_상태() throws Exception {
        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"))
                .andExpect(jsonPath("$.success").doesNotExist());
    }

    // Swagger 문서와 화면의 미인증 접근 허용 확인
    @Test
    @DisplayName("Swagger 문서와 화면의 미인증 접근 허용")
    void Swagger_문서와_화면의_미인증_접근_허용() throws Exception {
        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.openapi").exists());

        mockMvc.perform(get("/swagger-ui/index.html"))
                .andExpect(status().isOk());

        mockMvc.perform(get("/swagger-ui.html"))
                .andExpect(status().is3xxRedirection())
                .andExpect(header().string(HttpHeaders.LOCATION, containsString("swagger-ui")));
    }

    // 존재하지 않는 보호 경로도 MVC에 도달하기 전에 인증 실패로 거부하는지 확인
    @Test
    @DisplayName("미인증 보호 경로의 401 공통 응답과 Bearer 헤더")
    void 미인증_보호_경로의_401_공통_응답과_Bearer_헤더() throws Exception {
        mockMvc.perform(get("/api/protected"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"))
                .andExpect(header().doesNotExist(HttpHeaders.LOCATION))
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.data").value(nullValue()))
                .andExpect(jsonPath("$.error.code").value("AUTH_ACCESS_TOKEN_INVALID"));
    }

    // 오류 경로를 직접 호출하는 일반 REQUEST는 공개하지 않는지 확인
    @Test
    @DisplayName("error 직접 접근의 미인증 401 응답")
    void error_직접_접근의_미인증_401_응답() throws Exception {
        mockMvc.perform(get("/error"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"));
    }

    // 공개하지 않은 운영 경로와 인증 API GET 요청의 미인증 차단 확인
    @Test
    @DisplayName("공개하지 않은 운영 경로와 인증 API GET 요청의 차단")
    void 공개하지_않은_운영_경로와_인증_API_GET_요청의_차단() throws Exception {
        for (String path : new String[]{"/actuator/info", "/actuator/health/db", "/api/auth/login", "/api/auth/refresh"}) {
            mockMvc.perform(get(path))
                    .andExpect(status().isUnauthorized());
        }
    }

    // Basic 헤더를 보내도 기본 Basic 인증이 활성화되지 않는지 확인
    @Test
    @DisplayName("기본 로그인과 Basic 인증 비활성화")
    void 기본_로그인과_Basic_인증_비활성화() throws Exception {
        mockMvc.perform(get("/login"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().doesNotExist(HttpHeaders.LOCATION));

        mockMvc.perform(get("/api/protected").header(HttpHeaders.AUTHORIZATION, "Basic dXNlcjpwYXNz"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"));

        mockMvc.perform(post("/logout"))
                .andExpect(status().isUnauthorized());
    }

    // CSRF 토큰 없는 POST의 통과와 HTTP 세션 미생성 확인
    @Test
    @WithMockUser
    @DisplayName("인증된 POST의 CSRF 비활성화와 세션 미생성")
    void 인증된_POST의_CSRF_비활성화와_세션_미생성() throws Exception {
        var result = mockMvc.perform(post("/test/security/write"))
                .andExpect(status().isOk())
                .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE))
                .andReturn();

        assertThat(result.getRequest().getSession(false)).isNull();
    }

    // MockMvc가 재현하지 않는 서블릿 컨테이너의 ERROR 전달을 실제 HTTP로 확인
    @Test
    @DisplayName("내부 오류 디스패치의 원래 500 상태 유지")
    void 내부_오류_디스패치의_원래_500_상태_유지() throws Exception {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create("http://localhost:" + port + "/swagger-ui/test-error"))
                .timeout(Duration.ofSeconds(5))
                .GET()
                .build();

        HttpResponse<String> response = HttpClient.newHttpClient()
                .send(request, HttpResponse.BodyHandlers.ofString());

        assertThat(response.statusCode()).isEqualTo(500);
        assertThat(response.headers().firstValue(HttpHeaders.WWW_AUTHENTICATE)).isEmpty();
        assertThat(JsonMapper.builder().build().readTree(response.body())
                .path("status")
                .asInt()).isEqualTo(500);
    }

    // 실제 오류 전달과 CSRF 검증을 위해 테스트에서만 등록하는 Controller
    @TestComponent
    @RestController
    static class TestController {

        // CSRF 토큰 없는 인증 요청의 정상 응답: POST /test/security/write
        @PostMapping("/test/security/write")
        public CommonResponse<Void> write() {
            return CommonResponse.noData();
        }

        // 공개 테스트 경로에서 서버 내부 오류 전달 발생: GET /swagger-ui/test-error
        @GetMapping("/swagger-ui/test-error")
        public void error(HttpServletResponse response) throws IOException {
            response.sendError(500);
        }
    }
}

package com.skuad.user.auth.controller;

import com.skuad.user.auth.cookie.RefreshTokenCookie;
import com.skuad.user.auth.dto.AuthResponse;
import com.skuad.user.auth.dto.LoginRequest;
import com.skuad.user.auth.dto.PasswordChangeRequest;
import com.skuad.user.auth.dto.RefreshRequest;
import com.skuad.user.auth.service.AuthService;
import com.skuad.user.global.config.SecurityConfig;
import com.skuad.user.global.exception.BusinessException;
import com.skuad.user.global.exception.ErrorCode;
import com.skuad.user.global.exception.GlobalExceptionHandler;
import com.skuad.user.global.security.SecurityExceptionHandler;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// 웹 인증 API의 X-Client 검사, Refresh 쿠키 발급과 교체 및 삭제, 실패 시 쿠키 미변경 검증
@WebMvcTest(WebAuthController.class)
@Import({SecurityConfig.class, SecurityExceptionHandler.class, GlobalExceptionHandler.class,
        RefreshTokenCookie.class, WebAuthControllerTest.FixedClockConfig.class})
class WebAuthControllerTest {

    // 로그인 요청 본문
    private static final String LOGIN_BODY = """
            {"employeeNumber":"BR002","password":"Example123!"}
            """;

    // 비밀번호 변경 요청 본문
    private static final String PASSWORD_BODY = """
            {"currentPassword":"OldPass123!","newPassword":"NewPass456!","newPasswordConfirm":"NewPass456!"}
            """;

    // HTTP 테스트 도구: 실제 MVC 요청과 SecurityFilterChain 연결 검증
    @Autowired
    private MockMvc mockMvc;

    // 인증 서비스 대역: Controller의 요청과 응답 처리에 검증 범위 한정
    @MockitoBean
    private AuthService authService;

    // JWT 검증 대역: 보호 요청의 인증 사용자 구성과 공개 요청의 검증 생략 확인
    @MockitoBean
    private JwtDecoder jwtDecoder;

    // 보호 요청용 유효 Access 토큰 대역 (사번 BR002, sid 42)
    @BeforeEach
    void setUp() {
        Jwt jwt = Jwt.withTokenValue("access-token").header("alg", "RS256")
                .subject("BR002").claim("sid", 42L).claim("status", "ACTIVE").build();
        when(jwtDecoder.decode("access-token")).thenReturn(jwt);
    }

    // 로그인 결과의 Refresh 토큰은 본문에서 빼고 보안 속성을 갖춘 쿠키로만 발급
    @Test
    @DisplayName("웹 로그인의 본문 Refresh 토큰 제외와 쿠키 발급 및 캐시 방지")
    void 웹_로그인의_본문_Refresh_토큰_제외와_쿠키_발급_및_캐시_방지() throws Exception {
        when(authService.login(any())).thenReturn(response("test-refresh-token"));

        mockMvc.perform(post("/api/auth/web/login").header("X-Client", "web")
                        .contentType(MediaType.APPLICATION_JSON).content(LOGIN_BODY))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")))
                .andExpect(header().string(HttpHeaders.SET_COOKIE, allOf(
                        containsString("skuad_refresh_token=test-refresh-token"),
                        containsString("Max-Age=43200"),
                        containsString("Path=/api/auth/web"),
                        containsString("Secure"),
                        containsString("HttpOnly"),
                        containsString("SameSite=Strict"),
                        not(containsString("Domain"))
                )))
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.accessToken").value("test-access-token"))
                .andExpect(jsonPath("$.data.refreshTokenExpiresAt").value("2026-12-04T21:00:00Z"))
                .andExpect(jsonPath("$.data.refreshToken").doesNotExist())
                .andExpect(jsonPath("$.data.user.employeeNumber").value("BR002"));

        verify(authService).login(new LoginRequest("BR002", "Example123!"));
    }

    // 공개 로그인은 오래된 Access 헤더가 있어도 JWT 검증 없이 처리
    @Test
    @DisplayName("웹 로그인의 기존 Access 헤더 무시")
    void 웹_로그인의_기존_Access_헤더_무시() throws Exception {
        when(authService.login(any())).thenReturn(response("test-refresh-token"));

        mockMvc.perform(post("/api/auth/web/login").header("X-Client", "web")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer expired-token")
                        .contentType(MediaType.APPLICATION_JSON).content(LOGIN_BODY))
                .andExpect(status().isOk());

        verifyNoInteractions(jwtDecoder);
    }

    // 헤더 누락과 다른 값은 4개 API 모두 서비스 호출 전 400 (보호 API는 유효 토큰을 넣고 확인)
    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"app", "WEB", ""})
    @DisplayName("X-Client 누락과 다른 값의 400과 서비스 미호출")
    void X_Client_누락과_다른_값의_400과_서비스_미호출(String client) throws Exception {
        List<MockHttpServletRequestBuilder> requests = List.of(
                post("/api/auth/web/login").contentType(MediaType.APPLICATION_JSON).content(LOGIN_BODY),
                post("/api/auth/web/refresh").cookie(new Cookie(RefreshTokenCookie.NAME, "old-refresh")),
                post("/api/auth/web/logout").header(HttpHeaders.AUTHORIZATION, "Bearer access-token"),
                patch("/api/auth/web/password").header(HttpHeaders.AUTHORIZATION, "Bearer access-token")
                        .contentType(MediaType.APPLICATION_JSON).content(PASSWORD_BODY)
        );
        for (MockHttpServletRequestBuilder request : requests) {
            if (client != null) {
                request.header("X-Client", client);
            }
            mockMvc.perform(request)
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error.code").value("REQUEST_INVALID_FORMAT"))
                    .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE));
        }

        verifyNoInteractions(authService);
    }

    // 재발급은 본문과 Access 헤더를 무시하고 쿠키 값만 사용해 새 쿠키로 교체
    @Test
    @DisplayName("웹 재발급의 쿠키 사용과 쿠키 교체")
    void 웹_재발급의_쿠키_사용과_쿠키_교체() throws Exception {
        when(authService.refresh(any())).thenReturn(response("new-refresh-token"));

        mockMvc.perform(post("/api/auth/web/refresh").header("X-Client", "web")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer expired-token")
                        .cookie(new Cookie(RefreshTokenCookie.NAME, "old-refresh"))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"refreshToken\":\"body-token\"}"))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")))
                .andExpect(header().string(HttpHeaders.SET_COOKIE, allOf(
                        containsString("skuad_refresh_token=new-refresh-token"),
                        containsString("Max-Age=43200")
                )))
                .andExpect(jsonPath("$.data.refreshToken").doesNotExist());

        verify(authService).refresh(new RefreshRequest("old-refresh"));
        verifyNoInteractions(jwtDecoder);
    }

    // 쿠키 누락, 빈 쿠키, 본문으로만 보낸 토큰은 서비스 호출 없이 401이고 쿠키 미변경
    @Test
    @DisplayName("웹 재발급 쿠키 누락과 빈 값, 본문 토큰만 보낸 요청의 401")
    void 웹_재발급_쿠키_누락과_빈_값_본문_토큰만_보낸_요청의_401() throws Exception {
        List<MockHttpServletRequestBuilder> requests = List.of(
                post("/api/auth/web/refresh"),
                post("/api/auth/web/refresh").cookie(new Cookie(RefreshTokenCookie.NAME, "")),
                post("/api/auth/web/refresh")
                        .contentType(MediaType.APPLICATION_JSON).content("{\"refreshToken\":\"body-token\"}")
        );
        for (MockHttpServletRequestBuilder request : requests) {
            mockMvc.perform(request.header("X-Client", "web"))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"))
                    .andExpect(jsonPath("$.error.code").value("AUTH_REFRESH_TOKEN_INVALID"))
                    .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE));
        }

        verifyNoInteractions(authService);
    }

    // 동시 재발급으로 받은 새 쿠키를 지우지 않도록 401과 403에 Set-Cookie 미포함
    @ParameterizedTest
    @EnumSource(value = ErrorCode.class, names = {"AUTH_REFRESH_TOKEN_INVALID", "AUTH_ACCOUNT_SUSPENDED"})
    @DisplayName("웹 재발급 401과 403의 쿠키 미변경")
    void 웹_재발급_401과_403의_쿠키_미변경(ErrorCode error) throws Exception {
        when(authService.refresh(any())).thenThrow(new BusinessException(error));

        mockMvc.perform(post("/api/auth/web/refresh").header("X-Client", "web")
                        .cookie(new Cookie(RefreshTokenCookie.NAME, "old-refresh")))
                .andExpect(status().is(error.getStatus().value()))
                .andExpect(jsonPath("$.error.code").value(error.name()))
                .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE));
    }

    // 로그아웃은 현재 세션만 삭제하고 같은 경로의 쿠키를 Max-Age 0으로 삭제
    @Test
    @DisplayName("웹 로그아웃의 현재 세션 삭제와 쿠키 삭제")
    void 웹_로그아웃의_현재_세션_삭제와_쿠키_삭제() throws Exception {
        mockMvc.perform(post("/api/auth/web/logout").header("X-Client", "web")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer access-token"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data").value(nullValue()))
                .andExpect(header().string(HttpHeaders.SET_COOKIE, allOf(
                        containsString("skuad_refresh_token=;"),
                        containsString("Max-Age=0"),
                        containsString("Path=/api/auth/web")
                )));

        verify(authService).logout("BR002", 42L);
    }

    // 무효 세션의 로그아웃은 성공이 아니므로 401과 쿠키 미변경
    @Test
    @DisplayName("웹 로그아웃 무효 세션의 401과 쿠키 미변경")
    void 웹_로그아웃_무효_세션의_401과_쿠키_미변경() throws Exception {
        doThrow(new BusinessException(ErrorCode.AUTH_ACCESS_TOKEN_INVALID))
                .when(authService).logout("BR002", 42L);

        mockMvc.perform(post("/api/auth/web/logout").header("X-Client", "web")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer access-token"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"invalid_token\""))
                .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE));
    }

    // 비밀번호 변경 성공은 새 세션의 Refresh 토큰을 쿠키로 교체하고 본문에서 제외
    @Test
    @DisplayName("웹 비밀번호 변경 성공의 새 쿠키 발급")
    void 웹_비밀번호_변경_성공의_새_쿠키_발급() throws Exception {
        when(authService.changePassword(any(), anyLong(), any())).thenReturn(response("changed-refresh-token"));

        mockMvc.perform(patch("/api/auth/web/password").header("X-Client", "web")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer access-token")
                        .contentType(MediaType.APPLICATION_JSON).content(PASSWORD_BODY))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")))
                .andExpect(header().string(HttpHeaders.SET_COOKIE,
                        containsString("skuad_refresh_token=changed-refresh-token")))
                .andExpect(jsonPath("$.data.refreshToken").doesNotExist());

        verify(authService).changePassword(
                "BR002", 42L, new PasswordChangeRequest("OldPass123!", "NewPass456!", "NewPass456!")
        );
    }

    // 비밀번호 변경 실패(400, 401, 403)는 기존 쿠키를 유지하도록 Set-Cookie 미포함
    @ParameterizedTest
    @EnumSource(value = ErrorCode.class,
            names = {"AUTH_CURRENT_PASSWORD_MISMATCH", "AUTH_ACCESS_TOKEN_INVALID", "AUTH_ACCOUNT_SUSPENDED"})
    @DisplayName("웹 비밀번호 변경 실패의 쿠키 미변경")
    void 웹_비밀번호_변경_실패의_쿠키_미변경(ErrorCode error) throws Exception {
        when(authService.changePassword(any(), anyLong(), any())).thenThrow(new BusinessException(error));

        mockMvc.perform(patch("/api/auth/web/password").header("X-Client", "web")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer access-token")
                        .contentType(MediaType.APPLICATION_JSON).content(PASSWORD_BODY))
                .andExpect(status().is(error.getStatus().value()))
                .andExpect(jsonPath("$.error.code").value(error.name()))
                .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE));
    }

    // 지정한 Refresh 토큰을 담은 인증 결과 (세션 만료 21:00, 고정 시각 09:00 기준 43200초)
    private AuthResponse response(String refreshToken) {
        return new AuthResponse(
                "Bearer",
                "test-access-token",
                Instant.parse("2026-12-04T09:30:00Z"),
                refreshToken,
                Instant.parse("2026-12-04T21:00:00Z"),
                new AuthResponse.UserInfo(
                        "BR002",
                        "정민수",
                        UserRole.BRANCH_STAFF,
                        "BRANCH",
                        "WH-BR-001",
                        UserStatus.ACTIVE,
                        false
                )
        );
    }

    // 고정 시각: 쿠키 Max-Age 계산 기준
    @TestConfiguration
    static class FixedClockConfig {

        // 2026-12-04T09:00:00Z 고정 Clock
        @Bean
        Clock clock() {
            return Clock.fixed(Instant.parse("2026-12-04T09:00:00Z"), ZoneOffset.UTC);
        }
    }
}

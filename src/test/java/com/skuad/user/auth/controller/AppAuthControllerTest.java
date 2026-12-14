package com.skuad.user.auth.controller;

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
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.nullValue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.doThrow;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// 앱 인증 API의 요청 검증, 공개 접근과 공통 인증 응답 검증
@WebMvcTest(AppAuthController.class)
@Import({SecurityConfig.class, SecurityExceptionHandler.class, GlobalExceptionHandler.class})
class AppAuthControllerTest {

    // HTTP 테스트 도구: 실제 MVC 요청과 SecurityFilterChain 연결 검증
    @Autowired
    private MockMvc mockMvc;

    // 인증 서비스 대역: Controller의 요청과 응답 처리에 검증 범위 한정
    @MockitoBean
    private AuthService authService;

    // JWT 검증 대역: 공개 로그인 요청에서 호출되지 않는지 확인
    @MockitoBean
    private JwtDecoder jwtDecoder;

    // 로그인 요청은 Access 토큰 없이 처리하고 인증 결과의 필드 및 캐시 방지 유지
    @Test
    @DisplayName("미인증 로그인과 인증 결과 및 캐시 방지")
    void 미인증_로그인과_인증_결과_및_캐시_방지() throws Exception {
        when(authService.login(any())).thenReturn(response());

        mockMvc.perform(post("/api/auth/app/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"employeeNumber":" BR002 ","password":"Example123!"}
                                """))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")))
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.error").value(nullValue()))
                .andExpect(jsonPath("$.data.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.data.accessToken").value("test-access-token"))
                .andExpect(jsonPath("$.data.accessTokenExpiresAt").value("2026-12-04T09:30:00Z"))
                .andExpect(jsonPath("$.data.refreshToken").value("test-refresh-token"))
                .andExpect(jsonPath("$.data.refreshTokenExpiresAt").value("2026-12-04T21:00:00Z"))
                .andExpect(jsonPath("$.data.user.employeeNumber").value("BR002"))
                .andExpect(jsonPath("$.data.user.name").value("정민수"))
                .andExpect(jsonPath("$.data.user.role").value("BRANCH_STAFF"))
                .andExpect(jsonPath("$.data.user.tenancyType").value("BRANCH"))
                .andExpect(jsonPath("$.data.user.tenancyCode").value("WH-BR-001"))
                .andExpect(jsonPath("$.data.user.status").value("ACTIVE"))
                .andExpect(jsonPath("$.data.user.passwordChangeRequired").value(false))
                .andExpect(jsonPath("$.data.user.passwordHash").doesNotExist())
                .andExpect(jsonPath("$.data.tokenHash").doesNotExist());

        verify(authService).login(new LoginRequest("BR002", "Example123!"));
        verifyNoInteractions(jwtDecoder);
    }

    // 오래되거나 형식이 잘못된 헤더도 로그인 요청에서 JWT 검증 시도 없이 무시
    @ParameterizedTest
    @ValueSource(strings = {"Bearer expired-token", "Bearer invalid", "Bearer"})
    @DisplayName("로그인의 기존 Access 헤더 무시")
    void 로그인의_기존_Access_헤더_무시(String authorization) throws Exception {
        when(authService.login(any())).thenReturn(response());

        mockMvc.perform(post("/api/auth/app/login")
                        .header(HttpHeaders.AUTHORIZATION, authorization)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"employeeNumber":"BR002","password":"Example123!"}
                                """))
                .andExpect(status().isOk());

        verifyNoInteractions(jwtDecoder);
    }

    // 서로 다른 필드의 오류를 각각 반환하고 비밀번호의 바이트 메시지 유지
    @Test
    @DisplayName("로그인 필드별 오류와 72바이트 안내")
    void 로그인_필드별_오류와_72바이트_안내() throws Exception {
        String password = "가".repeat(24) + "a";
        mockMvc.perform(post("/api/auth/app/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"employeeNumber\":\" \",\"password\":\"" + password + "\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value("VALIDATION_ERROR"))
                .andExpect(jsonPath("$.error.details.employeeNumber").value("사번을 입력해 주세요."))
                .andExpect(jsonPath("$.error.details.password").value("비밀번호는 UTF-8 기준 72바이트 이하여야 합니다."));

        verifyNoInteractions(authService);
    }

    // 사번 33자 입력의 필드별 길이 오류 반환과 인증 서비스 미호출 확인
    @Test
    @DisplayName("로그인 사번 32자 초과의 요청 거부")
    void 로그인_사번_32자_초과의_요청_거부() throws Exception {
        String employeeNumber = "A".repeat(33);
        mockMvc.perform(post("/api/auth/app/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"employeeNumber\":\"" + employeeNumber + "\",\"password\":\"Example123!\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.data").value(nullValue()))
                .andExpect(jsonPath("$.error.code").value("VALIDATION_ERROR"))
                .andExpect(jsonPath("$.error.details.employeeNumber").value("사번은 32자 이하여야 합니다."));

        verifyNoInteractions(authService);
    }

    // 잘못된 자격은 공통 401과 Bearer 안내를 반환하고 토큰 오류로 바꾸지 않음
    @Test
    @DisplayName("로그인 실패의 공통 401과 인증 헤더")
    void 로그인_실패의_공통_401과_인증_헤더() throws Exception {
        when(authService.login(any())).thenThrow(new BusinessException(ErrorCode.AUTH_LOGIN_FAILED));

        mockMvc.perform(post("/api/auth/app/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"employeeNumber\":\"UNKNOWN\",\"password\":\"wrong\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"))
                .andExpect(jsonPath("$.data").value(nullValue()))
                .andExpect(jsonPath("$.error.code").value("AUTH_LOGIN_FAILED"))
                .andExpect(jsonPath("$.error.message").value("사번 또는 비밀번호가 일치하지 않습니다."));
    }

    // 확인된 정지 계정은 일반 권한 부족과 구분되는 오류 반환
    @Test
    @DisplayName("정지 계정의 공통 403과 안내")
    void 정지_계정의_공통_403과_안내() throws Exception {
        when(authService.login(any())).thenThrow(new BusinessException(ErrorCode.AUTH_ACCOUNT_SUSPENDED));

        mockMvc.perform(post("/api/auth/app/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"employeeNumber\":\"BR002\",\"password\":\"Example123!\"}"))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist(HttpHeaders.WWW_AUTHENTICATE))
                .andExpect(jsonPath("$.error.code").value("AUTH_ACCOUNT_SUSPENDED"))
                .andExpect(jsonPath("$.error.message").value("비활성 계정입니다. 관리자에게 문의해 주세요."));
    }

    // 재발급은 기존 Access 헤더를 무시하고 새 토큰과 캐시 방지 헤더 반환
    @Test
    @DisplayName("재발급 공개 접근과 기존 Access 헤더 무시")
    void 재발급_공개_접근과_기존_Access_헤더_무시() throws Exception {
        when(authService.refresh(any())).thenReturn(response());
        mockMvc.perform(post("/api/auth/app/refresh")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer expired-token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"test-refresh-token\"}"))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")))
                .andExpect(jsonPath("$.data.refreshToken").value("test-refresh-token"));
        verify(authService).refresh(new RefreshRequest("test-refresh-token"));
        verifyNoInteractions(jwtDecoder);
    }

    // 원문 누락과 null 및 공백 입력은 필드별 검증 오류로 거부
    @ParameterizedTest
    @ValueSource(strings = {"{}", "{\"refreshToken\":null}", "{\"refreshToken\":\" \"}"})
    @DisplayName("재발급 토큰 필수값 검증")
    void 재발급_토큰_필수값_검증(String body) throws Exception {
        mockMvc.perform(post("/api/auth/app/refresh")
                        .contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value("VALIDATION_ERROR"))
                .andExpect(jsonPath("$.error.details.refreshToken").value("Refresh 토큰을 입력해 주세요."));
        verifyNoInteractions(authService);
    }

    // 무효 토큰의 401과 정지 계정의 403을 공통 JSON 형식으로 구분
    @ParameterizedTest
    @EnumSource(value = ErrorCode.class,
            names = {"AUTH_REFRESH_TOKEN_INVALID", "AUTH_ACCOUNT_SUSPENDED"})
    @DisplayName("재발급 무효 토큰과 정지 계정 오류")
    void 재발급_무효_토큰과_정지_계정_오류(ErrorCode error) throws Exception {
        when(authService.refresh(any())).thenThrow(new BusinessException(error));
        var result = mockMvc.perform(post("/api/auth/app/refresh")
                        .contentType(MediaType.APPLICATION_JSON).content("{\"refreshToken\":\"invalid\"}"))
                .andExpect(status().is(error.getStatus().value()))
                .andExpect(jsonPath("$.error.code").value(error.name()))
                .andExpect(jsonPath("$.error.message").value(error.getMessage()));
        if (error == ErrorCode.AUTH_REFRESH_TOKEN_INVALID) {
            result.andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"));
        } else {
            result.andExpect(header().doesNotExist(HttpHeaders.WWW_AUTHENTICATE));
        }
    }

    // 인증된 토큰의 사번과 sid만 전달하고 본문 없는 성공 응답 반환
    @Test
    @DisplayName("PENDING의 현재 세션 로그아웃")
    void PENDING의_현재_세션_로그아웃() throws Exception {
        Jwt jwt = Jwt.withTokenValue("pending-token").header("alg", "RS256")
                .subject("BR002").claim("sid", 42L).claim("status", "PENDING").build();
        when(jwtDecoder.decode("pending-token")).thenReturn(jwt);
        mockMvc.perform(post("/api/auth/app/logout").header(HttpHeaders.AUTHORIZATION, "Bearer pending-token"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data").value(nullValue()));
        verify(authService).logout("BR002", 42L);
    }

    // 로그아웃의 무효 세션은 성공으로 바꾸지 않고 401 반환
    @Test
    @DisplayName("로그아웃 무효 세션의 공통 401")
    void 로그아웃_무효_세션의_공통_401() throws Exception {
        Jwt jwt = Jwt.withTokenValue("access-token").header("alg", "RS256")
                .subject("BR002").claim("sid", 42L).build();
        when(jwtDecoder.decode("access-token")).thenReturn(jwt);
        doThrow(new BusinessException(ErrorCode.AUTH_ACCESS_TOKEN_INVALID))
                .when(authService).logout("BR002", 42L);
        mockMvc.perform(post("/api/auth/app/logout").header(HttpHeaders.AUTHORIZATION, "Bearer access-token"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"invalid_token\""))
                .andExpect(jsonPath("$.error.code").value("AUTH_ACCESS_TOKEN_INVALID"));
    }

    // 토큰 없는 요청과 만료된 Access 토큰은 서비스에 전달하지 않음
    @Test
    @DisplayName("로그아웃 미인증 및 만료 토큰 거부")
    void 로그아웃_미인증_및_만료_토큰_거부() throws Exception {
        mockMvc.perform(post("/api/auth/app/logout")).andExpect(status().isUnauthorized());
        when(jwtDecoder.decode("expired-token")).thenThrow(new BadJwtException("테스트 만료"));
        mockMvc.perform(post("/api/auth/app/logout").header(HttpHeaders.AUTHORIZATION, "Bearer expired-token"))
                .andExpect(status().isUnauthorized());
        verifyNoInteractions(authService);
    }

    // 강제 변경과 자율 변경 모두 인증된 사번과 sid 사용, 새 인증 결과 및 캐시 방지 반환
    @ParameterizedTest
    @EnumSource(value = UserStatus.class, names = {"ACTIVE", "PENDING"})
    @DisplayName("비밀번호 변경의 인증 사용자 전달과 새 토큰 응답")
    void 비밀번호_변경의_인증_사용자_전달과_새_토큰_응답(UserStatus accountStatus) throws Exception {
        Jwt jwt = Jwt.withTokenValue("change-token").header("alg", "RS256")
                .subject("BR002").claim("sid", 42L).claim("status", accountStatus.name()).build();
        when(jwtDecoder.decode("change-token")).thenReturn(jwt);
        when(authService.changePassword(any(), anyLong(), any())).thenReturn(response());
        mockMvc.perform(patch("/api/auth/app/password")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer change-token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"currentPassword":"old","newPassword":"NewPass456!",
                                "newPasswordConfirm":"NewPass456!"}
                                """))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")))
                .andExpect(jsonPath("$.data.accessToken").value("test-access-token"))
                .andExpect(jsonPath("$.data.user.status").value("ACTIVE"))
                .andExpect(jsonPath("$.data.user.passwordChangeRequired").value(false));
        verify(authService).changePassword(
                "BR002", 42L, new PasswordChangeRequest("old", "NewPass456!", "NewPass456!")
        );
    }

    // 필드별 정책 오류를 해당 입력 이름의 details로 반환하고 서비스 호출 생략
    @ParameterizedTest
    @CsvSource({
            "currentPassword, 0, 비밀번호를 입력해 주세요.",
            "currentPassword, 65, 비밀번호는 64자 이하여야 합니다.",
            "currentPassword, 25, 비밀번호는 UTF-8 기준 72바이트 이하여야 합니다.",
            "newPassword, 3, 비밀번호는 8자 이상이어야 합니다.",
            "newPassword, 25, 비밀번호는 UTF-8 기준 72바이트 이하여야 합니다.",
            "newPassword, 8, 비밀번호는 영문과 숫자를 각각 1자 이상 포함해야 합니다.",
            "newPasswordConfirm, 0, 새 비밀번호 확인을 입력해 주세요."
    })
    @DisplayName("비밀번호 변경의 필드별 입력 오류")
    void 비밀번호_변경의_필드별_입력_오류(String field, int size, String message) throws Exception {
        String value = (size == 25 ? "가" : "a").repeat(size);
        String current = field.equals("currentPassword") ? value : "OldPass123!";
        String next = field.equals("newPassword") ? value : "NewPass456!";
        String confirm = field.equals("newPasswordConfirm") ? value : next;
        Jwt jwt = Jwt.withTokenValue("change-token").header("alg", "RS256")
                .subject("BR002").claim("sid", 42L).claim("status", "PENDING").build();
        when(jwtDecoder.decode("change-token")).thenReturn(jwt);
        mockMvc.perform(patch("/api/auth/app/password")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer change-token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"currentPassword":"%s","newPassword":"%s","newPasswordConfirm":"%s"}
                                """.formatted(current, next, confirm)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value("VALIDATION_ERROR"))
                .andExpect(jsonPath("$.error.details." + field).value(message));
        verifyNoInteractions(authService);
    }

    // Service의 비밀번호 변경 오류와 무효 세션을 공통 JSON 및 올바른 상태로 전달
    @ParameterizedTest
    @EnumSource(value = ErrorCode.class, names = {
            "AUTH_CURRENT_PASSWORD_MISMATCH", "AUTH_PASSWORD_SAME_AS_CURRENT",
            "AUTH_ACCOUNT_SUSPENDED", "AUTH_ACCESS_TOKEN_INVALID", "VALIDATION_ERROR"
    })
    @DisplayName("비밀번호 변경의 업무 오류 응답")
    void 비밀번호_변경의_업무_오류_응답(ErrorCode error) throws Exception {
        Jwt jwt = Jwt.withTokenValue("change-token").header("alg", "RS256")
                .subject("BR002").claim("sid", 42L).claim("status", "ACTIVE").build();
        when(jwtDecoder.decode("change-token")).thenReturn(jwt);
        when(authService.changePassword(any(), anyLong(), any())).thenThrow(error == ErrorCode.VALIDATION_ERROR
                ? new BusinessException(error, error.getMessage(), java.util.Map.of(
                        "newPasswordConfirm", "새 비밀번호가 일치하지 않습니다."
                ))
                : new BusinessException(error));
        var result = mockMvc.perform(patch("/api/auth/app/password")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer change-token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"currentPassword":"OldPass123!","newPassword":"NewPass456!",
                                "newPasswordConfirm":"NewPass456!"}
                                """))
                .andExpect(status().is(error.getStatus().value()))
                .andExpect(jsonPath("$.error.code").value(error.name()))
                .andExpect(jsonPath("$.error.message").value(error.getMessage()));
        if (error == ErrorCode.AUTH_ACCESS_TOKEN_INVALID) {
            result.andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"invalid_token\""));
        } else {
            result.andExpect(header().doesNotExist(HttpHeaders.WWW_AUTHENTICATE));
        }
        if (error == ErrorCode.VALIDATION_ERROR) {
            result.andExpect(jsonPath("$.error.details.newPasswordConfirm").value("새 비밀번호가 일치하지 않습니다."));
        }
    }

    // 비밀번호 변경은 토큰 없이 공개되지 않고 잘못된 토큰도 거부
    @Test
    @DisplayName("비밀번호 변경의 미인증 및 무효 토큰 거부")
    void 비밀번호_변경의_미인증_및_무효_토큰_거부() throws Exception {
        mockMvc.perform(patch("/api/auth/app/password")).andExpect(status().isUnauthorized());
        when(jwtDecoder.decode("expired-token")).thenThrow(new BadJwtException("테스트 만료"));
        mockMvc.perform(patch("/api/auth/app/password").header(HttpHeaders.AUTHORIZATION, "Bearer expired-token"))
                .andExpect(status().isUnauthorized());
        verifyNoInteractions(authService);
    }

    // HTTP 응답 구조 검증에 사용하는 인증 결과
    private AuthResponse response() {
        return new AuthResponse(
                "Bearer",
                "test-access-token",
                Instant.parse("2026-12-04T09:30:00Z"),
                "test-refresh-token",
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
}

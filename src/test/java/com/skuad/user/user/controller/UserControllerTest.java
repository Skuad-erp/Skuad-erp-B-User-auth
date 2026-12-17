package com.skuad.user.user.controller;

import com.skuad.user.global.config.SecurityConfig;
import com.skuad.user.global.response.ListResponse;
import com.skuad.user.global.exception.BusinessException;
import com.skuad.user.global.exception.ErrorCode;
import com.skuad.user.global.exception.GlobalExceptionHandler;
import com.skuad.user.global.security.SecurityExceptionHandler;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import com.skuad.user.user.dto.UserCreateResponse;
import com.skuad.user.user.dto.UserDetailResponse;
import com.skuad.user.user.dto.UserSearchRequest;
import com.skuad.user.user.service.UserCommandService;
import com.skuad.user.user.service.UserQueryService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.JwtRequestPostProcessor;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.nullValue;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// 사용자 조회와 등록 API의 권한, 입력 검증과 응답 JSON 검증
@WebMvcTest(UserController.class)
@Import({SecurityConfig.class, SecurityExceptionHandler.class, GlobalExceptionHandler.class})
class UserControllerTest {

    // HTTP 테스트 도구: MVC 입력 변환과 보안 필터 연결 검증
    @Autowired
    private MockMvc mockMvc;

    // 사용자 조회 서비스 대역: HTTP 입력과 응답에 검증 범위 한정
    @MockitoBean
    private UserQueryService userQueryService;

    // 사용자 등록 서비스 대역: HTTP 입력 검증과 응답 형식에 검증 범위 한정
    @MockitoBean
    private UserCommandService userCommandService;

    // JWT 검증 대역: 인증된 요청은 테스트용 인증 객체로 제공
    @MockitoBean
    private JwtDecoder jwtDecoder;

    // 본인 조회는 사번을 요청 입력이 아닌 인증된 sub에서 가져오는지 확인
    @Test
    @DisplayName("ACTIVE 본인의 sub 조회와 서울 기준 날짜 및 null 반환")
    void ACTIVE_본인의_sub_조회와_서울_기준_날짜_및_null_반환() throws Exception {
        User user = new User(
                "BR002",
                "정민수",
                null,
                "hash",
                UserRole.BRANCH_STAFF,
                "WH-BR-001",
                UserStatus.ACTIVE,
                false,
                Instant.parse("2026-12-15T15:01:00Z")
        );
        user.recordLogin(Instant.parse("2026-12-15T15:02:39Z"));
        when(userQueryService.getMe("BR002")).thenReturn(UserDetailResponse.from(user));

        mockMvc.perform(get("/api/users/me").with(user(UserRole.BRANCH_STAFF, "ACTIVE")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.employeeNumber").value("BR002"))
                .andExpect(jsonPath("$.data.createdAt").value("2026-12-16"))
                .andExpect(jsonPath("$.data.lastLoginAt").value("2026-12-16 00:02"))
                .andExpect(jsonPath("$.data.position").value(nullValue()))
                .andExpect(jsonPath("$.data.passwordChangedAt").value(nullValue()))
                .andExpect(jsonPath("$.data.tenancyType").value("BRANCH"))
                .andExpect(jsonPath("$.data.passwordHash").doesNotExist())
                .andExpect(jsonPath("$.data.id").doesNotExist());
        verify(userQueryService).getMe("BR002");
    }

    // PENDING은 역할과 무관하게 본인 정보 및 사용자 관리 접근 거부
    @ParameterizedTest
    @CsvSource({"/api/users/me", "/api/users", "/api/users/BR002"})
    @DisplayName("PENDING의 사용자 조회 403과 변경 의무 오류")
    void PENDING의_사용자_조회_403과_변경_의무_오류(String path) throws Exception {
        mockMvc.perform(get(path).with(user(UserRole.ADMIN, "PENDING")))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error.code").value("AUTH_PASSWORD_CHANGE_REQUIRED"));
        verifyNoInteractions(userQueryService);
    }

    // ADMIN 외 네 역할 모두 목록과 상세 조회 차단
    @ParameterizedTest
    @EnumSource(value = UserRole.class, names = "ADMIN", mode = EnumSource.Mode.EXCLUDE)
    @DisplayName("ADMIN 외 역할의 사용자 관리 403")
    void ADMIN_외_역할의_사용자_관리_403(UserRole role) throws Exception {
        for (String path : new String[]{"/api/users", "/api/users/BR002"}) {
            mockMvc.perform(get(path).with(user(role, "ACTIVE")))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.error.code").value("AUTH_ACCESS_DENIED"));
        }
        verifyNoInteractions(userQueryService);
    }

    // 숫자로 변환할 수 없는 입력과 검증 조건 위반을 서로 다른 코드로 반환
    @ParameterizedTest
    @CsvSource({
            "size,15,VALIDATION_ERROR", "page,0,VALIDATION_ERROR",
            "sort,foo,VALIDATION_ERROR", "role,ALL,VALIDATION_ERROR",
            "status,ALL,VALIDATION_ERROR", "direction,ASC,VALIDATION_ERROR",
            "page,abc,REQUEST_INVALID_FORMAT", "size,abc,REQUEST_INVALID_FORMAT",
            "page,2147483648,REQUEST_INVALID_FORMAT"
    })
    @DisplayName("목록 입력 검증과 숫자 변환 오류 구분")
    void 목록_입력_검증과_숫자_변환_오류_구분(String field, String value, String code) throws Exception {
        ResultActions result = mockMvc.perform(get("/api/users").param(field, value).with(user(UserRole.ADMIN, "ACTIVE")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value(code));
        if ("size".equals(field) && "15".equals(value)) {
            result.andExpect(jsonPath("$.error.details.size").exists());
        }
        verifyNoInteractions(userQueryService);
    }

    // 길이 제한은 검색어 공백 제거 후 적용하고 소속은 입력 코드 그대로 검증
    @ParameterizedTest
    @CsvSource({"keyword,101", "tenancyCode,21"})
    @DisplayName("목록 문자열 최대 길이 위반의 400")
    void 목록_문자열_최대_길이_위반의_400(String field, int length) throws Exception {
        mockMvc.perform(get("/api/users").param(field, "a".repeat(length)).with(user(UserRole.ADMIN, "ACTIVE")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.details." + field).exists());
    }

    // 서비스 조회 결과가 없으면 공통 404 응답 유지
    @Test
    @DisplayName("ADMIN의 없는 사번 조회 404")
    void ADMIN의_없는_사번_조회_404() throws Exception {
        when(userQueryService.getUser("BR999")).thenThrow(new BusinessException(ErrorCode.USER_NOT_FOUND));
        mockMvc.perform(get("/api/users/BR999").with(user(UserRole.ADMIN, "ACTIVE")))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error.code").value("USER_NOT_FOUND"));
    }

    // 기본값과 검색어 공백 제거를 실제 쿼리 파라미터 변환으로 확인
    @Test
    @DisplayName("목록 기본값과 검색어 공백 제거")
    void 목록_기본값과_검색어_공백_제거() throws Exception {
        when(userQueryService.search(any())).thenAnswer(invocation -> {
            UserSearchRequest request = invocation.getArgument(0);
            assertThat(request.getKeyword()).isEqualTo("BR");
            assertThat(request.getPage()).isEqualTo(1);
            assertThat(request.getSize()).isEqualTo(20);
            assertThat(request.getSort()).isEqualTo("employeeNumber");
            assertThat(request.getDirection()).isEqualTo("asc");
            return ListResponse.page(List.of(), 0, 0);
        });
        mockMvc.perform(get("/api/users").param("keyword", "  BR  ").with(user(UserRole.ADMIN, "ACTIVE")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.items").isEmpty())
                .andExpect(jsonPath("$.data.totalCount").value(0));
    }

    // 인증 정보 없는 요청은 ADMIN 권한 확인보다 먼저 인증 오류 응답
    @Test
    @DisplayName("미인증 사용자 조회의 401과 Bearer 헤더")
    void 미인증_사용자_조회의_401과_Bearer_헤더() throws Exception {
        mockMvc.perform(get("/api/users"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"))
                .andExpect(jsonPath("$.error.code").value("AUTH_ACCESS_TOKEN_INVALID"));
    }

    // 등록 성공은 201과 캐시 방지 헤더, AUTO 임시 비밀번호는 응답 본문으로 1회 전달
    @Test
    @DisplayName("ADMIN의 AUTO 등록 201과 no-store 및 임시 비밀번호")
    void ADMIN의_AUTO_등록_201과_no_store_및_임시_비밀번호() throws Exception {
        when(userCommandService.register(any()))
                .thenReturn(new UserCreateResponse("BR006", UserStatus.PENDING, true, "Temp2345abcd"));

        mockMvc.perform(register(createBody(Map.of())).with(user(UserRole.ADMIN, "ACTIVE")))
                .andExpect(status().isCreated())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")))
                .andExpect(jsonPath("$.data.employeeNumber").value("BR006"))
                .andExpect(jsonPath("$.data.status").value("PENDING"))
                .andExpect(jsonPath("$.data.passwordChangeRequired").value(true))
                .andExpect(jsonPath("$.data.temporaryPassword").value("Temp2345abcd"));
    }

    // MANUAL 등록 응답에도 temporaryPassword 필드를 null로 포함
    @Test
    @DisplayName("MANUAL 등록 응답의 temporaryPassword null 필드 포함")
    void MANUAL_등록_응답의_temporaryPassword_null_필드_포함() throws Exception {
        when(userCommandService.register(any()))
                .thenReturn(new UserCreateResponse("BR006", UserStatus.PENDING, true, null));

        mockMvc.perform(register(createBody(Map.of("passwordIssueType", "MANUAL", "password", "Manual1234")))
                        .with(user(UserRole.ADMIN, "ACTIVE")))
                .andExpect(status().isCreated())
                .andExpect(content().string(containsString("\"temporaryPassword\":null")));
    }

    // 필드 형식, 길이, 사번 접두어, ADMIN 역할과 발급 방식별 비밀번호 위반은 해당 필드의 검증 오류
    @ParameterizedTest
    @CsvSource(nullValues = "NULL", value = {
            "employeeNumber,AB010,employeeNumber", "employeeNumber,BR01,employeeNumber",
            "employeeNumber,HQ003,employeeNumber", "employeeNumber,NULL,employeeNumber",
            "name,'',name", "name,x31,name", "position,x21,position",
            "role,ADMIN,role", "role,NULL,role", "tenancyCode,'',tenancyCode", "tenancyCode,x21,tenancyCode",
            "passwordIssueType,auto,passwordIssueType", "password,Manual1234,password"
    })
    @DisplayName("등록 입력 검증 위반의 필드별 400")
    void 등록_입력_검증_위반의_필드별_400(String field, String value, String errorField) throws Exception {
        Map<String, String> override = new LinkedHashMap<>();
        // x31처럼 x 뒤 숫자로 적은 값은 해당 길이의 문자열로 변환
        String actual = value != null && value.matches("x\\d+")
                ? "x".repeat(Integer.parseInt(value.substring(1)))
                : value;
        override.put(field, actual);

        mockMvc.perform(register(createBody(override)).with(user(UserRole.ADMIN, "ACTIVE")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value("VALIDATION_ERROR"))
                .andExpect(jsonPath("$.error.details." + errorField).exists());
        verifyNoInteractions(userCommandService);
    }

    // MANUAL은 비밀번호 누락과 신규 비밀번호 정책 위반을 password 필드 오류로 반환
    @ParameterizedTest
    @CsvSource(nullValues = "NULL", value = {"NULL", "Short12", "onlyletters", "12345678"})
    @DisplayName("MANUAL 비밀번호 누락과 정책 위반의 400")
    void MANUAL_비밀번호_누락과_정책_위반의_400(String password) throws Exception {
        Map<String, String> override = new LinkedHashMap<>();
        override.put("passwordIssueType", "MANUAL");
        override.put("password", password);

        mockMvc.perform(register(createBody(override)).with(user(UserRole.ADMIN, "ACTIVE")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.details.password").exists());
        verifyNoInteractions(userCommandService);
    }

    // ADMIN 외 역할과 PENDING ADMIN은 등록 요청 거부
    @ParameterizedTest
    @CsvSource({
            "HQ_MANAGER,ACTIVE,AUTH_ACCESS_DENIED", "BRANCH_STAFF,ACTIVE,AUTH_ACCESS_DENIED",
            "ADMIN,PENDING,AUTH_PASSWORD_CHANGE_REQUIRED"
    })
    @DisplayName("ADMIN 외 역할과 PENDING의 등록 403")
    void ADMIN_외_역할과_PENDING의_등록_403(UserRole role, String status, String code) throws Exception {
        mockMvc.perform(register(createBody(Map.of())).with(user(role, status)))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error.code").value(code));
        verifyNoInteractions(userCommandService);
    }

    // 서비스의 소속 확인 실패는 503 공통 오류로 반환
    @Test
    @DisplayName("소속 확인 실패의 503")
    void 소속_확인_실패의_503() throws Exception {
        when(userCommandService.register(any()))
                .thenThrow(new BusinessException(ErrorCode.USER_TENANCY_SERVICE_UNAVAILABLE));

        mockMvc.perform(register(createBody(Map.of())).with(user(UserRole.ADMIN, "ACTIVE")))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.error.code").value("USER_TENANCY_SERVICE_UNAVAILABLE"));
    }

    // 등록 요청 생성 (JSON 본문)
    private MockHttpServletRequestBuilder register(String body) {
        return post("/api/users").contentType(MediaType.APPLICATION_JSON).content(body);
    }

    // 정상 AUTO 등록 본문에 지정한 필드만 바꾼 JSON 생성 (값이 null이면 필드 생략)
    private String createBody(Map<String, String> override) {
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("employeeNumber", "BR006");
        fields.put("name", "문채이");
        fields.put("position", "직원");
        fields.put("role", "BRANCH_STAFF");
        fields.put("tenancyCode", "WH-BR-001");
        fields.put("passwordIssueType", "AUTO");
        fields.putAll(override);
        return fields.entrySet().stream()
                .filter(entry -> entry.getValue() != null)
                .map(entry -> "\"" + entry.getKey() + "\":\"" + entry.getValue() + "\"")
                .collect(Collectors.joining(",", "{", "}"));
    }

    // 검증을 마친 Access 토큰에 대응하는 역할과 상태의 인증 객체 생성
    private JwtRequestPostProcessor user(UserRole role, String status) {
        return jwt().jwt(builder -> builder.subject("BR002").claim("status", status).claim("role", role.name()))
                .authorities(new SimpleGrantedAuthority("ROLE_" + role.name()));
    }
}

package com.skuad.user.global.config;

import com.skuad.user.support.JwtTestInitializer;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.tags.Tag;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.web.servlet.MockMvc;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasItems;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// 실제 API 문서의 Bearer 보안 스킴과 공개키 경로 및 태그 정렬 검증
@SpringBootTest
@AutoConfigureMockMvc
@ContextConfiguration(initializers = JwtTestInitializer.class)
class SwaggerConfigTest {

    // HTTP 테스트 도구: 요청과 응답 검증에 사용
    @Autowired
    private MockMvc mockMvc;

    // Swagger 설정: 태그 정렬 동작 검증에 사용
    @Autowired
    private SwaggerConfig swaggerConfig;

    // 공개키 경로가 포함된 문서의 미인증 200 응답과 인증 방식 확인
    @Test
    @DisplayName("공개키 문서의 200 응답과 Bearer 보안 스킴")
    void 공개키_문서의_200_응답과_Bearer_보안_스킴() throws Exception {
        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.openapi").exists())
                .andExpect(jsonPath("$.components.securitySchemes.bearerAuth.type").value("http"))
                .andExpect(jsonPath("$.components.securitySchemes.bearerAuth.scheme").value("bearer"))
                .andExpect(jsonPath("$.components.securitySchemes.bearerAuth.bearerFormat").value("JWT"))
                .andExpect(jsonPath("$.paths['/oauth2/jwks'].get").exists())
                .andExpect(jsonPath("$.paths['/oauth2/jwks'].get.security").doesNotExist())
                .andExpect(jsonPath("$.tags[0].name").value("인증 (앱)"))
                .andExpect(jsonPath("$.tags[1].name").value("인증 (웹)"))
                .andExpect(jsonPath("$.tags[2].name").value("사용자 관리"))
                .andExpect(jsonPath("$.tags[3].name").value("공개키"))
                .andExpect(jsonPath("$.security").doesNotExist())
                .andExpect(jsonPath("$.success").doesNotExist());
    }

    // 세션 확인 API의 내부 인증 스킴과 요청 및 응답 제약 검증
    @Test
    @DisplayName("로그인 세션 확인의 인증 및 요청과 응답 명세")
    void 로그인_세션_확인의_인증_및_요청과_응답_명세() throws Exception {
        String api = "$.paths['/internal/auth/sessions/verify'].post";
        String request = "$.components.schemas.SessionVerificationRequest";
        String response = "$.components.schemas.SessionVerificationResponse";

        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath(api + ".security[0].serviceBearerAuth").isArray())
                .andExpect(jsonPath("$.components.securitySchemes.serviceBearerAuth.scheme").value("bearer"))
                .andExpect(jsonPath(api + ".responses['200'].content['application/json'].examples").exists())
                .andExpect(jsonPath(api + ".responses['400']").exists())
                .andExpect(jsonPath(api + ".responses['401'].headers['WWW-Authenticate']").exists())
                .andExpect(jsonPath(api + ".responses['403']").exists())
                .andExpect(jsonPath(request + ".properties.sid.format").value("int64"))
                .andExpect(jsonPath(request + ".properties.sid.minimum").value(1))
                .andExpect(jsonPath(request + ".properties.employeeNumber.maxLength").value(32))
                .andExpect(jsonPath(request + ".required").value(hasItems("sid", "employeeNumber")))
                .andExpect(jsonPath(response + ".required").value(hasItems("valid", "expiresAt")))
                .andExpect(jsonPath(response + ".properties.expiresAt.type").value(hasItems("string", "null")))
                .andExpect(jsonPath(response + ".properties.expiresAt.format").value("date-time"));
    }

    // 로그인 요청의 필수값과 길이, 공개 접근 및 실제 인증 응답의 스키마와 예시 확인
    @Test
    @DisplayName("로그인 요청과 성공 및 오류 명세")
    void 로그인_요청과_성공_및_오류_명세() throws Exception {
        String login = "$.paths['/api/auth/app/login'].post";
        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath(login + ".security").doesNotExist())
                .andExpect(jsonPath(login + ".responses['200'].content['application/json'].example.success").value(true))
                .andExpect(jsonPath(login + ".responses['200'].content['application/json'].schema").exists())
                .andExpect(jsonPath(login + ".responses['400'].description").exists())
                .andExpect(jsonPath(login + ".responses['401'].headers['WWW-Authenticate']").exists())
                .andExpect(jsonPath(login + ".responses['403'].description").exists())
                .andExpect(jsonPath("$.components.schemas.LoginRequest.required").value(
                        org.hamcrest.Matchers.hasItems("employeeNumber", "password")
                ))
                .andExpect(jsonPath("$.components.schemas.LoginRequest.properties.employeeNumber.maxLength").value(32))
                .andExpect(jsonPath("$.components.schemas.LoginRequest.properties.employeeNumber.minLength").value(1))
                .andExpect(jsonPath("$.components.schemas.LoginRequest.properties.password.maxLength").value(64))
                .andExpect(jsonPath("$.components.schemas.LoginRequest.properties.password.format").value("password"))
                .andExpect(jsonPath(login + ".responses['400'].content['application/json'].schema").exists())
                .andExpect(jsonPath(login + ".responses['401'].content['application/json'].schema").exists())
                .andExpect(jsonPath(login + ".responses['403'].content['application/json'].schema").exists())
                .andExpect(jsonPath(
                        login + ".responses['400'].content['application/json'].examples.VALIDATION_ERROR.value.error.code"
                ).value("VALIDATION_ERROR"))
                .andExpect(jsonPath(
                        login + ".responses['400'].content['application/json'].examples.REQUEST_INVALID_FORMAT.value.error.code"
                ).value("REQUEST_INVALID_FORMAT"));
    }

    // 필드 존재 여부와 null 허용을 구분하고 성공 및 오류 응답의 공통 구조 확인
    @Test
    @DisplayName("인증 응답의 필수 필드와 null 허용")
    void 인증_응답의_필수_필드와_null_허용() throws Exception {
        String schemas = "$.components.schemas";
        String common = schemas + ".CommonResponseAuthResponse";
        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath(schemas + ".AuthResponse.required").value(org.hamcrest.Matchers.hasItems(
                        "tokenType", "accessToken", "accessTokenExpiresAt", "refreshToken", "refreshTokenExpiresAt", "user"
                )))
                .andExpect(jsonPath(schemas + ".UserInfo.required").value(org.hamcrest.Matchers.hasItems(
                        "employeeNumber", "name", "role", "tenancyType", "tenancyCode", "status", "passwordChangeRequired"
                )))
                .andExpect(jsonPath(common + ".required").value(
                        org.hamcrest.Matchers.hasItems("success", "data", "error")
                ))
                .andExpect(jsonPath(schemas + ".ErrorResponse.required").value(
                        org.hamcrest.Matchers.hasItems("code", "message", "details")
                ))
                .andExpect(jsonPath(common + ".properties.data.anyOf[0]['$ref']")
                        .value("#/components/schemas/AuthResponse"))
                .andExpect(jsonPath(common + ".properties.data.anyOf[1].type").value("null"))
                .andExpect(jsonPath(common + ".properties.error.anyOf[0]['$ref']")
                        .value("#/components/schemas/ErrorResponse"))
                .andExpect(jsonPath(common + ".properties.error.anyOf[1].type").value("null"))
                .andExpect(jsonPath(schemas + ".ErrorResponse.properties.details.type").doesNotExist());
    }

    // 재발급의 공개 접근과 로그아웃의 Bearer 인증, 실제 응답 및 오류 명세 확인
    @Test
    @DisplayName("재발급과 로그아웃의 Swagger 인증 및 응답 명세")
    void 재발급과_로그아웃의_Swagger_인증_및_응답_명세() throws Exception {
        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.paths['/api/auth/app/refresh'].post.security").doesNotExist())
                .andExpect(jsonPath("$.paths['/api/auth/app/refresh'].post.responses['401'].content['application/json'].example.error.code")
                        .value("AUTH_REFRESH_TOKEN_INVALID"))
                .andExpect(jsonPath("$.components.schemas.RefreshRequest.required")
                        .value(org.hamcrest.Matchers.hasItem("refreshToken")))
                .andExpect(jsonPath("$.paths['/api/auth/app/logout'].post.security[0].bearerAuth").isArray())
                .andExpect(jsonPath("$.paths['/api/auth/app/logout'].post.requestBody").doesNotExist())
                .andExpect(jsonPath("$.paths['/api/auth/app/logout'].post.responses['200']").exists());
    }

    // 비밀번호 변경의 인증 필요 여부와 필드 제약 및 오류 예시를 실제 문서에서 확인
    @Test
    @DisplayName("비밀번호 변경의 Swagger 요청과 응답 명세")
    void 비밀번호_변경의_Swagger_요청과_응답_명세() throws Exception {
        String api = "$.paths['/api/auth/app/password'].patch";
        String schema = "$.components.schemas.PasswordChangeRequest";
        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath(api + ".security[0].bearerAuth").isArray())
                .andExpect(jsonPath(api + ".responses['200'].headers['Cache-Control']").exists())
                .andExpect(jsonPath(api + ".responses['200'].content['application/json'].example.data.user.status")
                        .value("ACTIVE"))
                .andExpect(jsonPath(api + ".responses['401'].headers['WWW-Authenticate']").exists())
                .andExpect(jsonPath(api + ".responses['403'].content['application/json'].example.error.code")
                        .value("AUTH_ACCOUNT_SUSPENDED"))
                .andExpect(jsonPath(api + ".responses['400'].content['application/json'].examples.VALIDATION_ERROR.value.error.details.newPasswordConfirm")
                        .value("새 비밀번호가 일치하지 않습니다."))
                .andExpect(jsonPath(api + ".responses['400'].content['application/json'].examples.AUTH_PASSWORD_SAME_AS_CURRENT")
                        .exists())
                .andExpect(jsonPath(schema + ".required").value(org.hamcrest.Matchers.hasItems(
                        "currentPassword", "newPassword", "newPasswordConfirm"
                )))
                .andExpect(jsonPath(schema + ".properties.currentPassword.maxLength").value(64))
                .andExpect(jsonPath(schema + ".properties.newPassword.minLength").value(8))
                .andExpect(jsonPath(schema + ".properties.newPassword.format").value("password"));
    }

    // 앱 경로로 옮긴 인증 API의 이전 경로가 문서에 남지 않는지 확인
    @Test
    @DisplayName("이전 인증 경로의 문서 미노출")
    void 이전_인증_경로의_문서_미노출() throws Exception {
        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.paths['/api/auth/login']").doesNotExist())
                .andExpect(jsonPath("$.paths['/api/auth/refresh']").doesNotExist())
                .andExpect(jsonPath("$.paths['/api/auth/logout']").doesNotExist())
                .andExpect(jsonPath("$.paths['/api/auth/password']").doesNotExist());
    }

    // 웹 인증 API의 X-Client 헤더, 재발급 쿠키 파라미터, 인증 표시와 Refresh 토큰 제외 응답 확인
    @Test
    @DisplayName("웹 인증 API의 헤더, 쿠키와 응답 명세")
    void 웹_인증_API의_헤더_쿠키와_응답_명세() throws Exception {
        String login = "$.paths['/api/auth/web/login'].post";
        String refresh = "$.paths['/api/auth/web/refresh'].post";
        String logout = "$.paths['/api/auth/web/logout'].post";
        String password = "$.paths['/api/auth/web/password'].patch";
        String schema = "$.components.schemas.WebAuthResponse";
        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath(login + ".parameters[?(@.name == 'X-Client')].required").value(contains(true)))
                .andExpect(jsonPath(login + ".parameters[?(@.name == 'X-Client')].in").value(contains("header")))
                .andExpect(jsonPath(login + ".security").doesNotExist())
                .andExpect(jsonPath(login + ".responses['200'].headers['Set-Cookie']").exists())
                .andExpect(jsonPath(refresh + ".parameters[?(@.name == 'X-Client')].required").value(contains(true)))
                .andExpect(jsonPath(refresh + ".parameters[?(@.in == 'cookie')]", hasSize(1)))
                .andExpect(jsonPath(refresh + ".parameters[?(@.in == 'cookie')].name")
                        .value(contains("skuad_refresh_token")))
                .andExpect(jsonPath(refresh + ".parameters[?(@.in == 'cookie')].required").value(contains(true)))
                .andExpect(jsonPath(refresh + ".requestBody").doesNotExist())
                .andExpect(jsonPath(refresh + ".security").doesNotExist())
                .andExpect(jsonPath(logout + ".parameters[?(@.name == 'X-Client')].required").value(contains(true)))
                .andExpect(jsonPath(logout + ".security[0].bearerAuth").isArray())
                .andExpect(jsonPath(logout + ".requestBody").doesNotExist())
                .andExpect(jsonPath(password + ".parameters[?(@.name == 'X-Client')].required").value(contains(true)))
                .andExpect(jsonPath(password + ".security[0].bearerAuth").isArray())
                .andExpect(jsonPath(schema + ".properties.refreshToken").doesNotExist())
                .andExpect(jsonPath(schema + ".properties.refreshTokenExpiresAt").exists())
                .andExpect(jsonPath(schema + ".required", not(hasItem("refreshToken"))));
    }

    // 사용자 조회 입력의 기본값, 허용값과 상세 응답의 null 및 필수 필드 검증
    @Test
    @DisplayName("사용자 조회 API의 입력과 응답 명세")
    void 사용자_조회_API의_입력과_응답_명세() throws Exception {
        String list = "$.paths['/api/users'].get";
        String detail = "$.components.schemas.UserDetailResponse";
        String summary = "$.components.schemas.UserSummaryResponse";
        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.paths['/api/users/me'].get.security[0].bearerAuth").isArray())
                .andExpect(jsonPath("$.paths['/api/users/{employeeNumber}'].get.responses['404']").exists())
                .andExpect(jsonPath(list + ".security[0].bearerAuth").isArray())
                .andExpect(jsonPath(list + ".responses['400'].content['application/json'].examples.REQUEST_INVALID_FORMAT").exists())
                .andExpect(jsonPath(list + ".parameters[?(@.name == 'page')].schema.default").value(contains(1)))
                .andExpect(jsonPath(list + ".parameters[?(@.name == 'size')].schema.default").value(contains(20)))
                .andExpect(jsonPath(list + ".parameters[?(@.name == 'sort')].schema.default").value(contains("employeeNumber")))
                .andExpect(jsonPath(list + ".parameters[?(@.name == 'role')].schema.enum").exists())
                .andExpect(jsonPath(list + ".parameters[?(@.name == 'sizeAllowed')]").isEmpty())
                .andExpect(jsonPath(detail + ".required").value(hasItems("position", "lastLoginAt", "passwordChangedAt")))
                .andExpect(jsonPath(detail + ".properties.position.type").value(hasItems("string", "null")))
                .andExpect(jsonPath(detail + ".properties.createdAt.format").value("date"))
                .andExpect(jsonPath(detail + ".properties.passwordHash").doesNotExist())
                .andExpect(jsonPath(list + ".parameters[?(@.name == 'sort')].schema.enum[*]").value(hasItems("lastLoginAt")))
                .andExpect(jsonPath(summary + ".required").value(hasItems("lastLoginAt")))
                .andExpect(jsonPath(summary + ".properties.lastLoginAt.type").value(hasItems("string", "null")))
                .andExpect(jsonPath(summary + ".properties.createdAt").doesNotExist());
    }

    // 사용자 정보 수정의 Bearer 인증, 오류 예시와 Optional 필드의 일반 타입 및 null 허용 여부 검증
    @Test
    @DisplayName("사용자 정보 수정의 요청과 응답 명세")
    void 사용자_정보_수정의_요청과_응답_명세() throws Exception {
        String patch = "$.paths['/api/users/{employeeNumber}'].patch";
        String request = "$.components.schemas.UserUpdateRequest";
        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath(patch + ".security[0].bearerAuth").isArray())
                .andExpect(jsonPath(patch + ".responses['400'].content['application/json'].examples.USER_ADMIN_PROTECTED").exists())
                .andExpect(jsonPath(patch + ".responses['400'].content['application/json'].examples.REQUEST_INVALID_FORMAT").exists())
                .andExpect(jsonPath(patch + ".responses['404']").exists())
                .andExpect(jsonPath(patch + ".responses['503']").exists())
                .andExpect(jsonPath(request + ".required").doesNotExist())
                .andExpect(jsonPath(request + ".properties.name.type").value("string"))
                .andExpect(jsonPath(request + ".properties.position.type").value(hasItems("string", "null")))
                .andExpect(jsonPath(request + ".properties.role.enum").value(hasItems("HQ_STAFF", "BRANCH_STAFF")))
                .andExpect(jsonPath(request + ".properties.tenancyCode.maxLength").value(20))
                .andExpect(jsonPath(request + ".properties.employeeNumber").doesNotExist())
                .andExpect(jsonPath(request + ".properties.present").doesNotExist());
    }

    // 정지/해제/비밀번호 초기화의 Bearer 인증, 본문 없는 요청, ADMIN 보호 예시와 초기화 응답의 임시 비밀번호 검증
    @Test
    @DisplayName("사용자 정지, 해제와 비밀번호 초기화 명세")
    void 사용자_정지_해제와_비밀번호_초기화_명세() throws Exception {
        String suspend = "$.paths['/api/users/{employeeNumber}/suspend'].post";
        String resume = "$.paths['/api/users/{employeeNumber}/resume'].post";
        String reset = "$.paths['/api/users/{employeeNumber}/password-reset'].post";
        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath(suspend + ".security[0].bearerAuth").isArray())
                .andExpect(jsonPath(resume + ".security[0].bearerAuth").isArray())
                .andExpect(jsonPath(reset + ".security[0].bearerAuth").isArray())
                .andExpect(jsonPath(suspend + ".requestBody").doesNotExist())
                .andExpect(jsonPath(resume + ".requestBody").doesNotExist())
                .andExpect(jsonPath(reset + ".requestBody").doesNotExist())
                .andExpect(jsonPath(suspend + ".responses['400'].description").value(containsString("USER_ADMIN_PROTECTED")))
                .andExpect(jsonPath(reset + ".responses['400'].description").value(containsString("USER_ADMIN_PROTECTED")))
                .andExpect(jsonPath(resume + ".responses['400']").doesNotExist())
                .andExpect(jsonPath(resume + ".responses['404']").exists())
                .andExpect(jsonPath("$.components.schemas.UserStatusResponse.required")
                        .value(hasItems("employeeNumber", "status", "passwordChangeRequired")))
                .andExpect(jsonPath("$.components.schemas.UserPasswordResetResponse.required")
                        .value(hasItem("temporaryPassword")));
    }

    // 정렬 기준에 없는 테스트용 태그 사이의 기존 순서 유지 확인
    @Test
    @DisplayName("정렬 기준이 없는 태그의 기존 순서 유지")
    void 정렬_기준이_없는_태그의_기존_순서_유지() {
        OpenAPI openApi = new OpenAPI().tags(new ArrayList<>(List.of(
                new Tag().name("테스트 태그 B"),
                new Tag().name("테스트 태그 A")
        )));

        swaggerConfig.tagOrderCustomizer().customise(openApi);

        assertThat(openApi.getTags())
                .extracting(Tag::getName)
                .containsExactly("테스트 태그 B", "테스트 태그 A");
    }

    // 태그 목록 자체가 없는 문서에 불필요한 태그를 추가하지 않는 동작 확인
    @Test
    @DisplayName("태그 목록이 없는 문서의 정렬 생략")
    void 태그_목록이_없는_문서의_정렬_생략() {
        OpenAPI openApi = new OpenAPI();

        swaggerConfig.tagOrderCustomizer().customise(openApi);

        assertThat(openApi.getTags()).isNull();
    }

    // 빈 목록에서도 태그 생성 없이 정렬을 마치는 동작 확인
    @Test
    @DisplayName("빈 태그 목록 유지")
    void 빈_태그_목록_유지() {
        OpenAPI openApi = new OpenAPI().tags(new ArrayList<>());

        swaggerConfig.tagOrderCustomizer().customise(openApi);

        assertThat(openApi.getTags()).isEmpty();
    }
}

package com.skuad.user.global.config;

import com.nimbusds.jose.jwk.RSAKey;
import com.skuad.user.auth.dto.AuthResponse;
import com.skuad.user.auth.dto.LoginRequest;
import com.skuad.user.auth.dto.PasswordChangeRequest;
import com.skuad.user.auth.dto.RefreshRequest;
import com.skuad.user.auth.service.AccessTokenService;
import com.skuad.user.auth.service.AuthService;
import com.skuad.user.support.JwtTestInitializer;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import com.skuad.user.user.repository.UserRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.ObjectMapper;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// 실제 서명과 세 SecurityFilterChain을 사용하는 내부 API 인증 및 호출 권한 검증
@SpringBootTest
@AutoConfigureMockMvc
@ContextConfiguration(initializers = JwtTestInitializer.class)
class InternalSecurityConfigTest {

    // 세션 확인 경로: 내부 인증과 세션 판정 검증 대상
    private static final String SESSION_PATH = "/internal/auth/sessions/verify";

    // HTTP 테스트 도구: 실제 SecurityFilterChain을 거치는 요청 검증
    @Autowired
    private MockMvc mockMvc;

    // JSON 변환 도구: OAuth2 응답에서 토큰 추출
    @Autowired
    private ObjectMapper objectMapper;

    // JWT 서명 도구: 발급 API로 만들 수 없는 오류 사례의 테스트 토큰 서명
    @Autowired
    private JwtEncoder jwtEncoder;

    // RSA 키: 테스트 토큰에 현재 서명 키 식별자 지정
    @Autowired
    private RSAKey rsaKey;

    // Access 토큰 발급 서비스: 사용자 토큰과 백엔드 서비스 토큰의 분리 검증
    @Autowired
    private AccessTokenService accessTokenService;

    // 사용자 인증 서비스: 세션 생성, 재발급, 로그아웃 및 비밀번호 변경
    @Autowired
    private AuthService authService;

    // Access 토큰용 JwtDecoder: 발급된 세션 ID 확인
    @Autowired
    private JwtDecoder jwtDecoder;

    // 사용자 Repository: 테스트 계정 저장
    @Autowired
    private UserRepository userRepository;

    // 비밀번호 해시 도구: 테스트 계정의 로그인 비밀번호 해시 생성
    @Autowired
    private PasswordEncoder passwordEncoder;

    // SQL 실행 도구: 검증에서 생성한 계정과 세션 정리
    @Autowired
    private JdbcTemplate jdbcTemplate;

    // 실제 발급 토큰으로 세션 경로 허용 및 사용자 인증 체인과의 분리 확인
    @Test
    @DisplayName("실제 Gateway 토큰의 내부 접근 허용과 사용자 API 접근 거부")
    void 실제_Gateway_토큰의_내부_접근_허용과_사용자_API_접근_거부() throws Exception {
        String token = issueGatewayToken();
        verifySession(token, Long.MAX_VALUE, "BR002", null);

        mockMvc.perform(get("/api/not-implemented").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("AUTH_ACCESS_TOKEN_INVALID"));
    }

    // Authorization 헤더 없는 내부 요청의 서비스 토큰 오류와 기본 인증 안내 헤더 확인
    @Test
    @DisplayName("토큰 없는 내부 요청의 401과 기본 Bearer 헤더")
    void 토큰_없는_내부_요청의_401과_기본_Bearer_헤더() throws Exception {
        mockMvc.perform(post(SESSION_PATH))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"))
                .andExpect(jsonPath("$.error.code").value("AUTH_SERVICE_TOKEN_INVALID"));
    }

    // 실제 발급한 Access 토큰은 client_id가 없어 내부 API에서 401 반환
    @Test
    @DisplayName("유효한 사용자 Access 토큰의 내부 API 접근 거부")
    void 유효한_사용자_Access_토큰의_내부_API_접근_거부() throws Exception {
        User user = new User(
                "BR002",
                "정민수",
                null,
                "unused",
                UserRole.BRANCH_STAFF,
                "WH-BR-001",
                UserStatus.ACTIVE,
                false,
                Instant.EPOCH
        );
        assertInvalidToken(accessTokenService.issue(user, 1024L).getTokenValue());
    }

    // 실제 JwtDecoder의 서명 및 필수 클레임 검증 실패 시 401 응답 확인
    @ParameterizedTest
    @ValueSource(strings = {"iss", "aud", "iat", "exp", "sub", "scope"})
    @DisplayName("서명된 서비스 토큰의 클레임 오류에 대한 401")
    void 서명된_서비스_토큰의_클레임_오류에_대한_401(String claim) throws Exception {
        assertInvalidToken(sign("gateway", claims -> {
            switch (claim) {
                case "iss" -> claims.issuer("http://wrong-issuer:8080");
                case "aud" -> claims.audience(List.of("inventory"));
                case "iat" -> claims.claims(values -> values.remove("iat"));
                case "exp" -> claims.expiresAt(Instant.now().minusSeconds(1));
                case "sub" -> claims.subject("sales");
                case "scope" -> claims.claim("scope", List.of("inventory"));
                default -> throw new IllegalArgumentException(claim);
            }
        }));
    }

    // 서명 부분의 한 글자를 바꾼 토큰의 서명 검증 실패와 401 확인
    @Test
    @DisplayName("발급 토큰의 서명이 바뀐 경우 내부 API의 401")
    void 발급_토큰의_서명이_바뀐_경우_내부_API의_401() throws Exception {
        String token = sign("gateway", claims -> {});
        int signatureStart = token.lastIndexOf('.') + 1;
        char changed = token.charAt(signatureStart) == 'A' ? 'B' : 'A';
        assertInvalidToken(token.substring(0, signatureStart) + changed + token.substring(signatureStart + 1));
    }

    // gateway 외 호출자, 세션 확인 경로의 다른 메서드와 미등록 내부 경로의 403 확인
    @Test
    @DisplayName("유효한 다른 호출자와 허용하지 않은 내부 경로의 403")
    void 유효한_다른_호출자와_허용하지_않은_내부_경로의_403() throws Exception {
        String otherCaller = sign("sales", claims -> {});
        mockMvc.perform(post(SESSION_PATH).header(HttpHeaders.AUTHORIZATION, "Bearer " + otherCaller))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error.code").value("AUTH_ACCESS_DENIED"));

        String gateway = sign("gateway", claims -> {});
        mockMvc.perform(get(SESSION_PATH).header(HttpHeaders.AUTHORIZATION, "Bearer " + gateway))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error.code").value("AUTH_ACCESS_DENIED"));
        mockMvc.perform(post("/internal/unregistered").header(HttpHeaders.AUTHORIZATION, "Bearer " + gateway))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error.code").value("AUTH_ACCESS_DENIED"));
    }

    // 실제 DB에 저장한 로그인 세션을 재발급, 로그아웃 및 비밀번호 변경 후 다시 확인
    @Test
    @DisplayName("재발급의 세션 유지와 로그아웃 및 비밀번호 변경의 기존 세션 무효화")
    void 재발급의_세션_유지와_로그아웃_및_비밀번호_변경의_기존_세션_무효화() throws Exception {
        String gatewayToken = issueGatewayToken();
        String employeeNumber = "IN01-" + UUID.randomUUID().toString().substring(0, 8);
        String password = "Example123!";
        User user = userRepository.saveAndFlush(new User(
                employeeNumber,
                "세션 확인 사용자",
                null,
                passwordEncoder.encode(password),
                UserRole.BRANCH_STAFF,
                "WH-BR-001",
                UserStatus.ACTIVE,
                false,
                Instant.EPOCH
        ));

        try {
            LoginRequest login = new LoginRequest(employeeNumber, password);
            AuthResponse loggedIn = authService.login(login);
            long sessionId = sessionId(loggedIn);
            verifySession(gatewayToken, sessionId, employeeNumber, loggedIn.refreshTokenExpiresAt());

            AuthResponse refreshed = authService.refresh(new RefreshRequest(loggedIn.refreshToken()));
            assertThat(sessionId(refreshed)).isEqualTo(sessionId);
            verifySession(gatewayToken, sessionId, employeeNumber, loggedIn.refreshTokenExpiresAt());

            authService.logout(employeeNumber, sessionId);
            verifySession(gatewayToken, sessionId, employeeNumber, null);

            long firstSessionId = sessionId(authService.login(login));
            long secondSessionId = sessionId(authService.login(login));
            AuthResponse changed = authService.changePassword(
                    employeeNumber,
                    secondSessionId,
                    new PasswordChangeRequest(password, "Changed456!", "Changed456!")
            );

            verifySession(gatewayToken, firstSessionId, employeeNumber, null);
            verifySession(gatewayToken, secondSessionId, employeeNumber, null);
            verifySession(gatewayToken, sessionId(changed), employeeNumber, changed.refreshTokenExpiresAt());
        } finally {
            jdbcTemplate.update("DELETE FROM refresh_tokens WHERE user_id = ?", user.getId());
            jdbcTemplate.update("DELETE FROM users WHERE id = ?", user.getId());
        }
    }

    // 호출 인증을 통과한 요청의 필수값과 필드 제약 위반 확인
    @ParameterizedTest
    @ValueSource(strings = {
            "{}",
            "{\"sid\":0,\"employeeNumber\":\" \"}",
            "{\"sid\":1024,\"employeeNumber\":\"123456789012345678901234567890123\"}"
    })
    @DisplayName("세션 확인의 잘못된 입력에 대한 400")
    void 세션_확인의_잘못된_입력에_대한_400(String request) throws Exception {
        mockMvc.perform(post(SESSION_PATH)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + sign("gateway", claims -> {}))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(request))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value("VALIDATION_ERROR"));
    }

    // Gateway client 인증으로 백엔드 서비스 토큰 발급
    private String issueGatewayToken() throws Exception {
        String body = mockMvc.perform(post("/internal/oauth2/token")
                        .with(httpBasic("gateway", "test-gateway-secret"))
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("grant_type", "client_credentials")
                        .param("scope", "user-auth"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return objectMapper.readTree(body).path("access_token").asString();
    }

    // Access 토큰에서 세션 ID 조회
    private long sessionId(AuthResponse response) {
        Number sid = jwtDecoder.decode(response.accessToken()).getClaim("sid");
        return sid.longValue();
    }

    // 내부 API의 세션 유효 여부와 고정 만료 시각 또는 명시적 null 검증
    private void verifySession(
            String token,
            long sessionId,
            String employeeNumber,
            Instant expiresAt
    ) throws Exception {
        mockMvc.perform(post(SESSION_PATH)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"sid":%d,"employeeNumber":"%s"}
                                """.formatted(sessionId, employeeNumber)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.valid").value(expiresAt != null))
                .andExpect(jsonPath("$.data.expiresAt").value(expiresAt == null ? null : expiresAt.toString()));
    }

    // 유효하지 않은 토큰에 대한 공통 내부 인증 오류 검증
    private void assertInvalidToken(String token) throws Exception {
        mockMvc.perform(post(SESSION_PATH).header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"invalid_token\""))
                .andExpect(jsonPath("$.error.code").value("AUTH_SERVICE_TOKEN_INVALID"));
    }

    // 호출자와 필요한 클레임만 바꿔 실제 JwtDecoder로 검증할 테스트 토큰 서명
    private String sign(String caller, Consumer<JwtClaimsSet.Builder> customize) {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        JwtClaimsSet.Builder claims = JwtClaimsSet.builder()
                .issuer("http://user-auth:8080")
                .subject(caller)
                .claim("client_id", caller)
                .audience(List.of("user-auth"))
                .claim("scope", List.of("user-auth"))
                .issuedAt(now.minusSeconds(60))
                .expiresAt(now.plusSeconds(240));
        customize.accept(claims);
        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256)
                .keyId(rsaKey.getKeyID())
                .build();
        return jwtEncoder.encode(JwtEncoderParameters.from(header, claims.build())).getTokenValue();
    }
}

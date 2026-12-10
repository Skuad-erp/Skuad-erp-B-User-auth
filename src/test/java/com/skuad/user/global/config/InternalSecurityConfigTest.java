package com.skuad.user.global.config;

import com.nimbusds.jose.jwk.RSAKey;
import com.skuad.user.auth.service.AccessTokenService;
import com.skuad.user.support.JwtTestInitializer;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.ObjectMapper;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.function.Consumer;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// 실제 서명과 세 SecurityFilterChain을 사용하는 내부 API 인증 및 호출 권한 검증
@SpringBootTest
@AutoConfigureMockMvc
@ContextConfiguration(initializers = JwtTestInitializer.class)
@Import(InternalSecurityConfigTest.SessionVerificationStub.class)
class InternalSecurityConfigTest {

    // 세션 확인 경로: 3단계 Controller 도입 전에 인증만 검증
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

    // 실제 발급 토큰으로 세션 경로 허용 및 사용자 인증 체인과의 분리 확인
    @Test
    @DisplayName("실제 Gateway 토큰의 내부 접근 허용과 사용자 API 접근 거부")
    void 실제_Gateway_토큰의_내부_접근_허용과_사용자_API_접근_거부() throws Exception {
        String body = mockMvc.perform(post("/internal/oauth2/token")
                        .with(httpBasic("gateway", "test-gateway-secret"))
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("grant_type", "client_credentials")
                        .param("scope", "user-auth"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        String token = objectMapper.readTree(body).path("access_token").asString();

        mockMvc.perform(post(SESSION_PATH).header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(content().string("gateway"));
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

    // 테스트 소스 전용 세션 경로 (성공 요청이 Controller에 도달했는지 확인)
    @RestController
    static class SessionVerificationStub {

        // 내부 인증 통과 확인: POST /internal/auth/sessions/verify
        @PostMapping(SESSION_PATH)
        String verify() {
            return "gateway";
        }
    }
}

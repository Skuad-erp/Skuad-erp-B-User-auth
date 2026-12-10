package com.skuad.user.auth.controller;

import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;
import com.skuad.user.auth.service.AccessTokenService;
import com.skuad.user.auth.service.ServiceTokenService;
import com.skuad.user.support.JwtTestInitializer;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.ObjectMapper;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.lessThanOrEqualTo;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// 실제 client 인증과 토큰 발급 및 기존 사용자 인증의 경로 분리 검증
@SpringBootTest
@AutoConfigureMockMvc
@ContextConfiguration(initializers = JwtTestInitializer.class)
class ServiceTokenEndpointTest {

    // HTTP 테스트 도구: 실제 SecurityFilterChain과 토큰 응답 검증
    @Autowired
    private MockMvc mockMvc;

    // JSON 변환 도구: 표준 응답의 토큰 추출
    @Autowired
    private ObjectMapper objectMapper;

    // RSA 키: 발급 토큰의 공개키 검증
    @Autowired
    private RSAKey rsaKey;

    // 발급 이력 저장소: 토큰 발급 경로의 연결과 이력 미저장 확인
    @MockitoSpyBean
    private OAuth2AuthorizationService authorizationService;

    // Access 토큰 발급 서비스: 미등록 경로의 기존 사용자 인증 검증
    @Autowired
    private AccessTokenService accessTokenService;

    // 허용된 모든 서비스와 대상의 발급, 헤더 및 실제 서명 검증
    @ParameterizedTest
    @CsvSource({
            "gateway,user-auth",
            "procurement,item",
            "procurement,inventory",
            "sales,item",
            "sales,inventory",
            "inventory,item",
            "inventory,sales",
            "item,inventory"
    })
    @DisplayName("등록된 client의 허용 대상 토큰 발급")
    void 등록된_client의_허용_대상_토큰_발급(String caller, String target) throws Exception {
        String body = mockMvc.perform(post("/internal/oauth2/token")
                        .with(httpBasic(caller, "test-" + caller + "-secret"))
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("grant_type", "client_credentials")
                        .param("scope", target))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")))
                .andExpect(header().string(HttpHeaders.PRAGMA, "no-cache"))
                .andExpect(jsonPath("$.token_type").value("Bearer"))
                // 응답의 남은 유효기간 확인 (정확한 5분 유효기간은 아래 exp - iat로 검증)
                .andExpect(jsonPath(
                        "$.expires_in",
                        allOf(
                                greaterThan(0),
                                lessThanOrEqualTo(300)
                        )
                ))
                .andExpect(jsonPath("$.scope").value(target))
                .andExpect(jsonPath("$.refresh_token").doesNotExist())
                .andExpect(jsonPath("$.success").doesNotExist())
                .andReturn().getResponse().getContentAsString();
        String tokenValue = objectMapper.readTree(body).path("access_token").asString();
        var decoder = NimbusJwtDecoder.withPublicKey(rsaKey.toRSAPublicKey()).build();
        var token = decoder.decode(tokenValue);
        var payload = SignedJWT.parse(tokenValue).getPayload().toJSONObject();
        assertThat(token.getSubject()).isEqualTo(caller);
        assertThat(token.getClaimAsString("client_id")).isEqualTo(caller);
        assertThat(payload)
                .containsEntry("aud", target)
                .containsEntry("scope", List.of(target));
        assertThat(token.getIssuer().toString()).isEqualTo("http://user-auth:8080");
        assertThat(Duration.between(
                token.getIssuedAt(),
                token.getExpiresAt()
        )).isEqualTo(ServiceTokenService.VALIDITY);
        assertThat(token.getHeaders())
                .containsEntry("alg", "RS256")
                .containsEntry("kid", rsaKey.getKeyID());
        assertThat(token.getClaims()).doesNotContainKeys("sid", "role");
    }

    // 미등록 client와 비밀번호 불일치의 OAuth2 인증 오류 확인
    @ParameterizedTest
    @CsvSource({"unknown,test-gateway-secret", "gateway,wrong-secret"})
    @DisplayName("잘못된 client 자격의 발급 거부")
    void 잘못된_client_자격의_발급_거부(String client, String secret) throws Exception {
        mockMvc.perform(post("/internal/oauth2/token")
                        .with(httpBasic(client, secret))
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("grant_type", "client_credentials")
                        .param("scope", "user-auth"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_client"))
                .andExpect(jsonPath("$.success").doesNotExist());
    }

    // scope 누락과 복수 대상 및 미등록 또는 미허용 대상 거부 확인
    @ParameterizedTest
    @ValueSource(strings = {"", "item inventory", "user-auth", "unknown"})
    @DisplayName("scope 누락과 복수 및 미허용 대상 거부")
    void scope_누락과_복수_및_미허용_대상_거부(String scope) throws Exception {
        var request = post("/internal/oauth2/token")
                .with(httpBasic("procurement", "test-procurement-secret"))
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("grant_type", "client_credentials");
        if (!scope.isEmpty()) {
            request.param("scope", scope);
        }
        mockMvc.perform(request)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_scope"));
    }

    // 미지원 grant의 표준 오류 확인
    @Test
    @DisplayName("미지원 grant의 발급 거부")
    void 미지원_grant의_발급_거부() throws Exception {
        mockMvc.perform(post("/internal/oauth2/token")
                        .with(httpBasic("gateway", "test-gateway-secret"))
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("grant_type", "unsupported"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("unsupported_grant_type"));
    }

    // 발급한 토큰은 공개키로 검증되고 발급 이력은 저장소에서 조회되지 않음
    @Test
    @DisplayName("발급 토큰의 검증과 발급 이력 미저장")
    void 발급_토큰의_검증과_발급_이력_미저장() throws Exception {
        String body = mockMvc.perform(post("/internal/oauth2/token")
                        .with(httpBasic("gateway", "test-gateway-secret"))
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("grant_type", "client_credentials")
                        .param("scope", "user-auth"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        String tokenValue = objectMapper.readTree(body).path("access_token").asString();

        assertThat(NimbusJwtDecoder.withPublicKey(rsaKey.toRSAPublicKey()).build().decode(tokenValue).getSubject())
                .isEqualTo("gateway");
        verify(authorizationService).save(any(OAuth2Authorization.class));
        assertThat(authorizationService.findByToken(tokenValue, OAuth2TokenType.ACCESS_TOKEN)).isNull();
    }

    // 미사용 기본 경로는 미인증 401과 기존 인증 이후 404 유지
    @ParameterizedTest
    @ValueSource(strings = {"/oauth2/introspect", "/oauth2/revoke", "/.well-known/oauth-authorization-server"})
    @DisplayName("미사용 OAuth2 기능 미노출")
    void 미사용_OAuth2_기능_미노출(String path) throws Exception {
        mockMvc.perform(get(path)).andExpect(status().isUnauthorized());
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
        String token = accessTokenService.issue(user, 1024L).getTokenValue();
        mockMvc.perform(get(path).header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isNotFound());
        mockMvc.perform(post(path).header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isNotFound());
    }
}

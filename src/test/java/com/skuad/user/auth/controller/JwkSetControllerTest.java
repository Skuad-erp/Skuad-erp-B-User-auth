package com.skuad.user.auth.controller;

import com.nimbusds.jose.jwk.JWKSet;
import com.skuad.user.auth.service.AccessTokenService;
import com.skuad.user.support.JwtTestInitializer;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// 공개키 응답과 실제 JWT를 사용하는 Security 필터 연결 검증
@SpringBootTest
@AutoConfigureMockMvc
@ContextConfiguration(initializers = JwtTestInitializer.class)
class JwkSetControllerTest {

    // HTTP 테스트 도구: 요청과 응답 검증에 사용
    @Autowired
    private MockMvc mockMvc;

    // Access 토큰 발급 서비스: 실제 서명 토큰의 HTTP 인증 검증에 사용
    @Autowired
    private AccessTokenService accessTokenService;

    // 인증 없는 표준 JWK Set 응답과 개인키 미노출 및 실제 토큰의 서명 검증
    @Test
    @DisplayName("공개키 조회와 개인키 미노출 및 서명 검증")
    void 공개키_조회와_개인키_미노출_및_서명_검증() throws Exception {
        String body = mockMvc.perform(get("/oauth2/jwks"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keys[0].kty").value("RSA"))
                .andExpect(jsonPath("$.keys[0].use").value("sig"))
                .andExpect(jsonPath("$.keys[0].alg").value("RS256"))
                .andExpect(jsonPath("$.keys[0].kid").isNotEmpty())
                .andExpect(jsonPath("$.keys[0].d").doesNotExist())
                .andExpect(jsonPath("$.success").doesNotExist())
                .andReturn()
                .getResponse()
                .getContentAsString();
        var key = JWKSet.parse(body).getKeys().get(0);
        assertThat(key.isPrivate()).isFalse();
        String token = accessTokenService.issue(user(), 1024L).getTokenValue();
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withPublicKey(key.toRSAKey().toRSAPublicKey()).build();
        assertThat(decoder.decode(token).getSubject()).isEqualTo("BR002");
    }

    // 실제 JWT로 인증한 요청은 보호 경로의 인증을 통과해 원래 404 반환
    @Test
    @DisplayName("실제 Bearer 토큰의 보호 경로 인증")
    void 실제_Bearer_토큰의_보호_경로_인증() throws Exception {
        String token = accessTokenService.issue(user(), 1024L).getTokenValue();
        mockMvc.perform(get("/api/not-implemented").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isNotFound())
                .andExpect(header().doesNotExist(HttpHeaders.WWW_AUTHENTICATE));
    }

    // 유효하지 않은 JWT의 기존 공통 401 응답과 invalid_token 헤더 확인
    @Test
    @DisplayName("잘못된 Bearer 토큰의 공통 인증 오류")
    void 잘못된_Bearer_토큰의_공통_인증_오류() throws Exception {
        mockMvc.perform(get("/api/not-implemented").header(HttpHeaders.AUTHORIZATION, "Bearer invalid"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"invalid_token\""))
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.error.code").value("AUTH_ACCESS_TOKEN_INVALID"));
    }

    // 로그인과 세션 생성을 대신하는 토큰 발급 입력값 생성
    private User user() {
        return new User(
                "BR002",
                "정민수",
                null,
                "unused-hash",
                UserRole.BRANCH_STAFF,
                "WH-BR-001",
                UserStatus.ACTIVE,
                false,
                Instant.EPOCH
        );
    }
}

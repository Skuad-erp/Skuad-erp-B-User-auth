package com.skuad.user.auth.service;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jwt.SignedJWT;
import com.skuad.user.global.config.JwtProperties;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

// User/Auth의 Inventory 호출용 토큰 서명과 공통 클레임 검증
class ServiceTokenServiceTest {

    // 고정 Clock으로 발급 시각과 5분 유효기간 및 공개키 서명 검증
    @Test
    @DisplayName("직접 서명 토큰의 호출자와 대상 및 5분 유효기간")
    void 직접_서명_토큰의_호출자와_대상_및_5분_유효기간() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var pair = generator.generateKeyPair();
        RSAKey key = new RSAKey.Builder((RSAPublicKey) pair.getPublic())
                .privateKey(pair.getPrivate())
                .keyID("test-key")
                .build();
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        ServiceTokenService service = new ServiceTokenService(
                new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(key))),
                key,
                Clock.fixed(now, ZoneOffset.UTC),
                new JwtProperties("http://user-auth:8080", "unused", null)
        );
        var issued = service.issueForInventory();
        var token = NimbusJwtDecoder.withPublicKey(key.toRSAPublicKey())
                .build()
                .decode(issued.getTokenValue());
        var payload = SignedJWT.parse(issued.getTokenValue()).getPayload().toJSONObject();
        assertThat(token.getSubject()).isEqualTo("user-auth");
        assertThat(token.getClaimAsString("client_id")).isEqualTo("user-auth");
        assertThat(payload)
                .containsEntry("aud", "inventory")
                .containsEntry("scope", List.of("inventory"));
        assertThat(token.getIssuer().toString()).isEqualTo("http://user-auth:8080");
        assertThat(token.getIssuedAt()).isEqualTo(now);
        assertThat(Duration.between(
                token.getIssuedAt(),
                token.getExpiresAt()
        )).isEqualTo(Duration.ofMinutes(5));
        assertThat(token.getHeaders())
                .containsEntry("alg", "RS256")
                .containsEntry("kid", "test-key");
        assertThat(token.getClaims()).doesNotContainKeys("sid", "role");
    }
}

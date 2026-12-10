package com.skuad.user.auth.service;

import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWT;
import com.skuad.user.global.config.JwtProperties;
import lombok.RequiredArgsConstructor;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

// 백엔드 서비스 토큰의 공통 클레임 구성 및 User/Auth의 Inventory 호출용 토큰 직접 발급
@Service
@RequiredArgsConstructor
public class ServiceTokenService {

    // 백엔드 서비스 토큰 유효기간 (5분)
    public static final Duration VALIDITY = Duration.ofMinutes(5);

    // JWT 서명 도구: 기존 RSA 개인키로 백엔드 서비스 토큰 서명
    private final JwtEncoder jwtEncoder;

    // 서명 키: JWT 헤더의 키 식별자 설정에 사용
    private final RSAKey rsaKey;

    // Clock: UTC 기준 토큰 발급 시각과 만료 시각 계산
    private final Clock clock;

    // JWT 설정: Access 토큰과 같은 발급자 사용
    private final JwtProperties properties;

    // configureClaims: 토큰 발급 API / 직접 서명 및 발급에 동일하게 사용, 같은 클레임 적용
    public void configureClaims(JwtClaimsSet.Builder claims, String caller, String target) {
        claims
                .subject(caller)                  // sub: 토큰 주체 (호출 서비스)
                .claim("client_id", caller)       // client_id: API 호출 권한 확인에 쓰는 호출 서비스 (sub와 동일)
                .audience(List.of(target))        // aud: API를 제공하는 호출 대상 서비스
                .claim("scope", List.of(target)); // scope: 토큰 사용이 허용된 호출 대상 (aud와 동일)
    }

    // User/Auth 자신의 Inventory 호출용 백엔드 서비스 토큰 발급 (5분 유효)
    public Jwt issueForInventory() {
        // UTC 기준 토큰 발급 시각 조회 (초 단위)
        Instant issuedAt = clock.instant().truncatedTo(ChronoUnit.SECONDS);

        // JWT 기본 클레임 구성 (발급자, 발급 시각, 만료 시각)
        JwtClaimsSet.Builder claims = JwtClaimsSet.builder()
                .issuer(properties.issuer())
                .issuedAt(issuedAt)
                .expiresAt(issuedAt.plus(VALIDITY));

        // 공통 서비스 토큰 클레임 설정 (호출자: user-auth, 호출 대상: inventory)
        // User/Auth의 직접 발급 범위를 Inventory 호출용 토큰으로 제한
        configureClaims(claims, "user-auth", "inventory");

        // JWT 헤더 구성 (RS256 서명 알고리즘, 키 식별자)
        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256)
                .keyId(rsaKey.getKeyID())
                .build();

        // 구성한 헤더와 클레임을 RSA 개인키로 서명하여 JWT 반환
        return jwtEncoder.encode(
                JwtEncoderParameters.from(
                        header,
                        claims.build()
                )
        );
    }
}

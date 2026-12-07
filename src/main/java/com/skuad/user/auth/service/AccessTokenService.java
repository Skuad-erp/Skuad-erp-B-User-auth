package com.skuad.user.auth.service;

import com.nimbusds.jose.jwk.RSAKey;
import com.skuad.user.global.config.JwtProperties;
import com.skuad.user.user.domain.User;
import lombok.RequiredArgsConstructor;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

// 사용자 정보와 로그인 세션 ID를 JWT 클레임으로 구성하고, RSA 개인키로 서명하여 Access 토큰 발급
@Service
@RequiredArgsConstructor
public class AccessTokenService {

    // Access 토큰 유효기간 (30분)
    private static final Duration VALIDITY = Duration.ofMinutes(30);

    // JWT 서명 도구: 개인키로 Access 토큰 서명
    private final JwtEncoder jwtEncoder;

    // 서명 키: JWT 헤더의 키 식별자 설정에 사용
    private final RSAKey rsaKey;

    // Clock: UTC 기준 토큰 발급 시각과 만료 시각 계산
    private final Clock clock;

    // JWT 설정: 공통 발급자 조회에 사용
    private final JwtProperties properties;

    // 로그인 검증을 마친 사용자와 저장된 세션 ID로 30분 유효한 Access 토큰 발급
    public Jwt issue(User user, long sid) {
        // Clock을 기준으로 현재 발급 시각 조회
        Instant issuedAt = clock.instant().truncatedTo(ChronoUnit.SECONDS);

        // JwtClaimsSet: JWT Payload에 포함할 클레임 구성
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(properties.issuer())                  // iss(발급자)
                .subject(user.getEmployeeNumber())            // sub(사번)
                .claim("name", user.getName())          // name(이름)
                .claim("role", user.getRole().name())   // role(역할): Enum 상수 이름을 문자열로 조회


                .claim("tenancy_type", user.getRole().getTenancyType()) // tenancy_type(소속 유형): 역할에 따라 HQ 또는 BRANCH 적용
                .claim("tenancy_code", user.getTenancyCode())   // tenancy_code(소속 코드)
                .claim("status", user.getStatus().name())       // status(계정 상태): Enum 상수 이름을 문자열로 조회
                .claim("sid", sid)                              // sid(로그인 세션 ID)
                .issuedAt(issuedAt)                                   // iat(발급 시각)
                .expiresAt(issuedAt.plus(VALIDITY))                   // exp(만료 시각): 발급 시각으로부터 30분 후
                .build();

        // JwsHeader: JWT Header에 서명 알고리즘과 키 식별자 설정
        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256)     // alg(서명 알고리즘): RS256
                .keyId(rsaKey.getKeyID())                               // kid(키 식별자): RSAKey의 Thumbprint 기반 식별자
                .build();

        // RSA 개인키로 서명한 Access 토큰과 응답에 사용할 실제 만료 시각 반환
        return jwtEncoder.encode(
                JwtEncoderParameters.from(header, claims)
        );
    }
}

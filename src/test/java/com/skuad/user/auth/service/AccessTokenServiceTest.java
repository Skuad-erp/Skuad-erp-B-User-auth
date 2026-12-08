package com.skuad.user.auth.service;

import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.skuad.user.global.config.JwtConfig;
import com.skuad.user.global.config.JwtProperties;
import com.skuad.user.support.JwtTestInitializer;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwtException;

import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

// 실제 RSA 서명과 공개키 검증을 사용하는 Access 토큰 발급 및 검증
class AccessTokenServiceTest {

    // 발급자: 발급과 검증에 공통 적용하는 내부 서비스 식별 주소
    private static final String ISSUER = "http://user-auth:8080";

    // JWT 설정: 테스트 중 생성한 개인키와 공통 발급자 보관
    private JwtProperties properties;

    // 서명 키: 외부 설정과 분리해 테스트 중 생성
    private RSAKey rsaKey;

    // JWT 서명 도구: 잘못된 클레임에도 유효한 서명을 부여해 검증 범위 분리
    private JwtEncoder encoder;

    // JWT 검증 도구: 실제 설정의 서명과 발급자 및 사용자 클레임 검증
    private JwtDecoder decoder;

    // 토큰 발급 기준 시각 (초 단위)
    private Instant issuedAt;

    // Access 토큰 발급 서비스: 고정 Clock으로 만료 시각 검증
    private AccessTokenService service;

    // 실제 JWT 구성과 고정 Clock을 사용하는 테스트 준비
    @BeforeEach
    void setUp() throws Exception {
        JwtConfig config = new JwtConfig();
        properties = new JwtProperties(ISSUER, JwtTestInitializer.generatePrivateKey(), null);
        rsaKey = config.rsaKey(properties);
        encoder = config.jwtEncoder(rsaKey);
        decoder = config.jwtDecoder(rsaKey, properties);
        issuedAt = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        service = new AccessTokenService(
                encoder,
                rsaKey,
                Clock.fixed(issuedAt, ZoneOffset.UTC),
                properties
        );
    }

    // 발급 클레임과 헤더, 공개키 서명 검증 및 정확한 30분 유효기간 확인
    @Test
    @DisplayName("사용자 클레임과 RS256 서명 및 30분 유효기간")
    void 사용자_클레임과_RS256_서명_및_30분_유효기간() {
        Jwt issued = service.issue(user(UserRole.BRANCH_STAFF, UserStatus.ACTIVE), 1024L);
        Jwt jwt = decoder.decode(issued.getTokenValue());

        assertThat(jwt.getHeaders())
                .containsEntry("alg", "RS256")
                .containsEntry("kid", rsaKey.getKeyID());
        assertThat(jwt.getClaims()).containsAllEntriesOf(Map.of(
                "iss", ISSUER,
                "sub", "BR002",
                "name", "정민수",
                "role", "BRANCH_STAFF",
                "tenancy_type", "BRANCH",
                "tenancy_code", "WH-BR-001",
                "status", "ACTIVE",
                "sid", 1024L
        ));
        assertThat(jwt.getIssuedAt()).isEqualTo(issuedAt);
        assertThat(jwt.getExpiresAt()).isEqualTo(issuedAt.plusSeconds(1800));
        assertThat(issued.getExpiresAt()).isEqualTo(jwt.getExpiresAt());
        assertThat(jwt.hasClaim("client_id")).isFalse();
    }

    // 초 미만 값이 있는 Clock에서도 응답 만료 시각과 실제 JWT의 exp 일치
    @Test
    @DisplayName("초 미만 발급 시각의 응답과 JWT 만료 시각 일치")
    void 초_미만_발급_시각의_응답과_JWT_만료_시각_일치() {
        AccessTokenService preciseService = new AccessTokenService(
                encoder,
                rsaKey,
                Clock.fixed(issuedAt.plusNanos(123456789), ZoneOffset.UTC),
                properties
        );
        Jwt issued = preciseService.issue(user(UserRole.BRANCH_STAFF, UserStatus.ACTIVE), 1024L);

        assertThat(issued.getExpiresAt()).isEqualTo(decoder.decode(issued.getTokenValue()).getExpiresAt());
    }

    // 본사 역할의 소속 유형 계산과 PENDING 토큰 발급 허용 확인
    @Test
    @DisplayName("본사 소속 유형과 PENDING 토큰 발급")
    void 본사_소속_유형과_PENDING_토큰_발급() {
        Jwt issued = service.issue(user(UserRole.HQ_STAFF, UserStatus.PENDING), 1L);
        Jwt jwt = decoder.decode(issued.getTokenValue());

        assertThat(jwt.getClaimAsString("tenancy_type")).isEqualTo("HQ");
        assertThat(jwt.getClaimAsString("status")).isEqualTo("PENDING");
    }

    // 필수 클레임이 하나라도 빠진 토큰의 인증 거부 확인
    @ParameterizedTest
    @ValueSource(strings = {
            "iss", "sub", "name", "role", "tenancy_type",
            "tenancy_code", "status", "sid", "iat", "exp"
    })
    @DisplayName("필수 클레임 누락 토큰의 거부")
    void 필수_클레임_누락_토큰의_거부(String claim) {
        Map<String, Object> claims = validClaims();
        claims.remove(claim);

        assertThatThrownBy(() -> decoder.decode(sign(claims))).isInstanceOf(JwtException.class);
    }

    // 필수 값의 형식과 허용값 및 백엔드 서비스 토큰 구분 확인
    @Test
    @DisplayName("클레임 오류와 백엔드 서비스 토큰의 거부")
    void 클레임_오류와_백엔드_서비스_토큰의_거부() {
        Map<String, Object> invalidValues = Map.of(
                "iss", "http://other-service",
                "sub", " ",
                "name", 123,
                "role", "UNKNOWN",
                "tenancy_type", "HQ",
                "tenancy_code", "",
                "status", "SUSPENDED",
                "sid", "1024",
                "client_id", "gateway"
        );
        invalidValues.forEach((claim, value) -> {
            Map<String, Object> claims = validClaims();
            claims.put(claim, value);
            assertThatThrownBy(() -> decoder.decode(sign(claims))).isInstanceOf(JwtException.class);
        });
        Map<String, Object> claims = validClaims();
        claims.put("sid", 1.5);
        assertThatThrownBy(() -> decoder.decode(sign(claims))).isInstanceOf(JwtException.class);
    }

    // 만료 토큰과 다른 개인키로 서명한 토큰의 인증 거부 확인
    @Test
    @DisplayName("만료와 다른 서명 키의 거부")
    void 만료와_다른_서명_키의_거부() throws Exception {
        Map<String, Object> claims = validClaims();
        claims.put("iat", issuedAt.minusSeconds(3600));
        claims.put("exp", issuedAt.minusSeconds(1800));
        assertThatThrownBy(() -> decoder.decode(sign(claims))).isInstanceOf(JwtException.class);

        RSAKey otherKey = new JwtConfig().rsaKey(
                new JwtProperties(ISSUER, JwtTestInitializer.generatePrivateKey(), null)
        );
        AccessTokenService otherService = new AccessTokenService(
                new JwtConfig().jwtEncoder(otherKey),
                otherKey,
                Clock.systemUTC(),
                properties
        );
        String otherToken = otherService.issue(user(UserRole.BRANCH_STAFF, UserStatus.ACTIVE), 1L).getTokenValue();
        assertThatThrownBy(() -> decoder.decode(otherToken))
                .isInstanceOf(JwtException.class);
    }

    // 재기동 시 같은 키의 kid 유지와 잘못된 키 설정의 거부 확인
    @Test
    @DisplayName("동일 키의 식별자 유지와 잘못된 키 설정의 거부")
    void 동일_키의_식별자_유지와_잘못된_키_설정의_거부() throws Exception {
        String key = JwtTestInitializer.generatePrivateKey();
        JwtProperties sameKey = new JwtProperties(ISSUER, key, null);
        assertThat(new JwtConfig().rsaKey(sameKey).getKeyID())
                .isEqualTo(new JwtConfig().rsaKey(sameKey).getKeyID());
        assertThatThrownBy(() -> new JwtConfig().rsaKey(new JwtProperties(ISSUER, "invalid-key", null)))
                .isInstanceOf(Exception.class);
    }

    // 서명 가능한 키라도 최소 길이와 허용 서명 알고리즘 기준을 벗어나면 거부
    @Test
    @DisplayName("짧은 RSA 키와 RS256 외 서명 알고리즘의 거부")
    void 짧은_RSA_키와_RS256_외_서명_알고리즘의_거부() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024);
        String shortKey = Base64.getEncoder().encodeToString(generator.generateKeyPair().getPrivate().getEncoded());
        assertThatThrownBy(() -> new JwtConfig().rsaKey(new JwtProperties(ISSUER, shortKey, null)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("RSA 서명 키는 2048비트 이상이어야 합니다.");

        String token = service.issue(user(UserRole.BRANCH_STAFF, UserStatus.ACTIVE), 1024L).getTokenValue();
        JWTClaimsSet claims = SignedJWT.parse(token).getJWTClaimsSet();
        SignedJWT otherAlgorithm = new SignedJWT(new JWSHeader(JWSAlgorithm.RS512), claims);
        otherAlgorithm.sign(new RSASSASigner(rsaKey));
        assertThatThrownBy(() -> decoder.decode(otherAlgorithm.serialize())).isInstanceOf(JwtException.class);
    }

    // 클레임 변형 테스트의 정상 기준값 생성
    private Map<String, Object> validClaims() {
        return new LinkedHashMap<>(decoder.decode(
                service.issue(user(UserRole.BRANCH_STAFF, UserStatus.ACTIVE), 1024L).getTokenValue()
        ).getClaims());
    }

    // 검증 대상 클레임에 실제 RS256 서명 적용
    private String sign(Map<String, Object> claims) {
        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256)
                .keyId(rsaKey.getKeyID())
                .build();
        JwtClaimsSet claimSet = JwtClaimsSet.builder()
                .claims(values -> values.putAll(claims))
                .build();
        return encoder.encode(JwtEncoderParameters.from(header, claimSet)).getTokenValue();
    }

    // 역할과 상태에 맞는 발급 검증용 사용자 생성
    private User user(UserRole role, UserStatus status) {
        return new User(
                "BR002",
                "정민수",
                null,
                "unused-hash",
                role,
                role.name().startsWith("BRANCH_") ? "WH-BR-001" : "HQ",
                status,
                false,
                issuedAt
        );
    }
}

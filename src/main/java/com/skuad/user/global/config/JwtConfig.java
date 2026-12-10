package com.skuad.user.global.config;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.JWSAlgorithm;
import com.skuad.user.auth.security.UserJwtValidator;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.MappedJwtClaimSetConverter;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.KeyFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.time.Clock;
import java.util.Base64;
import java.util.Map;

// Access 토큰의 RS256 서명 키와 발급 및 검증 구성
@Configuration
@EnableConfigurationProperties(JwtProperties.class)
public class JwtConfig {

    // === RS256 서명키 구성 및 키 식별자 설정 ===
    @Bean
    public RSAKey rsaKey(JwtProperties properties) throws Exception {
        // KeyFactory 클래스: 키 정보를 Java에서 사용할 수 있는 암호화 키 객체로 변환 (RSA 알고리즘에 대응)
        KeyFactory factory = KeyFactory.getInstance("RSA");

        // 환경변수에서 전달받은 Base64 문자열로 RSA 개인키 객체 생성
        RSAPrivateCrtKey rsaPrivateKey =
                (RSAPrivateCrtKey)                                      // 5. 공개키 구성에 필요한 RSA 개인키의 세부 정보까지 접근하기 위해 타입캐스팅
                        factory.generatePrivate(                        // 4. 키 명세를 해석하여 실제 RSA 개인키 객체 생성 (세부 정보 접근 불가)
                                new PKCS8EncodedKeySpec(                // 3. 바이트 배열을 PKCS#8 개인키 형식의 키 명세 객체로 구성
                                    Base64.getDecoder().decode(         // 2. Base64 문자열을 원래의 DER 바이너리 데이터로 복원
                                            properties.privateKey()     // 1. 환경변수에서 전달받은 Base64 문자열 조회
                                )
                        )
        );

        // 개인키로부터 공개키 구성
        // (개인키에는 공개키를 구성할 정보가 있으므로 공개키를 추출할 수 있지만, 공개키만으로 개인키를 알아내는 것은 거의 불가능)
        RSAPublicKey publicKey = (RSAPublicKey) factory.generatePublic(
                new RSAPublicKeySpec(
                        rsaPrivateKey.getModulus(),         // Modulus (n): RSA 키의 기반이 되는 두 큰 소수의 곱
                        rsaPrivateKey.getPublicExponent()   // Public Exponent (e): 공개키 연산에 사용하는 공개 지수
                )
        );

        // RSA 키 크기 검사
        if (publicKey.getModulus().bitLength() < 2048) {
            throw new IllegalArgumentException("RSA 서명 키는 2048비트 이상이어야 합니다.");
        }

        // Nimbus(Java 라이브러리)의 RSAKey 클래스 사용
        RSAKey key = new RSAKey.Builder(publicKey)  // 공개키 기반 RSAKey 객체 구성
                .privateKey(rsaPrivateKey)          // JWT 서명에 사용할 개인키 추가
                .keyUse(KeyUse.SIGNATURE)           // 키의 사용 목적 = 전자서명으로 지정
                .algorithm(JWSAlgorithm.RS256)      // 키에 사용할 알고리즘 = RS256으로 지정
                .build();                           // 설정한 정보로 RSAKey 객체 생성 (개인키, 공개키 모두 포함)

        // 같은 키를 사용하는 재기동과 복제 서버에서 동일한 kid 유지
        return new RSAKey.Builder(key)
                .keyID(key.computeThumbprint().toString())
                .build();
    }

    // === RS256 JWT 서명 도구 (개인키 사용) ===
    @Bean
    public JwtEncoder jwtEncoder(RSAKey rsaKey) {
        return new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(rsaKey)));
    }

    // === JWT 검증 도구 (공개키를 사용한 JWT 서명 검증과 만료, 발급자 및 사용자 클레임 검증) ===
    @Bean
    public JwtDecoder jwtDecoder(RSAKey rsaKey, JwtProperties properties) throws Exception {
        return createDecoder(rsaKey, properties, new UserJwtValidator());
    }

    // Access 토큰용과 내부 API용 JwtDecoder의 공통 구성 (서명과 발급자 검증, 필수 클레임 원본 보존)
    static JwtDecoder createDecoder(
            RSAKey rsaKey,
            JwtProperties properties,
            OAuth2TokenValidator<Jwt> claimsValidator
    ) throws Exception {
        // 공개키와 서명 알고리즘 설정
        NimbusJwtDecoder decoder =
                NimbusJwtDecoder.withPublicKey(     // 2. 추출한 객체를 JWT 서명 검증에 사용할 공개키로 지정
                        rsaKey.toRSAPublicKey())    // 1. RSAKey에서 Java 표준 RSA 공개키 객체 추출
                        .signatureAlgorithm(SignatureAlgorithm.RS256)   // 3. 허용할 서명 알고리즘을 RS256으로 지정
                .build();                           // 4. 설정한 공개키와 알고리즘으로 JwtDecoder 생성

        // 기본 클레임 변환 규칙을 유지하되 sub는 자료형 검증을 위해 변환 없이 반환
        // MappedJwtClaimSetConverter: JSON 형식의 JWT Payload를 적절한 Java 자료형으로 변환하는 클래스
        MappedJwtClaimSetConverter converter = MappedJwtClaimSetConverter.withDefaults(Map.of(
                "sub",             // sub의 변환 방식만 변경
                value -> value  // 전달받은 값을 변환하지 않고 그대로 반환
        ));

        // JwtDecoder에서 사용할 클레임 변환기를 직접 지정해 기본 변환기의 iat 자동 보완 제거
        decoder.setClaimSetConverter(claims -> {
            Map<String, Object> converted =         // converted: 기본 변환 이후의 클레임
                    converter.convert(claims);      // claims: 기본 변환 이전의 클레임

            // 기본 클레임 변환기는 iat가 없고 exp가 존재하는 경우 exp보다 1초 앞선 시각을 iat로 자동 설정
            // Validator(검증기)가 iat 존재 여부를 검사할 때, 자동 추가된 값 때문에 필수 클레임 누락을 발견하지 못할 수 있음
            // containsKey(): Map에 지정한 Key의 존재 여부 검사
            if (!claims.containsKey("iat")) {
                // 변환 이전에 iat가 없었다면 iat(자동 추가된 값)를 제거
                converted.remove("iat");
            }

            // 최종적으로 수정된 클레임 Map을 JwtDecoder에 반환
            return converted;
        });

        // 기본 및 토큰 종류별 JWT Validator(검증기) 연결
        decoder.setJwtValidator(
                // DelegatingOAuth2TokenValidator: 여러 JWT Validator(검증기)를 하나로 묶어서 사용할 수 있도록 제공하는 클래스
                new DelegatingOAuth2TokenValidator<>(
                        // 기본 JWT 검증 규칙에 발급자 검증(JWT의 iss와 아래 설정값 일치 검증)을 추가한 Validator(검증기) 생성
                        JwtValidators.createDefaultWithIssuer(
                                properties.issuer() // AUTH_ISSUER_URI(http://user-auth:8080)
                        ),
                        // 토큰 종류별 필수 클레임과 값 검사
                        claimsValidator
                )
        );
        return decoder;
    }

    // === 시각 계산에 사용할 UTC 기준 Clock 구성 ===
    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }
}

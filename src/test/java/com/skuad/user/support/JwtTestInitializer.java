package com.skuad.user.support;

import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.MapPropertySource;

import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.Map;

// 실제 환경의 개인키를 읽지 않는 테스트용 RSA 서명 설정
public class JwtTestInitializer implements ApplicationContextInitializer<ConfigurableApplicationContext> {

    // 테스트 개인키: 테스트 실행 중 생성하며 파일과 로그에 미기록
    private static final String PRIVATE_KEY = generatePrivateKey();

    // 테스트 컨텍스트에 공통 발급자와 임시 서명 키 적용
    @Override
    public void initialize(ConfigurableApplicationContext context) {
        context.getEnvironment().getPropertySources().addFirst(new MapPropertySource(
                "testJwt",
                Map.of(
                        "app.auth.issuer", "http://user-auth:8080",
                        "app.auth.private-key", PRIVATE_KEY
                )
        ));
    }

    // PKCS#8 DER의 Base64 형식으로 테스트용 RSA 개인키 생성
    public static String generatePrivateKey() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return Base64.getEncoder().encodeToString(generator.generateKeyPair().getPrivate().getEncoded());
        } catch (Exception exception) {
            throw new IllegalStateException("테스트용 RSA 키 생성 실패", exception);
        }
    }
}

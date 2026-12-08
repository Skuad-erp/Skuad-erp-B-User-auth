package com.skuad.user.auth.token;

import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;

// Refresh 토큰 생성 및 저장용 SHA-256 해시 변환
@Component
public class RefreshTokenGenerator {

    // 난수 생성 객체
    private final SecureRandom random = new SecureRandom();

    // Refresh 토큰 (32바이트 난수) 생성
    public String generate() {
        byte[] bytes = new byte[32];    // 32바이트 = 256비트
        random.nextBytes(bytes);        // 배열에 난수 저장

        // 생성한 배열을 API 응답으로 전달할 수 있는 문자열(Base64 URL 형식)로 변환
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    // Refresh 토큰 원문을 DB 저장용 해시(64자리 16진수 SHA-256 해시)로 변환
    public String hash(String token) {
        try {
            // 토큰을 UTF-8 바이트 배열로 변환한 후 SHA-256 해시 계산
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(token.getBytes(StandardCharsets.UTF_8));

            // 해시 바이트 배열을 64자리 16진수 문자열로 변환
            return HexFormat.of().formatHex(digest);

        } catch (NoSuchAlgorithmException exception) {
            // SHA-256 알고리즘을 사용할 수 없는 경우 예외 처리
            throw new IllegalStateException("Refresh 토큰 해시 생성 실패", exception);
        }
    }
}

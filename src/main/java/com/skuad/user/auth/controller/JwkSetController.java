package com.skuad.user.auth.controller;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

// 다른 서비스가 User/Auth에서 발급한 JWT의 서명을 검증할 수 있도록 RSA 공개키 제공
@Tag(name = "공개키", description = "내부망의 JWT 검증용 공개키 조회")
@RestController
@RequiredArgsConstructor
public class JwkSetController {

    // JwtConfig에서 구성한 RSA 서명 키 (개인키와 공개키 포함)
    private final RSAKey rsaKey;

    // JWT 공개키 조회: GET /oauth2/jwks
    @Operation(summary = "JWT 공개키 조회", description = "인증 없이 조회하는 내부망 전용 경로")
    @ApiResponse(responseCode = "200", description = "개인키를 제외한 JWK Set")
    @GetMapping("/oauth2/jwks")
    public Map<String, Object> jwks() {
        // 개인키를 제외한 공개키 정보만 JWKS(JSON Web Key Set) 형식으로 반환
        return new JWKSet(rsaKey.toPublicJWK()).toJSONObject();
    }
}

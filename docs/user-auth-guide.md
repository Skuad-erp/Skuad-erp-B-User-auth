# 백엔드 서비스의 사용자 인증

백엔드 서비스(Item, Inventory, Procurement, Sales)의 사용자 인증 설정 가이드

## 적용 기준

- Spring Boot 4.2.0, Java 17, OAuth2 Resource Server
- Gateway: 사용자 Access 토큰 검증과 로그인 세션 유효성 확인
- 백엔드 서비스: JWT 재검증, 계정 상태 클레임(`status`)과 역할 및 소속 검사
- 사용자 정보는 검증된 사용자 Access 토큰의 클레임 사용
- 내부 API 인증은 [백엔드 서비스 간 인증 가이드](service-auth-guide.md) 참조

## 환경변수

백엔드 서비스의 `application.yaml`에 환경변수 연결

```yaml
spring:
  security:
    oauth2:
      resourceserver:
        jwt:
          issuer-uri: ${AUTH_ISSUER_URI}
          jwk-set-uri: ${AUTH_JWKS_URI}
```

| 실행 환경 | AUTH_ISSUER_URI | AUTH_JWKS_URI |
| --- | --- | --- |
| Compose 내부 | `http://user-auth:8080` | `http://user-auth:8080/oauth2/jwks` |
| 개발 PC의 IDE | `http://user-auth:8080` | `http://127.0.0.1:18081/oauth2/jwks` |

- `AUTH_ISSUER_URI`: 토큰의 `iss`와 동일한 값, IDE에서도 변경 없이 유지
- `AUTH_JWKS_URI`: 실행 환경에서 접근 가능한 공개키 조회 주소
- IDE 실행 시 User/Auth 로컬 포트 공개 필요, 구성은 Infra 실행 안내 기준
- RSA 개인키 `AUTH_PRIVATE_KEY`는 User/Auth에서만 관리

## 적용할 파일

각 서비스의 기존 설정과 공통 응답 구현에 병합, 같은 역할의 Bean과 SecurityFilterChain 중복 등록 방지

| 파일 | 적용 내용 |
| --- | --- |
| `SecurityConfig.java` | JWT 검증, 역할 변환과 API 접근 제어 |
| [UserJwtValidator.java](../src/main/java/com/skuad/user/auth/security/UserJwtValidator.java) | 사용자 Access 토큰의 필수 클레임과 값 검사 |
| [UserRole.java](../src/main/java/com/skuad/user/user/domain/UserRole.java) | 역할과 소속 유형 계산. 같은 Enum이 있으면 기존 타입과 연결 |
| [SecurityExceptionHandler.java](../src/main/java/com/skuad/user/global/security/SecurityExceptionHandler.java) | 사용자 인증의 401과 403 처리 메서드를 기존 공통 오류 처리에 반영 |

- 복사한 파일의 `package`와 프로젝트 내부 `import`를 적용할 서비스에 맞게 변경
- 기존 오류 처리에 `AUTH_ACCESS_TOKEN_INVALID`, `AUTH_ACCESS_DENIED`, `AUTH_PASSWORD_CHANGE_REQUIRED`와 아래 응답 기준 반영

## SecurityConfig 예시

내부 API를 제공하는 서비스는 [백엔드 서비스 간 인증 가이드](service-auth-guide.md)의 SecurityFilterChain을 먼저 적용. 아래 예시는 사용자 API에 적용하며 별도 인증이 구성되지 않은 내부 경로는 차단

```java
import com.skuad.user.auth.security.UserJwtValidator;
import com.skuad.user.global.security.SecurityExceptionHandler;
import jakarta.servlet.DispatcherType;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authorization.AuthenticatedAuthorizationManager;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManagers;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.MappedJwtClaimSetConverter;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

import java.util.Map;

@Configuration
public class SecurityConfig {

    // JWKS 공개키로 RS256 서명과 만료, 발급자 및 사용자 Access 토큰 클레임 검증
    @Bean
    public JwtDecoder jwtDecoder(
            @Value("${spring.security.oauth2.resourceserver.jwt.issuer-uri}") String issuer,
            @Value("${spring.security.oauth2.resourceserver.jwt.jwk-set-uri}") String jwksUri
    ) {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(jwksUri)
                .jwsAlgorithm(SignatureAlgorithm.RS256)
                .build();
        MappedJwtClaimSetConverter converter = MappedJwtClaimSetConverter.withDefaults(
                Map.of("sub", value -> value)
        );
        // 필수 클레임 검증을 위해 sub의 원래 자료형 유지 및 iat 자동 보완 방지
        decoder.setClaimSetConverter(claims -> {
            Map<String, Object> converted = converter.convert(claims);
            if (!claims.containsKey("iat")) {
                converted.remove("iat");
            }
            return converted;
        });
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                JwtValidators.createDefaultWithIssuer(issuer),
                new UserJwtValidator()
        ));
        return decoder;
    }

    // role의 원본 값은 유지하고 Security 권한에 ROLE_ 접두어 적용
    @Bean
    public JwtAuthenticationConverter jwtAuthenticationConverter() {
        JwtGrantedAuthoritiesConverter authorities = new JwtGrantedAuthoritiesConverter();
        authorities.setAuthoritiesClaimName("role");
        authorities.setAuthorityPrefix("ROLE_");
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(authorities);
        return converter;
    }

    // 공개 요청 조건: 접근 허용과 Bearer 토큰 추출 생략에 공통 사용
    @Bean
    public RequestMatcher publicRequestMatcher() {
        return new OrRequestMatcher(
                PathPatternRequestMatcher.pathPattern("/actuator/health"),
                PathPatternRequestMatcher.pathPattern("/swagger-ui.html"),
                PathPatternRequestMatcher.pathPattern("/swagger-ui/**"),
                PathPatternRequestMatcher.pathPattern("/v3/api-docs/**")
        );
    }

    // 공개 요청은 기존 토큰을 무시하고 보호 요청은 기본 추출 방식 사용
    @Bean
    public BearerTokenResolver bearerTokenResolver(RequestMatcher publicRequestMatcher) {
        DefaultBearerTokenResolver resolver = new DefaultBearerTokenResolver();
        return request -> publicRequestMatcher.matches(request) ? null : resolver.resolve(request);
    }

    // 사용자 API의 인증과 ACTIVE 상태 확인, 공통 보안 오류 연결
    @Bean
    public SecurityFilterChain securityFilterChain(
            HttpSecurity http,
            JwtAuthenticationConverter converter,
            SecurityExceptionHandler handler,
            RequestMatcher publicRequestMatcher,
            BearerTokenResolver bearerTokenResolver
    ) throws Exception {
        http
                .csrf(csrf -> csrf.disable())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .formLogin(form -> form.disable())
                .httpBasic(basic -> basic.disable())
                .logout(logout -> logout.disable())
                .oauth2ResourceServer(oauth2 -> oauth2
                        .bearerTokenResolver(bearerTokenResolver)
                        .jwt(jwt -> jwt.jwtAuthenticationConverter(converter))
                        .authenticationEntryPoint(handler)
                        .accessDeniedHandler(handler))
                .authorizeHttpRequests(auth -> auth
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers(publicRequestMatcher).permitAll()
                        .requestMatchers("/internal/**").denyAll()
                        .anyRequest().access(AuthorizationManagers.allOf(
                                AuthenticatedAuthorizationManager.authenticated(),
                                (authentication, context) -> new AuthorizationDecision(
                                        authentication.get() instanceof JwtAuthenticationToken token
                                                && "ACTIVE".equals(token.getToken().getClaimAsString("status"))
                                )
                        )))
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(handler)
                        .accessDeniedHandler(handler));
        return http.build();
    }
}
```

- 사용자 업무 API는 ACTIVE만 허용
- API별 역할 제한은 `AuthorityAuthorizationManager`의 `hasRole` 또는 `hasAnyRole` 사용
- 역할 제한이 있는 경로에도 `AuthorizationManagers.allOf`로 ACTIVE 검사 결합 (`anyRequest()`는 앞의 경로 규칙에 일치하지 않은 요청에만 적용)
- 소속 범위는 Service 또는 Repository에서 검사
- `hasRole("HQ_MANAGER")`는 `ROLE_HQ_MANAGER` 권한 검사. ADMIN도 업무별 허용 목록에 따라 판정

## 공통 오류 응답

| 상황 | HTTP | 오류 코드 | WWW-Authenticate |
| --- | --- | --- | --- |
| 사용자 Access 토큰 없음 | 401 | `AUTH_ACCESS_TOKEN_INVALID` | `Bearer` |
| 만료, 서명 또는 발급자 오류, 클레임 누락 또는 오류, 토큰 종류 불일치 | 401 | `AUTH_ACCESS_TOKEN_INVALID` | `Bearer error="invalid_token"` |
| PENDING의 업무 접근 | 403 | `AUTH_PASSWORD_CHANGE_REQUIRED` | 없음 |
| 역할 또는 API 호출 권한 부족 | 403 | `AUTH_ACCESS_DENIED` | 없음 |
| 자기 소속 밖 리소스 접근 | 404 | 해당 업무 API의 오류 코드 | 없음 |

```json
{
  "success": false,
  "data": null,
  "error": {
    "code": "AUTH_PASSWORD_CHANGE_REQUIRED",
    "message": "비밀번호를 변경한 후 이용해 주세요.",
    "details": null
  }
}
```

- SecurityExceptionHandler로 공통 인증 및 권한 오류 응답 반환
- 기존 MVC 예외 처리에서도 보안 예외의 500 변환 방지
- 공통 응답의 null 필드 유지, 내부 예외와 토큰 원문 미노출

## 연동 확인

- [ ] 실제 발급 사용자 Access 토큰 검증과 역할 권한 변환
- [ ] 누락, 만료, 다른 서명 키, 발급자 불일치와 필수 클레임 오류의 401 응답
- [ ] 백엔드 서비스 토큰의 사용자 API 접근 차단
- [ ] PENDING의 업무 API 접근 차단
- [ ] API별 역할과 소속 범위 검사
- [ ] 공통 오류 JSON, null 필드와 WWW-Authenticate 헤더 확인
- [ ] 잘못된 Bearer 토큰이 포함된 공개 요청의 정상 처리
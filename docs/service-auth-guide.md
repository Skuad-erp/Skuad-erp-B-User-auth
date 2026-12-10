# 백엔드 서비스 간 인증

백엔드 서비스(Item, Inventory, Procurement, Sales)의 내부 API 호출과 수신 인증 설정 가이드

## 적용 기준

- Spring Boot 4.2.0, Java 17, OAuth2 Client Credentials
- User/Auth: 백엔드 서비스 토큰 발급
- 호출 서비스: 호출 대상별 백엔드 서비스 토큰 발급과 재사용
- 수신 서비스: JWT 검증과 `client_id` 기준 호출 권한 검사
- 백엔드 서비스 토큰 유효기간: 5분, Refresh 토큰 미발급
- 사용자 API 인증은 [백엔드 서비스의 사용자 인증 가이드](user-auth-guide.md) 참조
- User/Auth의 Inventory 호출은 기존 RSA 개인키로 직접 서명하므로 OAuth2 Client 설정 대상에서 제외. Inventory는 다른 서비스와 동일한 검증 규칙 적용

## 서비스별 허용 호출 대상

| client ID | 허용 scope |
| --- | --- |
| `gateway` | `user-auth` |
| `procurement` | `item`, `inventory` |
| `sales` | `item`, `inventory` |
| `inventory` | `item`, `sales` |
| `item` | `inventory` |

- 토큰 하나에 호출 대상 하나만 지정
- API별 허용 호출 서비스는 각 API 명세 기준

## 백엔드 서비스 토큰 규격

| 클레임 | 자료형 | 내용 |
| --- | --- | --- |
| `iss` | 문자열 | 사용자 Access 토큰과 같은 발급자 |
| `sub` | 문자열 | 호출 서비스 식별자 |
| `client_id` | 문자열 | 호출 서비스 식별자 (`sub`와 동일) |
| `aud` | 문자열 | 호출 대상 서비스 |
| `scope` | 배열 | 호출 대상 서비스 하나 (`aud`와 같은 값) |
| `iat` | 숫자 | 발급 시각 (Unix Epoch 초) |
| `exp` | 숫자 | 만료 시각 (Unix Epoch 초) |

예: Inventory가 Sales를 호출하는 토큰의 Payload

```json
{
  "iss": "http://user-auth:8080",
  "sub": "inventory",
  "client_id": "inventory",
  "aud": "sales",
  "scope": ["sales"],
  "iat": 1796860800,
  "exp": 1796861100
}
```

## 호출 서비스 설정

### 환경변수

| 환경변수 | 설정값 |
| --- | --- |
| `{서비스}_CLIENT_ID` | 호출 서비스 식별자 (예: `inventory`) |
| `{서비스}_CLIENT_SECRET` | User/Auth에 등록한 해당 서비스의 client 비밀값 |
| `AUTH_TOKEN_URI` | User/Auth의 백엔드 서비스 토큰 발급 경로 |

| 실행 환경 | AUTH_TOKEN_URI |
| --- | --- |
| Compose 내부 | `http://user-auth:8080/internal/oauth2/token` |
| 개발 PC의 IDE | `http://127.0.0.1:18081/internal/oauth2/token` |

- IDE 실행 시 User/Auth 로컬 포트 공개 필요, 구성은 Infra 실행 안내 기준

### 등록 설정

예: Inventory가 Sales의 지점 출고 상태 확인 API를 호출하는 등록 설정

```yaml
spring:
  security:
    oauth2:
      client:
        registration:
          sales:
            provider: user-auth
            authorization-grant-type: client_credentials
            client-authentication-method: client_secret_basic
            client-id: ${INVENTORY_CLIENT_ID}
            client-secret: ${INVENTORY_CLIENT_SECRET}
            scope: sales
        provider:
          user-auth:
            token-uri: ${AUTH_TOKEN_URI}
```

- 호출 대상마다 등록을 나누고, `scope`에는 호출 대상 서비스 식별자 하나만 지정
- 등록 이름은 토큰 조회에 사용, `client-id`는 호출 서비스 식별자
- 사용자 요청과 무관하게 동작하는 애플리케이션 차원의 OAuth2 Client 사용

### 토큰 조회

```java
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.stereotype.Component;

@Component
public class ServiceTokenClient {

    private final AuthorizedClientServiceOAuth2AuthorizedClientManager manager;
    private final String clientId;

    public ServiceTokenClient(
            ClientRegistrationRepository registrations,
            OAuth2AuthorizedClientService clients,
            @Value("${INVENTORY_CLIENT_ID}") String clientId
    ) {
        this.manager = new AuthorizedClientServiceOAuth2AuthorizedClientManager(registrations, clients);
        this.manager.setAuthorizedClientProvider(
                OAuth2AuthorizedClientProviderBuilder.builder()
                        .clientCredentials()
                        .build()
        );
        this.clientId = clientId;
    }

    // 등록 이름과 호출 서비스 식별자 기준으로 발급된 토큰 재사용
    public String tokenFor(String registrationId) {
        OAuth2AuthorizedClient client = manager.authorize(
                OAuth2AuthorizeRequest.withClientRegistrationId(registrationId)
                        .principal(clientId)
                        .build()
        );
        if (client == null) {
            throw new IllegalStateException("백엔드 서비스 토큰을 발급할 수 없습니다.");
        }
        return client.getAccessToken().getTokenValue();
    }
}
```

- 호출 요청의 토큰 전달: `headers.setBearerAuth(serviceTokenClient.tokenFor("sales"))`
- 같은 등록 이름과 호출 서비스 식별자 기준으로 토큰 재사용
- 만료가 임박한 토큰은 같은 등록으로 재발급 (OAuth2 Client 기본 여유 시간 60초)

### 호출 실패 처리

- 토큰 발급 실패: 내부 API 호출 중단
- 내부 API의 401: 토큰 만료 여부와 client 설정 확인
- 내부 API의 403: 호출 권한과 API 명세 확인, 같은 요청 반복 금지
- 백엔드 서비스 토큰과 client 비밀값은 로그와 외부 응답에 미포함
- 백엔드 서비스 인증 실패를 사용자 Access 토큰 만료 오류로 반환하지 않음

## 수신 서비스 설정

- [사용자 인증 가이드의 환경변수](user-auth-guide.md#환경변수) 예시대로 `AUTH_ISSUER_URI`와 `AUTH_JWKS_URI`를 Resource Server의 `issuer-uri`와 `jwk-set-uri`에 연결
- [ServiceJwtValidator.java](../src/main/java/com/skuad/user/auth/security/ServiceJwtValidator.java)의 `TARGET`을 자기 서비스 식별자로 변경해 `aud`와 `scope` 검사. 필수 클레임과 만료 시각, `sub`와 `client_id` 일치 검사 유지
- [SecurityExceptionHandler.java](../src/main/java/com/skuad/user/global/security/SecurityExceptionHandler.java)의 내부 API용 401과 403 처리 메서드(`commenceServiceToken`, `handleServiceAccessDenied`)를 기존 공통 오류 처리에 반영
- 기존 오류 처리에 `AUTH_SERVICE_TOKEN_INVALID`와 아래 응답 기준 반영
- 아래 예시는 User/Auth의 세션 확인 API 기준. 수신 서비스의 경로, 메서드, 허용 호출 서비스로 변경하고 사용자 API의 SecurityFilterChain보다 먼저 적용
- 사용자용 JwtDecoder는 Bean으로 등록하고, 내부용 JwtDecoder는 내부 SecurityFilterChain에 직접 연결
- 두 인증 설정의 JwtDecoder 생성과 클레임 변환 로직은 공통 메서드로 분리 가능

```java
import com.skuad.user.auth.security.ServiceJwtValidator;
import com.skuad.user.global.security.SecurityExceptionHandler;
import jakarta.servlet.DispatcherType;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.MappedJwtClaimSetConverter;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.SecurityFilterChain;

import java.time.Clock;
import java.util.Map;

@Configuration
public class InternalSecurityConfig {

    // 내부 API의 백엔드 서비스 토큰 검증, 호출 권한 검사와 공통 보안 오류 연결
    @Bean
    @Order(2)
    public SecurityFilterChain internalSecurityFilterChain(
            HttpSecurity http,
            @Value("${spring.security.oauth2.resourceserver.jwt.issuer-uri}") String issuer,
            @Value("${spring.security.oauth2.resourceserver.jwt.jwk-set-uri}") String jwksUri,
            SecurityExceptionHandler handler
    ) throws Exception {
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
                new ServiceJwtValidator(Clock.systemUTC())
        ));

        http
                .securityMatcher("/internal/**")
                .csrf(csrf -> csrf.disable())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .oauth2ResourceServer(oauth2 -> oauth2
                        .jwt(jwt -> jwt
                                .decoder(decoder)
                                .jwtAuthenticationConverter(new JwtAuthenticationConverter()))
                        .authenticationEntryPoint(handler::commenceServiceToken)
                        .accessDeniedHandler(handler::handleServiceAccessDenied))
                .authorizeHttpRequests(auth -> auth
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers(HttpMethod.POST, "/internal/auth/sessions/verify")
                        .access((authentication, context) -> new AuthorizationDecision(
                                authentication.get() instanceof JwtAuthenticationToken token
                                        && token.isAuthenticated()
                                        && "gateway".equals(token.getToken().getClaimAsString("client_id"))
                        ))
                        .anyRequest().denyAll())
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(handler::commenceServiceToken)
                        .accessDeniedHandler(handler::handleServiceAccessDenied));
        return http.build();
    }
}
```

- 복사한 파일의 `package`와 프로젝트 내부 `import`를 적용할 서비스에 맞게 변경
- `new JwtAuthenticationConverter()`: 사용자용 역할 변환 Bean이 내부 API에 적용되지 않도록 분리

## 공통 오류 응답

| 요청 | 상황 | HTTP | 오류 코드 | WWW-Authenticate |
| --- | --- | --- | --- | --- |
| 토큰 발급 | client 인증 정보 없음 | 401 | 없음 (본문 없음) | 없음 |
| 토큰 발급 | client ID 또는 client 비밀값 오류 | 401 | OAuth2 `invalid_client` | 없음 |
| 토큰 발급 | scope 누락, 복수 또는 미허용 대상 | 400 | OAuth2 `invalid_scope` | 없음 |
| 토큰 발급 | 지원하지 않는 grant | 400 | OAuth2 `unsupported_grant_type` | 없음 |
| 내부 API | 백엔드 서비스 토큰 없음 | 401 | `AUTH_SERVICE_TOKEN_INVALID` | `Bearer` |
| 내부 API | 만료, 서명 또는 클레임 오류, 토큰 종류 불일치 | 401 | `AUTH_SERVICE_TOKEN_INVALID` | `Bearer error="invalid_token"` |
| 내부 API | 유효한 토큰의 호출 권한 부족 | 403 | `AUTH_ACCESS_DENIED` | 없음 |

예: 토큰 발급 오류 (OAuth2 표준 형식)

```json
{
  "error": "invalid_scope"
}
```

예: 내부 API 오류 (공통 응답 형식)

```json
{
  "success": false,
  "data": null,
  "error": {
    "code": "AUTH_ACCESS_DENIED",
    "message": "접근 권한이 없습니다.",
    "details": null
  }
}
```

## 연동 확인

- [ ] 같은 등록으로 연속 호출 시 토큰 재사용, 다른 호출 대상에는 별도 등록 사용
- [ ] 실제 발급 토큰으로 허용된 내부 API 호출 성공
- [ ] 사용자 Access 토큰, 다른 대상의 토큰과 만료 토큰의 내부 API 접근 시 401
- [ ] 유효한 토큰을 가진 미허용 서비스의 호출 시 403
- [ ] 공통 오류 응답과 Bearer 인증 헤더 확인

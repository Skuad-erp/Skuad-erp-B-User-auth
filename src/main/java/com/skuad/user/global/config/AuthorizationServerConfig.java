package com.skuad.user.global.config;

import com.skuad.user.auth.service.ServiceTokenService;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.ClientSecretAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationValidator;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.web.SecurityFilterChain;

import java.util.List;

// 등록된 서비스가 POST /internal/oauth2/token에서 백엔드 서비스 토큰을 발급받기 위한 설정
@Configuration
@EnableConfigurationProperties(ServiceClientProperties.class)
public class AuthorizationServerConfig {

    // client 등록 및 허용 대상 지정
    @Bean
    // RegisteredClientRepository: 등록된 Client를 저장 및 조회 (Spring Authorization Server 제공)
    public RegisteredClientRepository registeredClientRepository(
            ServiceClientProperties properties,
            PasswordEncoder passwordEncoder // 비밀값은 기존 비밀번호 해시 도구로 해시 저장
    ) {
        // InMemoryRegisteredClientRepository: Client 등록 정보를 애플리케이션 메모리에 보관 (DB에 별도 client 관리 테이블 추가 X)
        return new InMemoryRegisteredClientRepository(
                client(
                        "gateway",           // client ID
                        properties.gateway(),   // 환경설정에서 가져온 client 비밀값
                        passwordEncoder,        // 비밀번호 해시 도구
                        "user-auth"     // 해당 client에 허용된 호출 대상
                ),
                client(
                        "procurement",
                        properties.procurement(),
                        passwordEncoder,
                        "item",
                        "inventory"
                ),
                client(
                        "sales",
                        properties.sales(),
                        passwordEncoder,
                        "item",
                        "inventory"
                ),
                client(
                        "inventory",
                        properties.inventory(),
                        passwordEncoder,
                        "item",
                        "sales"
                ),
                client(
                        "item",
                        properties.item(),
                        passwordEncoder,
                        "inventory"
                )
        );
    }

    // 서비스별 등록 정보 생성 (Refresh 토큰과 다른 grant 등록 제외)
    private RegisteredClient client(
            String id,
            String secret,
            PasswordEncoder encoder,
            String... scopes // Java 가변 인자 문법 (전달받은 인자 개수가 미정일 때 사용)
    ) {
        // Client 식별자와 비밀값 설정
        RegisteredClient.Builder builder = RegisteredClient
                .withId(id)                                 // 등록 정보를 관리하기 위한 내부 식별자 설정
                .clientId(id)                               // 실제 OAuth2 인증 요청에 사용하는 client ID 설정
                .clientSecret(encoder.encode(secret))       // 서비스 인증에 사용하는 client 비밀값 해시 설정

                // 서비스가 어떤 방법으로 자신을 인증할 것인지 설정: Authorization 헤더의 HTTP Basic 방식으로 client ID와 client 비밀값 전달
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)

                // Grant Type: 토큰 발급받는 방식 (OAuth2)
                // 사용자 로그인 없이 등록된 서비스의 자격으로 토큰 요청 (CLIENT_CREDENTIALS: 애플리케이션이나 서버 자체의 인증)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)

                // TokenSettings: 등록된 Client에 발급할 토큰의 설정을 관리 (Spring 제공)
                .tokenSettings(
                        TokenSettings.builder()
                                // VALIDITY: ServiceTokenService에서 정의한 백엔드 서비스 토큰 유효기간(5분)
                                // 두 토큰 발급 방식(API / 직접 서명 및 발급)의 유효기간이 동일하게 유지
                                .accessTokenTimeToLive(ServiceTokenService.VALIDITY)
                                .build()
                );

        // 허용 호출 대상 등록
        for (String scope : scopes) {
            builder.scope(scope);
        }
        // 완성된 RegisteredClient 객체 반환
        return builder.build();
    }

    // Access 토큰과 동일한 발급자 및 백엔드 서비스 토큰 발급 경로 지정
    @Bean
    // AuthorizationServerSettings: OAuth2 인증 서버 자체의 설정을 관리
    public AuthorizationServerSettings authorizationServerSettings(JwtProperties properties) {
        return AuthorizationServerSettings.builder()
                .issuer(properties.issuer())             // 기존 JwtProperties(사용자 Access 토큰) 설정과 동일한 발급자 사용
                .tokenEndpoint("/internal/oauth2/token") // 토큰 발급 경로를 프로젝트 명세에 맞게 지정
                .build();
    }

    // Spring Authorization Server가 JWT를 생성하는 과정에서, 우리 프로젝트의 토큰 규격(호출자와 호출 대상 클레임)을 적용하기 위한 설정
    @Bean
    // OAuth2TokenCustomizer: Spring Authorization Server가 토큰을 생성할 때 헤더나 클레임 등을 추가 및 변경 가능
    public OAuth2TokenCustomizer<JwtEncodingContext> serviceTokenCustomizer(ServiceTokenService service) {
        return context -> {
            // 우리 프로젝트의 백엔드 서비스 토큰에만 공통 클레임 설정을 적용
            if (    // ACCESS_TOKEN: 발급하려는 토큰이 OAuth2 Access Token인지 확인
                    OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())
                    // CLIENT_CREDENTIALS: Client Credentials 방식으로 발급하는지 확인
                    && AuthorizationGrantType.CLIENT_CREDENTIALS.equals(context.getAuthorizationGrantType())) {

                // 서명에 사용할 알고리즘을 RS256으로 지정
                context.getJwsHeader().algorithm(SignatureAlgorithm.RS256);

                // ServiceTokenService의 configureClaims 메서드를 그대로 호출
                service.configureClaims(
                        context.getClaims(),
                        context.getRegisteredClient().getClientId(),
                        // getAuthorizedScopes: 승인된 scope를 Set<String>으로 반환 (Set이면 Iterator 사용 가능)
                        context.getAuthorizedScopes().iterator().next()
                );
            }
            // Spring Authorization Server가 나머지 JWT 발급 과정을 이어서 처리
        };
    }

    // 백엔드 서비스 토큰의 발급 이력 저장 생략 (발급 이력을 저장하지 않는 OAuth2AuthorizationService 구현 등록)
    // Spring Authorization Server는 토큰 발급 시 별도 구현이 없으면 기본 메모리 저장소(InMemoryOAuth2AuthorizationService)에 기록을 삭제하지 않고 계속 누적
    // 백엔드 서비스 토큰은 사용자 토큰(로그아웃, 정지, 비밀번호 변경)과 달리 만료 전에 끊을 일이 없고, 수신 서비스가 공개키로 직접 검증하므로 발급 이력 저장 불필요
    @Bean
    public OAuth2AuthorizationService serviceTokenAuthorizationService() {
        return new OAuth2AuthorizationService() {
            // No-op(No Operation) 구현: 메서드 호출은 가능하지만 실질적으로 아무 작업도 하지 않음

            // save 메서드 내부를 비움 → 토큰 발급은 그대로 수행하고 저장만 생략
            @Override
            public void save(OAuth2Authorization authorization) {
            }

            // 처음부터 저장하지 않았으니 삭제할 정보도 없음
            @Override
            public void remove(OAuth2Authorization authorization) {
            }

            // ID로 이력 조회 → 저장한 이력이 없으므로 항상 null 반환
            @Override
            public OAuth2Authorization findById(String id) {
                return null;
            }

            // 토큰 값으로 이력 조회 → 저장한 이력이 없으므로 항상 null 반환
            @Override
            public OAuth2Authorization findByToken(String token, OAuth2TokenType tokenType) {
                return null;
            }
        };
    }

    // 토큰 발급 경로만 우선 처리 (미사용 OAuth2 기능과 기존 JWKS 경로의 중복 등록 방지)
    @Bean
    @Order(1) // 여러 SecurityFilterChain이 등록되어 있을 때 검사순서 우선순위를 지정하는 어노테이션
    public SecurityFilterChain authorizationServerSecurityFilterChain(
            HttpSecurity http,
            AuthorizationServerSettings settings,
            PasswordEncoder passwordEncoder,
            OAuth2AuthorizationService authorizationService
    ) throws Exception {
        // 발급 경로의 중복 지정을 피하기 위해 AuthorizationServerSettings의 경로 사용
        http.securityMatcher(settings.getTokenEndpoint())
                // 쿠키 기반 인증을 사용하지 않는 발급 경로의 CSRF 보호 비활성화
                .csrf(csrf -> csrf.disable())

                // client 인증 정보를 HTTP 세션에 저장하지 않는 무상태 요청 처리
                .sessionManagement(session ->
                        session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))

                // 이 FilterChain에 해당하는 모든 요청에 인증을 요구 (토큰 발급을 요청하는 서비스는 인증을 받아야 한다는 설정)
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())

                // OAuth2 Authorization Server 구성
                .oauth2AuthorizationServer(server -> server
                        // 발급 이력을 저장하지 않는 저장소 연결
                        .authorizationService(authorizationService)
                        // 1. 비밀값 검증: 등록된 client 비밀값 해시를 기존 비밀번호 해시(BCrypt) 방식으로 검증하도록 설정
                        // AuthenticationProvider: Spring Security에서 특정 인증 방식의 실제 인증 처리를 담당
                        .clientAuthentication(client -> client.authenticationProviders(
                                providers -> configureClientSecretEncoder(providers, passwordEncoder)
                        ))
                        // 2. 토큰 발급 요청 검증: 우리 프로젝트의 추가 scope 검증 조건을 연결하기 위한 설정
                        .tokenEndpoint(endpoint ->
                                endpoint.authenticationProviders(this::configureScopeValidation)));
        // 지금까지 설정한 보안 규칙으로 SecurityFilterChain 객체를 생성하여 반환
        return http.build();
    }

    // client 비밀값 등록과 검증에 같은 비밀번호 해시 도구 연결 (기본 해시 형식과의 불일치 방지)
    private void configureClientSecretEncoder(
            List<AuthenticationProvider> providers,
            PasswordEncoder passwordEncoder
    ) {
        for (AuthenticationProvider provider : providers) {
            // provider가 client 비밀값 검증 Provider(ClientSecretAuthenticationProvider)인지 확인
            if (provider instanceof ClientSecretAuthenticationProvider clientProvider) {
                // Spring이 제공한 Provider에 우리가 이미 등록한 해시 도구를 지정
                clientProvider.setPasswordEncoder(passwordEncoder);
            }
        }
    }

    // 기본 허용 scope 검증 유지 및 요청 대상 하나만 허용 (scope 누락과 복수 대상 거부)
    private void configureScopeValidation(List<AuthenticationProvider> providers) {
        for (AuthenticationProvider provider : providers) {
            // provider가 Client Credentials 방식의 토큰 발급을 처리하는 Provider인지 확인
            if (provider instanceof OAuth2ClientCredentialsAuthenticationProvider credentialsProvider) {
                // 해당 Provider가 토큰 발급 요청을 처리할 때 사용할 Validator(검증기) 지정 (기본 검증까지 함께 연결 필요)
                credentialsProvider.setAuthenticationValidator(
                        // 기본 scope Validator(검증기) 유지 (Spring Authorization Server 제공)
                        // 등록된 Client에게 요청한 scope가 허용되어 있는지 검사
                        OAuth2ClientCredentialsAuthenticationValidator.DEFAULT_SCOPE_VALIDATOR
                                // 프로젝트의 추가 검증 (기본 검증을 실행하고, 성공하면 다음 검증도 실행하도록 연결)
                                .andThen(context -> {
                                    // 발급 요청 정보 조회
                                    OAuth2ClientCredentialsAuthenticationToken request =
                                            context.getAuthentication();

                                    // 요청한 scope가 정확히 하나가 아니면 토큰 발급 거부
                                    if (request.getScopes().size() != 1) {
                                        throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_SCOPE);
                                    }
                                })
                );
            }
        }
    }
}

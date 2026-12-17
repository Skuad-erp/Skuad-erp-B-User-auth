package com.skuad.user.global.config;

import com.skuad.user.global.security.SecurityExceptionHandler;
import jakarta.servlet.DispatcherType;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authorization.AuthenticatedAuthorizationManager;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManagers;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorityAuthorizationManager;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

// 보안 기본 설정 (공개 경로, 무상태 요청, 인증 및 권한 오류 응답)
@Configuration
@EnableConfigurationProperties(RefreshTokenCookieProperties.class)
public class SecurityConfig {

    // 비밀번호 해시 도구: 계정 비밀번호의 BCrypt 해시 저장과 일치 검증
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    // Access 토큰의 role 클레임을 Spring Security가 인식할 수 있도록 ROLE_ 접두어로 변환
    @Bean
    public JwtAuthenticationConverter jwtAuthenticationConverter() {
        // 검증이 끝난 JWT에서 클레임 하나를 꺼내 권한(GrantedAuthority) 목록으로 변환하는 클래스 (hasRole 검사에 사용)
        JwtGrantedAuthoritiesConverter authorities = new JwtGrantedAuthoritiesConverter();

        // 기본값인 scope 대신 role 클레임을 읽음
        authorities.setAuthoritiesClaimName("role");
        // 기본 접두어 SCOPE_ 대신 ROLE_ 추가
        authorities.setAuthorityPrefix("ROLE_");

        // 위 권한 목록과 JWT, sub(사번)를 합쳐 최종 인증 객체(JwtAuthenticationToken) 생성
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        // role 기반 권한 변환 방식 적용 (기본 scope 기반 변환 대체)
        converter.setJwtGrantedAuthoritiesConverter(authorities);
        return converter;
    }

    // 공개 요청 조건 정의 (인증 없는 접근 허용과 Bearer 토큰 추출 생략에 공통 사용)
    @Bean
    public RequestMatcher publicRequestMatcher() {
        // OrRequestMatcher: 아래 조건 중 하나라도 일치하면 공개 경로로 판단
        // 메서드를 생략한 pathPattern은 경로에 해당하는 모든 메서드와 일치
        return new OrRequestMatcher(
                PathPatternRequestMatcher.pathPattern("/actuator/health"),
                PathPatternRequestMatcher.pathPattern("/swagger-ui.html"),
                PathPatternRequestMatcher.pathPattern("/swagger-ui/**"),
                PathPatternRequestMatcher.pathPattern("/v3/api-docs/**"),
                PathPatternRequestMatcher.pathPattern(HttpMethod.GET, "/oauth2/jwks"),
                PathPatternRequestMatcher.pathPattern(HttpMethod.POST, "/api/auth/app/login"),
                PathPatternRequestMatcher.pathPattern(HttpMethod.POST, "/api/auth/app/refresh"),
                PathPatternRequestMatcher.pathPattern(HttpMethod.POST, "/api/auth/web/login"),
                PathPatternRequestMatcher.pathPattern(HttpMethod.POST, "/api/auth/web/refresh")
        );
    }

    // 공개 요청은 Bearer 토큰 추출 생략, 보호 요청은 기본 토큰 추출 방식 사용
    // permitAll(): 토큰 검증을 하지 않은 상태에서도 API 접근 허용 (토큰 검증을 생략하지 않으므로 공개 요청에도 인증 오류가 발생할 수 있음)
    // bearerTokenResolver(): 기존 Access 토큰이 포함되어 있더라도 추출 및 검증 생략
    @Bean
    public BearerTokenResolver bearerTokenResolver(RequestMatcher publicRequestMatcher) {

        // Spring Security에서 기본으로 제공하는 Bearer 토큰 추출 객체 생성
        DefaultBearerTokenResolver resolver = new DefaultBearerTokenResolver();

        // 공개 요청: null 반환 (Bearer 토큰 추출 생략)
        // 보호 요청: 기본 토큰 추출 객체의 resolve() 호출 (Bearer 토큰 추출)
        return request -> publicRequestMatcher.matches(request)
                ? null
                : resolver.resolve(request);
    }

    // 공개 경로 외 인증 요구와 401 및 403 핸들러 연결
    @Bean
    public SecurityFilterChain securityFilterChain(
            HttpSecurity http,                          // HTTP 보안 설정 구성 객체
            RequestMatcher publicRequestMatcher,        // 공개 요청 조건 Bean
            SecurityExceptionHandler exceptionHandler,  // 공통 보안 오류 처리 객체
            BearerTokenResolver bearerTokenResolver,    // Bearer 토큰 추출 객체
            JwtAuthenticationConverter jwtAuthenticationConverter // role 권한 변환 객체
    ) throws Exception {
        // 인증과 PENDING 차단을 사용자 조회 및 기존 보호 요청에 공통 적용

        // 인증과 PENDING 차단을 사용자 조회 및 기존 보호 요청에 공통 적용
        // AuthorizationManager: 특정 요청에 대한 접근 허용 여부 판단 (Spring Security)
        AuthorizationManager<RequestAuthorizationContext> activeUser =
                // 두 조건을 모두 통과해야 접근 허용
                AuthorizationManagers.allOf(
                        // 첫 번째 조건: 인증 여부 검사
                        AuthenticatedAuthorizationManager.authenticated(),

                        // 두 번째 조건: 계정 상태 검사
                        (authentication, context) -> {
                            // JWT 기반 인증 객체가 아니면 계정 상태 검사 생략
                            if (!(authentication.get() instanceof JwtAuthenticationToken token)) {
                                return new AuthorizationDecision(true);
                            }
                            // JWT에서 계정 상태 조회
                            String status = token.getToken().getClaimAsString("status");
                            // PENDING 계정이면 접근 거부
                            if ("PENDING".equals(status)) {
                                return new AuthorizationDecision(false);
                            }
                            // PENDING 계정이 아니면 접근 허용
                            return new AuthorizationDecision(true);
                        }
                );

        http
                // CSRF 보호 비활성화: Access 토큰은 CSRF 대상 X, Refresh 쿠키(웹)는 SameSite=Strict와 X-Client 헤더 검증으로 방어
                .csrf(csrf -> csrf.disable())

                // 인증 정보를 HTTP 세션에 저장하지 않는 무상태 요청 처리
                .sessionManagement(session ->
                        session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))

                // JWT 기반 인증을 위해 기본 로그인 및 로그아웃 비활성화
                .formLogin(form -> form.disable())
                .httpBasic(basic -> basic.disable())
                .logout(logout -> logout.disable())

                // JWT 검증 필터에도 기존 공통 인증 및 권한 오류 응답 적용
                .oauth2ResourceServer(oauth2 -> oauth2
                        .bearerTokenResolver(bearerTokenResolver)   // 공개 요청을 제외하는 Bearer 토큰 추출 방식 적용
                        .jwt(jwt -> jwt.jwtAuthenticationConverter(jwtAuthenticationConverter)) // JWT 기반 인증과 role의 ROLE 권한 변환 적용
                        .authenticationEntryPoint(exceptionHandler) // 인증 실패 시 기존 공통 401 오류 응답 적용
                        .accessDeniedHandler(exceptionHandler))     // 권한 부족 시 기존 공통 403 오류 응답 적용

                // 서버 내부 오류 전달만 허용해 원래 오류(500)가 401로 바뀌는 상황 방지
                .authorizeHttpRequests(auth -> auth
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers(publicRequestMatcher).permitAll()
                        // PENDING에 허용할 보호 요청은 경로와 HTTP 메서드를 함께 지정
                        .requestMatchers(HttpMethod.POST, "/api/auth/app/logout").authenticated()
                        .requestMatchers(HttpMethod.PATCH, "/api/auth/app/password").authenticated()
                        .requestMatchers(HttpMethod.POST, "/api/auth/web/logout").authenticated()
                        .requestMatchers(HttpMethod.PATCH, "/api/auth/web/password").authenticated()
                        // 본인 조회를 ADMIN 전용 경로보다 먼저 적용 (Spring Security: 위에서부터 경로 검사, 처음 일치하는 인가 규칙 적용)
                        // - 본인 정보 조회: 두 조건만 충족하면 가능 (인증됨/PENDING 아님)
                        .requestMatchers(HttpMethod.GET, "/api/users/me").access(activeUser)
                        // - ADMIN 전용 사용자 관리 API: 두 가지 인가 조건 충족(인증됨/PENDING 아님 + ADMIN)
                        .requestMatchers("/api/users", "/api/users/**").access(AuthorizationManagers.allOf(
                                activeUser,
                                AuthorityAuthorizationManager.hasRole("ADMIN")
                        ))
                        // 나머지 보호 API: 공통 접근 조건 적용
                        // 인증 여부와 계정 상태를 별도로 검사하여 미인증 요청 및 PENDING 계정 업무 접근 차단
                        .anyRequest().access(activeUser))

                // 인증 실패와 권한 부족을 공통 JSON 오류로 반환
                .exceptionHandling(exception -> exception
                        .authenticationEntryPoint(exceptionHandler)
                        .accessDeniedHandler(exceptionHandler));

        return http.build();
    }
}

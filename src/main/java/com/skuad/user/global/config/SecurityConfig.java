package com.skuad.user.global.config;

import com.skuad.user.global.security.SecurityExceptionHandler;
import jakarta.servlet.DispatcherType;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

// 보안 기본 설정 (공개 경로, 무상태 요청, 인증 및 권한 오류 응답)
@Configuration
public class SecurityConfig {

    // 비밀번호 해시 도구: 계정 비밀번호의 BCrypt 해시 저장과 일치 검증
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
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
                PathPatternRequestMatcher.pathPattern(HttpMethod.POST, "/api/auth/login"),
                PathPatternRequestMatcher.pathPattern(HttpMethod.POST, "/api/auth/refresh")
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
            BearerTokenResolver bearerTokenResolver     // Bearer 토큰 추출 객체
    ) throws Exception {
        http
                // 쿠키 기반 인증을 사용하지 않으므로 CSRF 보호 비활성화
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
                        .jwt(Customizer.withDefaults())             // JWT 기반 인증 활성화 및 등록된 JwtDecoder 활용
                        .authenticationEntryPoint(exceptionHandler) // 인증 실패 시 기존 공통 401 오류 응답 적용
                        .accessDeniedHandler(exceptionHandler))     // 	권한 부족 시 기존 공통 403 오류 응답 적용

                // 서버 내부 오류 전달만 허용해 원래 오류(500)가 401로 바뀌는 상황 방지
                .authorizeHttpRequests(auth -> auth
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers(publicRequestMatcher).permitAll()
                        .anyRequest().authenticated())

                // 인증 실패와 권한 부족을 공통 JSON 오류로 반환
                .exceptionHandling(exception -> exception
                        .authenticationEntryPoint(exceptionHandler)
                        .accessDeniedHandler(exceptionHandler));

        return http.build();
    }
}

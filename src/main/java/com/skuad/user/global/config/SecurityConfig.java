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
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

// 공개 경로, 무상태 요청과 인증 및 권한 오류 응답의 보안 기본 설정
@Configuration
public class SecurityConfig {

    // 비밀번호 해시 도구: 계정 비밀번호의 BCrypt 해시 저장과 일치 검증
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    // 공개 접근과 이후 인증 필터의 생략 조건에 함께 사용할 단일 요청 조건
    // 로그인과 재발급은 해당 API 구현 시 추가하며 /error 직접 접근은 공개하지 않는 기준
    @Bean
    public RequestMatcher publicRequestMatcher() {
        // OrRequestMatcher: 아래 조건 중 하나라도 일치하면 공개 경로로 판단
        // 메서드를 생략한 pathPattern은 경로에 해당하는 모든 메서드와 일치
        return new OrRequestMatcher(
                PathPatternRequestMatcher.pathPattern("/actuator/health"),
                PathPatternRequestMatcher.pathPattern("/swagger-ui.html"),
                PathPatternRequestMatcher.pathPattern("/swagger-ui/**"),
                PathPatternRequestMatcher.pathPattern("/v3/api-docs/**"),
                PathPatternRequestMatcher.pathPattern(HttpMethod.GET, "/oauth2/jwks")
        );
    }

    // 공개 경로 외 인증 요구와 401 및 403 핸들러 연결
    @Bean
    public SecurityFilterChain securityFilterChain(
            HttpSecurity http,
            RequestMatcher publicRequestMatcher,
            SecurityExceptionHandler exceptionHandler
    ) throws Exception {
        http
                // Authorization 헤더 인증을 사용하므로 쿠키 기반 CSRF 보호 비활성화
                .csrf(csrf -> csrf.disable())

                // 인증 정보를 HTTP 세션에 저장하지 않는 무상태 요청 처리
                .sessionManagement(session ->
                        session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))

                // JWT 기반 인증을 위해 기본 로그인 방식과 로그아웃 기능 비활성화
                .formLogin(form -> form.disable())
                .httpBasic(basic -> basic.disable())
                .logout(logout -> logout.disable())

                // JWT 검증 필터에도 기존 공통 인증 및 권한 오류 응답 적용
                .oauth2ResourceServer(oauth2 -> oauth2
                        .jwt(Customizer.withDefaults()) // 	JWT 기반 Bearer 토큰 인증 활성화 및 등록된 JwtDecoder 활용
                        .authenticationEntryPoint(exceptionHandler) // 인증 실패 시 기존 공통 401 오류 응답 적용
                        .accessDeniedHandler(exceptionHandler))     // 	권한 부족 시 기존 공통 403 오류 응답 적용

                // 서버 내부 오류 전달만 허용해 원래 오류가 401로 바뀌는 상황 방지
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

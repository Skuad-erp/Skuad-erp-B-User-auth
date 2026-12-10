package com.skuad.user.global.config;

import com.nimbusds.jose.jwk.RSAKey;
import com.skuad.user.auth.security.ServiceJwtValidator;
import com.skuad.user.global.security.SecurityExceptionHandler;
import jakarta.servlet.DispatcherType;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.SecurityFilterChain;

import java.time.Clock;

// User/Auth 내부 업무 API의 백엔드 서비스 토큰 검증과 호출 권한 설정
@Configuration
public class InternalSecurityConfig {
    @Bean
    @Order(2) // 실행 순서: OAuth2 토큰 발급 체인 다음, 사용자 인증 체인 이전에 내부 요청 처리
    public SecurityFilterChain internalSecurityFilterChain(
            HttpSecurity http,
            RSAKey rsaKey,
            JwtProperties properties,
            Clock clock,
            SecurityExceptionHandler exceptionHandler
    ) throws Exception {
        // 내부 API용 JwtDecoder를 이 SecurityFilterChain에만 연결 (Access 토큰용 JwtDecoder Bean과 분리)
        JwtDecoder decoder = JwtConfig.createDecoder(rsaKey, properties, new ServiceJwtValidator(clock));
        http.securityMatcher("/internal/**")
                // 쿠키 기반 인증을 사용하지 않는 내부 요청의 CSRF 보호 비활성화
                .csrf(csrf -> csrf.disable())

                // client 인증 정보를 HTTP 세션에 저장하지 않는 무상태 요청 처리
                .sessionManagement(session ->
                        session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))

                .oauth2ResourceServer(oauth2 -> oauth2
                        .jwt(jwt -> jwt
                                .decoder(decoder)
                                // 사용자용 role 권한 변환 Bean의 자동 적용 방지
                                .jwtAuthenticationConverter(new JwtAuthenticationConverter()))
                        .authenticationEntryPoint(exceptionHandler::commenceServiceToken)
                        .accessDeniedHandler(exceptionHandler::handleServiceAccessDenied))
                .authorizeHttpRequests(auth -> auth
                        // 서버 내부 오류 전달 허용 (원래 오류 상태 유지)
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        // 세션 확인은 검증된 client_id가 gateway인 요청만 허용
                        .requestMatchers(HttpMethod.POST, "/internal/auth/sessions/verify")
                        .access((authentication, context) -> new AuthorizationDecision(
                                authentication.get() instanceof JwtAuthenticationToken token
                                        && token.isAuthenticated()
                                        && "gateway".equals(token.getToken().getClaimAsString("client_id"))
                        ))
                        .anyRequest().denyAll())
                // Bearer 토큰 누락과 호출 권한 부족에도 같은 내부 오류 응답 적용
                .exceptionHandling(exception -> exception
                        .authenticationEntryPoint(exceptionHandler::commenceServiceToken)
                        .accessDeniedHandler(exceptionHandler::handleServiceAccessDenied));
        return http.build();
    }
}

package com.skuad.user.global.security;

import com.skuad.user.global.exception.ErrorCode;
import com.skuad.user.global.exception.ErrorResponse;
import com.skuad.user.global.response.CommonResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

// Security 필터의 인증 실패와 권한 부족을 공통 JSON 오류 응답으로 반환
// Controller 진입 전 거부된 요청은 MVC 예외 처리 대신 이 핸들러에서 응답 작성
@Component
@RequiredArgsConstructor
public class SecurityExceptionHandler implements AuthenticationEntryPoint, AccessDeniedHandler {

    // Bearer 인증 안내 (인증 정보가 없는 요청)
    public static final String BEARER_CHALLENGE = "Bearer";
    // Bearer 인증 오류 안내 (유효하지 않은 토큰 또는 무효화된 세션)
    public static final String INVALID_TOKEN_CHALLENGE = BEARER_CHALLENGE + " error=\"invalid_token\"";

    // JSON 변환 도구: CommonResponse를 JSON 응답으로 변환
    private final ObjectMapper objectMapper;

    // 인증 실패의 401 응답과 토큰 미제공 또는 invalid_token에 따른 인증 헤더 반환
    @Override
    public void commence(
            HttpServletRequest request,
            HttpServletResponse response,
            AuthenticationException exception
    ) throws IOException {
        writeAuthenticationError(response, exception, ErrorCode.AUTH_ACCESS_TOKEN_INVALID);
    }

    // 내부 API의 백엔드 서비스 토큰 인증 실패 응답
    public void commenceServiceToken(
            HttpServletRequest request,
            HttpServletResponse response,
            AuthenticationException exception
    ) throws IOException {
        writeAuthenticationError(response, exception, ErrorCode.AUTH_SERVICE_TOKEN_INVALID);
    }

    // 토큰 인증 오류의 Bearer 헤더와 공통 401 응답 작성
    private void writeAuthenticationError(
            HttpServletResponse response,
            AuthenticationException exception,
            ErrorCode errorCode
    ) throws IOException {
        // OAuth2 예외라는 이유만으로 invalid_token으로 판단하지 않고 실제 오류 코드 확인
        String challenge = exception instanceof OAuth2AuthenticationException oauthException
                && OAuth2ErrorCodes.INVALID_TOKEN.equals(oauthException.getError().getErrorCode())
                ? INVALID_TOKEN_CHALLENGE
                : BEARER_CHALLENGE;
        response.setHeader(HttpHeaders.WWW_AUTHENTICATE, challenge);
        writeError(response, errorCode);
    }

    // 인증된 사용자의 접근 권한 부족에 대한 403 공통 응답
    @Override
    public void handle(
            HttpServletRequest request,
            HttpServletResponse response,
            AccessDeniedException exception
    ) throws IOException {
        // PENDING 계정 업무 접근 거부와 일반 권한 부족을 서로 다른 오류 코드로 구분
        var authentication = SecurityContextHolder.getContext().getAuthentication();
        ErrorCode errorCode = authentication instanceof JwtAuthenticationToken token
                && "PENDING".equals(token.getToken().getClaimAsString("status"))
                ? ErrorCode.AUTH_PASSWORD_CHANGE_REQUIRED
                : ErrorCode.AUTH_ACCESS_DENIED;
        writeError(response, errorCode);
    }

    // 내부 API의 호출 권한 부족 응답 (사용자 계정 상태 분기 제외)
    public void handleServiceAccessDenied(
            HttpServletRequest request,
            HttpServletResponse response,
            AccessDeniedException exception
    ) throws IOException {
        writeError(response, ErrorCode.AUTH_ACCESS_DENIED);
    }

    // 예외 원문을 제외한 HTTP 상태와 UTF-8 JSON 공통 실패 응답 작성
    private void writeError(HttpServletResponse response, ErrorCode errorCode) throws IOException {
        response.setStatus(errorCode.getStatus().value());
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        objectMapper.writeValue(
                response.getOutputStream(),
                CommonResponse.failure(ErrorResponse.of(errorCode))
        );
    }
}

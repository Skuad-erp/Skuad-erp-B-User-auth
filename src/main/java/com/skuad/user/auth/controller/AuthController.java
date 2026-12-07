package com.skuad.user.auth.controller;

import com.skuad.user.auth.dto.AuthResponse;
import com.skuad.user.auth.dto.LoginRequest;
import com.skuad.user.auth.service.AuthService;
import com.skuad.user.global.response.CommonResponse;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.headers.Header;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.ExampleObject;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

// 로그인 요청 검증과 서비스 호출, 공통 인증 결과 반환
@Tag(name = "인증", description = "로그인과 인증 토큰 발급")
@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {

    // 인증 서비스: 로그인 자격과 상태 확인 및 세션과 토큰 생성
    private final AuthService authService;

    // 사번 로그인: POST /api/auth/login
    @Operation(
            summary = "로그인 (사번, 비밀번호)",
            description = """
                    - Access 토큰 없이 호출하며 전달된 기존 Access 헤더는 무시
                    - ACTIVE와 PENDING 로그인 허용, 성공 시 새 세션과 인증 토큰 발급
                    - PENDING은 비밀번호 변경 화면, ACTIVE는 role에 해당하는 화면으로 이동
                    """
    )
    @ApiResponse(
            responseCode = "200",
            description = "로그인 성공과 인증 결과",
            useReturnTypeSchema = true,
            headers = @Header(
                    name = "Cache-Control",
                    description = "토큰 응답 캐시 방지",
                    schema = @Schema(type = "string", example = "no-store")
            ),
            content = @Content(
                    mediaType = "application/json",
                    examples = @ExampleObject(value = """
                            {"success":true,"data":{"tokenType":"Bearer","accessToken":"example-access-token",
                            "accessTokenExpiresAt":"2026-12-04T09:30:00Z","refreshToken":"example-refresh-token",
                            "refreshTokenExpiresAt":"2026-12-04T21:00:00Z","user":{"employeeNumber":"BR002",
                            "name":"정민수","role":"BRANCH_STAFF","tenancyType":"BRANCH","tenancyCode":"WH-BR-001",
                            "status":"ACTIVE","passwordChangeRequired":false}},"error":null}
                            """)
            )
    )
    @ApiResponse(
            responseCode = "400",
            description = "입력 검증 또는 요청 형식 오류",
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = {
                            @ExampleObject(name = "VALIDATION_ERROR", value = """
                                    {"success":false,"data":null,"error":{"code":"VALIDATION_ERROR",
                                    "message":"요청 값이 올바르지 않습니다.",
                                    "details":{"password":"비밀번호는 UTF-8 기준 72바이트 이하여야 합니다."}}}
                                    """),
                            @ExampleObject(name = "REQUEST_INVALID_FORMAT", value = """
                                    {"success":false,"data":null,"error":{"code":"REQUEST_INVALID_FORMAT",
                                    "message":"요청 형식이 올바르지 않습니다.","details":null}}
                                    """)
                    }
            )
    )
    @ApiResponse(
            responseCode = "401",
            description = "AUTH_LOGIN_FAILED: 사번 없음 또는 비밀번호 불일치",
            headers = @Header(name = "WWW-Authenticate", schema = @Schema(type = "string", example = "Bearer")),
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = @ExampleObject(value = """
                            {"success":false,"data":null,"error":{"code":"AUTH_LOGIN_FAILED",
                            "message":"사번 또는 비밀번호가 일치하지 않습니다.","details":null}}
                            """)
            )
    )
    @ApiResponse(
            responseCode = "403",
            description = "AUTH_ACCOUNT_SUSPENDED: 비밀번호가 일치하는 정지 계정",
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = @ExampleObject(value = """
                            {"success":false,"data":null,"error":{"code":"AUTH_ACCOUNT_SUSPENDED",
                            "message":"비활성 계정입니다. 관리자에게 문의해 주세요.","details":null}}
                            """)
            )
    )
    @PostMapping(
            value = "/login",
            consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    public CommonResponse<AuthResponse> login(@Valid @RequestBody LoginRequest request) {
        return CommonResponse.success(authService.login(request));
    }
}

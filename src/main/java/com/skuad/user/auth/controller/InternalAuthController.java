package com.skuad.user.auth.controller;

import com.skuad.user.auth.dto.SessionVerificationRequest;
import com.skuad.user.auth.dto.SessionVerificationResponse;
import com.skuad.user.auth.service.SessionVerificationService;
import com.skuad.user.global.response.CommonResponse;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.headers.Header;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.ExampleObject;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

// 내부 인증 API의 요청 검증과 공통 응답 반환
@Tag(name = "내부 인증", description = "Gateway용 로그인 세션 확인")
@RestController
@RequestMapping("/internal/auth")
@RequiredArgsConstructor
public class InternalAuthController {

    // 세션 확인 서비스: 소유자, 계정 상태와 만료 시각 판정
    private final SessionVerificationService sessionVerificationService;

    // 로그인 세션 확인: POST /internal/auth/sessions/verify
    @Operation(
            summary = "로그인 세션 확인",
            description = "호출자는 gateway, 토큰의 aud는 user-auth. 세션이 유효하지 않아도 200으로 확인 결과 반환",
            security = @SecurityRequirement(name = "serviceBearerAuth")
    )
    @ApiResponse(
            responseCode = "200",
            description = "세션 유효 여부와 고정 만료 시각",
            useReturnTypeSchema = true,
            content = @Content(
                    mediaType = "application/json",
                    examples = {
                            @ExampleObject(name = "유효 세션", value = """
                                    {"success":true,"data":{"valid":true,"expiresAt":"2026-12-10T21:00:00Z"},"error":null}
                                    """),
                            @ExampleObject(name = "무효 세션", value = """
                                    {"success":true,"data":{"valid":false,"expiresAt":null},"error":null}
                                    """)
                    }
            )
    )
    @ApiResponse(
            responseCode = "400",
            description = "요청값 검증 또는 요청 형식 오류",
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = {
                            @ExampleObject(name = "VALIDATION_ERROR", value = """
                                    {"success":false,"data":null,"error":{"code":"VALIDATION_ERROR",
                                    "message":"요청 값이 올바르지 않습니다.","details":{"sid":"세션 ID는 0보다 커야 합니다."}}}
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
            description = "백엔드 서비스 토큰 누락 또는 오류",
            headers = @Header(
                    name = "WWW-Authenticate",
                    schema = @Schema(type = "string", example = "Bearer error=\"invalid_token\"")
            ),
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = @ExampleObject(value = """
                            {"success":false,"data":null,"error":{"code":"AUTH_SERVICE_TOKEN_INVALID",
                            "message":"서비스 인증 정보가 유효하지 않습니다.","details":null}}
                            """)
            )
    )
    @ApiResponse(
            responseCode = "403",
            description = "허용 호출자 외 서비스의 요청",
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = @ExampleObject(value = """
                            {"success":false,"data":null,"error":{"code":"AUTH_ACCESS_DENIED",
                            "message":"접근 권한이 없습니다.","details":null}}
                            """)
            )
    )
    @PostMapping("/sessions/verify")
    public CommonResponse<SessionVerificationResponse> verify(
            @Valid @RequestBody SessionVerificationRequest request
    ) {
        return CommonResponse.success(sessionVerificationService.verify(request));
    }
}

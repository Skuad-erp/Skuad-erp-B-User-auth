package com.skuad.user.auth.controller;

import com.skuad.user.auth.dto.AuthResponse;
import com.skuad.user.auth.dto.LoginRequest;
import com.skuad.user.auth.dto.PasswordChangeRequest;
import com.skuad.user.auth.dto.RefreshRequest;
import com.skuad.user.auth.service.AuthService;
import com.skuad.user.global.response.CommonResponse;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.headers.Header;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.ExampleObject;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.MediaType;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

// 앱 인증 API (Refresh 토큰은 본문으로 전달)
@Tag(name = "인증 (앱)", description = "로그인, 토큰 재발급, 로그아웃, 비밀번호 변경 (Refresh 토큰 본문 전달)")
@RestController
@RequestMapping("/api/auth/app")
@RequiredArgsConstructor
public class AppAuthController {

    // 인증 서비스: 로그인 자격과 상태 확인 및 세션과 토큰 생성
    private final AuthService authService;

    // 본인 비밀번호 변경: PATCH /api/auth/app/password
    @Operation(
            summary = "본인 비밀번호 변경 (현재 비밀번호, 새 비밀번호)",
            description = """
                    - 본인의 유효한 Access 토큰 필요, ACTIVE와 PENDING 허용
                    - 성공 시 모든 기존 세션 삭제와 새 인증 토큰 발급, 응답의 토큰으로 교체
                    - PENDING은 ACTIVE로 전환하고 비밀번호 변경 의무 해제
                    """,
            security = @SecurityRequirement(name = "bearerAuth")
    )
    @ApiResponse(
            responseCode = "200",
            description = "비밀번호 변경 성공과 새 인증 결과",
            useReturnTypeSchema = true,
            headers = @Header(name = "Cache-Control", schema = @Schema(type = "string", example = "no-store")),
            content = @Content(
                    mediaType = "application/json",
                    examples = @ExampleObject(value = """
                            {"success":true,"data":{"tokenType":"Bearer","accessToken":"new-access-token",
                            "accessTokenExpiresAt":"2026-12-08T09:30:00Z","refreshToken":"new-refresh-token",
                            "refreshTokenExpiresAt":"2026-12-08T21:00:00Z","user":{"employeeNumber":"BR002",
                            "name":"정민수","role":"BRANCH_STAFF","tenancyType":"BRANCH","tenancyCode":"WH-BR-001",
                            "status":"ACTIVE","passwordChangeRequired":false}},"error":null}
                            """)
            )
    )
    @ApiResponse(
            responseCode = "400",
            description = "입력 검증, 확인값 불일치, 현재 비밀번호 불일치/재사용",
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = {
                            @ExampleObject(name = "VALIDATION_ERROR", value = """
                                    {"success":false,"data":null,"error":{"code":"VALIDATION_ERROR",
                                    "message":"요청 값이 올바르지 않습니다.",
                                    "details":{"newPasswordConfirm":"새 비밀번호가 일치하지 않습니다."}}}
                                    """),
                            @ExampleObject(name = "AUTH_CURRENT_PASSWORD_MISMATCH", value = """
                                    {"success":false,"data":null,"error":{"code":"AUTH_CURRENT_PASSWORD_MISMATCH",
                                    "message":"현재 비밀번호가 일치하지 않습니다.","details":null}}
                                    """),
                            @ExampleObject(name = "AUTH_PASSWORD_SAME_AS_CURRENT", value = """
                                    {"success":false,"data":null,"error":{"code":"AUTH_PASSWORD_SAME_AS_CURRENT",
                                    "message":"현재 비밀번호와 다른 비밀번호를 입력해 주세요.","details":null}}
                                    """),
                            @ExampleObject(name = "REQUEST_INVALID_FORMAT", value = """
                                    {"success":false,"data":null,"error":{"code":"REQUEST_INVALID_FORMAT",
                                    "message":"요청 형식이 올바르지 않습니다.","details":null}}
                                    """
                            )
                    }
            )
    )
    @ApiResponse(
            responseCode = "401",
            description = "AUTH_ACCESS_TOKEN_INVALID: Access 토큰 누락 또는 오류, 만료되거나 삭제된 세션",
            headers = @Header(
                    name = "WWW-Authenticate",
                    schema = @Schema(type = "string", example = "Bearer error=\"invalid_token\"")
            ),
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = @ExampleObject(value = """
                            {"success":false,"data":null,"error":{"code":"AUTH_ACCESS_TOKEN_INVALID",
                            "message":"인증이 필요합니다. 다시 로그인해 주세요.","details":null}}
                            """)
            )
    )
    @ApiResponse(
            responseCode = "403",
            description = "AUTH_ACCOUNT_SUSPENDED: 처리 중 재확인한 계정이 SUSPENDED인 경우",
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = @ExampleObject(value = """
                            {"success":false,"data":null,"error":{"code":"AUTH_ACCOUNT_SUSPENDED",
                            "message":"비활성 계정입니다. 관리자에게 문의해 주세요.","details":null}}
                            """)
            )
    )
    @PatchMapping(
            value = "/password",
            consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    public CommonResponse<AuthResponse> changePassword(
            @Parameter(hidden = true) @AuthenticationPrincipal Jwt jwt,
            @Valid @RequestBody PasswordChangeRequest request
    ) {
        return CommonResponse.success(authService.changePassword(
                jwt.getSubject(),
                ((Number) jwt.getClaim("sid")).longValue(),
                request
        ));
    }

    // 사번 로그인: POST /api/auth/app/login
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

    // 토큰 재발급: POST /api/auth/app/refresh
    @Operation(
            summary = "토큰 재발급 (Refresh 토큰)",
            description = """
                    - Access 토큰 없이 호출하며 전달된 기존 Access 헤더는 무시
                    - 현재 사용자 정보로 Access 토큰과 Refresh 토큰 교체, ACTIVE와 PENDING 허용
                    - sid와 세션 만료 시각 유지, 같은 Refresh 토큰의 동시 사용은 한 요청만 성공
                    """
    )
    @ApiResponse(
            responseCode = "200",
            description = "새 인증 결과, 기존 Refresh 토큰 사용 불가",
            useReturnTypeSchema = true,
            headers = @Header(name = "Cache-Control", schema = @Schema(type = "string", example = "no-store")),
            content = @Content(examples = @ExampleObject(value = """
                    {"success":true,"data":{"tokenType":"Bearer","accessToken":"new-access-token",
                    "accessTokenExpiresAt":"2026-12-04T10:00:00Z","refreshToken":"new-refresh-token",
                    "refreshTokenExpiresAt":"2026-12-04T21:00:00Z","user":{"employeeNumber":"BR002",
                    "name":"정민수","role":"BRANCH_STAFF","tenancyType":"BRANCH","tenancyCode":"WH-BR-001",
                    "status":"ACTIVE","passwordChangeRequired":false}},"error":null}
                    """))
    )
    @ApiResponse(
            responseCode = "400",
            description = "입력 검증 또는 요청 형식 오류",
            content = @Content(
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = {
                            @ExampleObject(name = "VALIDATION_ERROR", value = """
                                    {"success":false,"data":null,"error":{"code":"VALIDATION_ERROR",
                                    "message":"요청 값이 올바르지 않습니다.","details":{"refreshToken":"Refresh 토큰을 입력해 주세요."}}}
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
            description = "AUTH_REFRESH_TOKEN_INVALID: 토큰 불일치, 이미 교체된 토큰, 삭제된 세션 또는 세션 만료",
            headers = @Header(name = "WWW-Authenticate", schema = @Schema(type = "string", example = "Bearer")),
            content = @Content(
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = @ExampleObject(value = """
                            {"success":false,"data":null,"error":{"code":"AUTH_REFRESH_TOKEN_INVALID",
                            "message":"로그인이 만료되었습니다. 다시 로그인해 주세요.","details":null}}
                            """)
            )
    )
    @ApiResponse(
            responseCode = "403",
            description = "AUTH_ACCOUNT_SUSPENDED: Refresh 토큰 검증 후 확인한 계정이 SUSPENDED인 경우",
            content = @Content(
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = @ExampleObject(value = """
                            {"success":false,"data":null,"error":{"code":"AUTH_ACCOUNT_SUSPENDED",
                            "message":"비활성 계정입니다. 관리자에게 문의해 주세요.","details":null}}
                            """)
            )
    )
    @PostMapping(
            value = "/refresh",
            consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    public CommonResponse<AuthResponse> refresh(@Valid @RequestBody RefreshRequest request) {
        return CommonResponse.success(authService.refresh(request));
    }

    // 현재 세션 로그아웃: POST /api/auth/app/logout
    @Operation(
            summary = "로그아웃 (현재 로그인 세션)",
            description = """
                    - 유효한 Access 토큰 필요, ACTIVE와 PENDING 허용, 요청 본문 없음
                    - 현재 sid의 세션만 삭제, 다른 로그인 세션 유지
                    - 200 응답 후 기기의 토큰과 사용자 정보 삭제. 통신 오류 또는 5xx 응답 시 유지 후 재시도
                    - 401은 로그아웃 성공이 아님. 재발급 후 새 Access 토큰으로 재요청
                    - 재발급 401 AUTH_REFRESH_TOKEN_INVALID 응답 시 인증 정보 삭제와 로그인 화면 이동, 통신 오류 또는 5xx 응답 시 유지
                    """,
            security = @SecurityRequirement(name = "bearerAuth")
    )
    @ApiResponse(
            responseCode = "200",
            description = "현재 세션 삭제 완료",
            useReturnTypeSchema = true,
            content = @Content(examples = @ExampleObject(value = "{\"success\":true,\"data\":null,\"error\":null}"))
    )
    @ApiResponse(
            responseCode = "401",
            description = "AUTH_ACCESS_TOKEN_INVALID: 무효한 Access 토큰 또는 세션",
            headers = @Header(
                    name = "WWW-Authenticate",
                    schema = @Schema(type = "string", example = "Bearer error=\"invalid_token\"")
            ),
            content = @Content(
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = @ExampleObject(value = """
                            {"success":false,"data":null,"error":{"code":"AUTH_ACCESS_TOKEN_INVALID",
                            "message":"인증이 필요합니다. 다시 로그인해 주세요.","details":null}}
                            """)
            )
    )
    @PostMapping(value = "/logout", produces = MediaType.APPLICATION_JSON_VALUE)
    public CommonResponse<Void> logout(@Parameter(hidden = true) @AuthenticationPrincipal Jwt jwt) {
        authService.logout(jwt.getSubject(), ((Number) jwt.getClaim("sid")).longValue());
        return CommonResponse.noData();
    }
}

package com.skuad.user.auth.controller;

import com.skuad.user.auth.cookie.RefreshTokenCookie;
import com.skuad.user.auth.dto.AuthResponse;
import com.skuad.user.auth.dto.LoginRequest;
import com.skuad.user.auth.dto.PasswordChangeRequest;
import com.skuad.user.auth.dto.RefreshRequest;
import com.skuad.user.auth.dto.WebAuthResponse;
import com.skuad.user.auth.service.AuthService;
import com.skuad.user.global.exception.BusinessException;
import com.skuad.user.global.exception.ErrorCode;
import com.skuad.user.global.response.CommonResponse;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.enums.ParameterIn;
import io.swagger.v3.oas.annotations.headers.Header;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.ExampleObject;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

// 웹 인증 API (Refresh 토큰은 쿠키로 전달)
@Tag(name = "인증 (웹)", description = "로그인, 토큰 재발급, 로그아웃, 비밀번호 변경 (Refresh 토큰 쿠키 전달)")
@RestController
@RequestMapping("/api/auth/web")
@RequiredArgsConstructor
public class WebAuthController {

    // 클라이언트 구분 헤더: 웹 인증 API 요청에 필요한 헤더 (클라이언트 증명 용도 X)
    private static final String CLIENT_HEADER = "X-Client";

    // 웹 클라이언트 구분 헤더의 허용 값
    private static final String WEB_CLIENT = "web";

    // 인증 서비스: 앱 인증 API와 같은 로그인, 세션 회전과 삭제 처리
    private final AuthService authService;

    // Refresh 쿠키: 발급, 교체와 삭제의 공통 속성
    private final RefreshTokenCookie refreshTokenCookie;

    // 웹 로그인: POST /api/auth/web/login
    @Operation(
            summary = "웹 로그인 (사번, 비밀번호)",
            description = """
                    - X-Client: web 헤더 필수, Access 토큰 없이 호출하며 전달된 기존 Access 헤더는 무시
                    - 성공 시 Refresh 토큰은 HttpOnly 쿠키로 발급하고 본문에서 제외
                    - 401, 403 응답은 쿠키를 변경하지 않음
                    """
    )
    @ApiResponse(
            responseCode = "200",
            description = "로그인 성공과 웹 인증 결과, Refresh 쿠키 발급",
            useReturnTypeSchema = true,
            headers = {
                    @Header(
                            name = "Set-Cookie",
                            description = "Refresh 토큰 쿠키 발급",
                            schema = @Schema(type = "string", example = "skuad_refresh_token=example-refresh-token; "
                                    + "Path=/api/auth/web; Max-Age=43200; Expires=Fri, 04 Dec 2026 21:00:00 GMT; "
                                    + "Secure; HttpOnly; SameSite=Strict")
                    ),
                    @Header(name = "Cache-Control", schema = @Schema(type = "string", example = "no-store"))
            },
            content = @Content(
                    mediaType = "application/json",
                    examples = @ExampleObject(value = """
                            {"success":true,"data":{"tokenType":"Bearer","accessToken":"example-access-token",
                            "accessTokenExpiresAt":"2026-12-04T09:30:00Z","refreshTokenExpiresAt":"2026-12-04T21:00:00Z",
                            "user":{"employeeNumber":"BR002","name":"정민수","role":"BRANCH_STAFF","tenancyType":"BRANCH",
                            "tenancyCode":"WH-BR-001","status":"ACTIVE","passwordChangeRequired":false}},"error":null}
                            """)
            )
    )
    @ApiResponse(
            responseCode = "400",
            description = "X-Client 헤더 누락 또는 다른 값, 입력 검증 또는 요청 형식 오류",
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = {
                            @ExampleObject(name = "REQUEST_INVALID_FORMAT", value = """
                                    {"success":false,"data":null,"error":{"code":"REQUEST_INVALID_FORMAT",
                                    "message":"요청 형식이 올바르지 않습니다.","details":null}}
                                    """),
                            @ExampleObject(name = "VALIDATION_ERROR", value = """
                                    {"success":false,"data":null,"error":{"code":"VALIDATION_ERROR",
                                    "message":"요청 값이 올바르지 않습니다.",
                                    "details":{"password":"비밀번호는 UTF-8 기준 72바이트 이하여야 합니다."}}}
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
    public ResponseEntity<CommonResponse<WebAuthResponse>> login(
            @Parameter(description = "클라이언트 구분 헤더 (웹 인증 API 필수, web 고정)", example = "web", required = true)
            @RequestHeader(CLIENT_HEADER) String client,
            @Valid @RequestBody LoginRequest request
    ) {
        requireWebClient(client);
        return withRefreshCookie(authService.login(request));
    }

    // 웹 토큰 재발급: POST /api/auth/web/refresh
    @Operation(
            summary = "웹 토큰 재발급 (Refresh 쿠키)",
            description = """
                    - X-Client: web 헤더 필수, Access 토큰 없이 호출하며 전달된 기존 Access 헤더는 무시
                    - 요청 본문 없음, Refresh 토큰은 쿠키에서만 읽음
                    - 로그인 응답으로 발급된 쿠키를 브라우저가 자동 전송
                    - 성공 시 Refresh 쿠키 교체, sid와 세션 만료 시각 유지
                    - 401, 403 응답은 쿠키를 변경하지 않음 (동시 재발급으로 받은 새 쿠키 보호)
                    """,
            parameters = @Parameter(
                    in = ParameterIn.COOKIE,
                    name = RefreshTokenCookie.NAME,
                    required = true,
                    description = "Refresh 토큰 쿠키 (로그인 응답으로 발급, 브라우저가 자동 전송)",
                    schema = @Schema(type = "string")
            )
    )
    @ApiResponse(
            responseCode = "200",
            description = "새 웹 인증 결과, Refresh 쿠키 교체",
            useReturnTypeSchema = true,
            headers = {
                    @Header(
                            name = "Set-Cookie",
                            description = "새 Refresh 토큰 쿠키",
                            schema = @Schema(type = "string", example = "skuad_refresh_token=example-refresh-token; "
                                    + "Path=/api/auth/web; Max-Age=43200; Expires=Fri, 04 Dec 2026 21:00:00 GMT; "
                                    + "Secure; HttpOnly; SameSite=Strict")
                    ),
                    @Header(name = "Cache-Control", schema = @Schema(type = "string", example = "no-store"))
            },
            content = @Content(
                    mediaType = "application/json",
                    examples = @ExampleObject(value = """
                            {"success":true,"data":{"tokenType":"Bearer","accessToken":"new-access-token",
                            "accessTokenExpiresAt":"2026-12-04T10:00:00Z","refreshTokenExpiresAt":"2026-12-04T21:00:00Z",
                            "user":{"employeeNumber":"BR002","name":"정민수","role":"BRANCH_STAFF","tenancyType":"BRANCH",
                            "tenancyCode":"WH-BR-001","status":"ACTIVE","passwordChangeRequired":false}},"error":null}
                            """)
            )
    )
    @ApiResponse(
            responseCode = "400",
            description = "REQUEST_INVALID_FORMAT: X-Client 헤더 누락 또는 다른 값",
            content = @Content(
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = @ExampleObject(value = """
                            {"success":false,"data":null,"error":{"code":"REQUEST_INVALID_FORMAT",
                            "message":"요청 형식이 올바르지 않습니다.","details":null}}
                            """)
            )
    )
    @ApiResponse(
            responseCode = "401",
            description = "AUTH_REFRESH_TOKEN_INVALID: 쿠키 누락, 토큰 불일치, 이미 교체된 토큰, 삭제되거나 만료된 세션. 쿠키 변경 없음",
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
            description = "AUTH_ACCOUNT_SUSPENDED: Refresh 토큰 검증 후 확인한 계정이 SUSPENDED인 경우. 쿠키 변경 없음",
            content = @Content(
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = @ExampleObject(value = """
                            {"success":false,"data":null,"error":{"code":"AUTH_ACCOUNT_SUSPENDED",
                            "message":"비활성 계정입니다. 관리자에게 문의해 주세요.","details":null}}
                            """)
            )
    )
    @PostMapping(value = "/refresh", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<CommonResponse<WebAuthResponse>> refresh(
            @Parameter(description = "클라이언트 구분 헤더 (웹 인증 API 필수, web 고정)", example = "web", required = true)
            @RequestHeader(CLIENT_HEADER) String client,
            @Parameter(hidden = true) @CookieValue(name = RefreshTokenCookie.NAME, required = false) String refreshToken
    ) {
        requireWebClient(client);
        // 쿠키 누락과 빈 값은 요청 형식 오류가 아닌 재발급 실패로 처리
        if (!StringUtils.hasText(refreshToken)) {
            throw new BusinessException(ErrorCode.AUTH_REFRESH_TOKEN_INVALID);
        }
        return withRefreshCookie(authService.refresh(new RefreshRequest(refreshToken)));
    }

    // 웹 로그아웃: POST /api/auth/web/logout
    @Operation(
            summary = "웹 로그아웃 (현재 로그인 세션)",
            description = """
                    - X-Client: web 헤더와 유효한 Access 토큰 필요, ACTIVE와 PENDING 허용, 요청 본문 없음
                    - 현재 sid의 세션만 삭제하고 성공 시 Refresh 쿠키 삭제
                    - 401은 로그아웃 성공이 아님, 쿠키 변경 없음. 재발급 후 새 Access 토큰으로 재요청
                    """,
            security = @SecurityRequirement(name = "bearerAuth")
    )
    @ApiResponse(
            responseCode = "200",
            description = "현재 세션 삭제 완료, Refresh 쿠키 삭제",
            useReturnTypeSchema = true,
            headers = @Header(
                    name = "Set-Cookie",
                    description = "Refresh 토큰 쿠키 삭제",
                    schema = @Schema(type = "string", example = "skuad_refresh_token=; Path=/api/auth/web; Max-Age=0; "
                            + "Expires=Thu, 01 Jan 1970 00:00:00 GMT; Secure; HttpOnly; SameSite=Strict")
            ),
            content = @Content(examples = @ExampleObject(value = "{\"success\":true,\"data\":null,\"error\":null}"))
    )
    @ApiResponse(
            responseCode = "400",
            description = "REQUEST_INVALID_FORMAT: X-Client 헤더 누락 또는 다른 값",
            content = @Content(
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = @ExampleObject(value = """
                            {"success":false,"data":null,"error":{"code":"REQUEST_INVALID_FORMAT",
                            "message":"요청 형식이 올바르지 않습니다.","details":null}}
                            """)
            )
    )
    @ApiResponse(
            responseCode = "401",
            description = "AUTH_ACCESS_TOKEN_INVALID: 무효한 Access 토큰 또는 세션. 쿠키 변경 없음",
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
    public ResponseEntity<CommonResponse<Void>> logout(
            @Parameter(description = "클라이언트 구분 헤더 (웹 인증 API 필수, web 고정)", example = "web", required = true)
            @RequestHeader(CLIENT_HEADER) String client,
            @Parameter(hidden = true) @AuthenticationPrincipal Jwt jwt
    ) {
        requireWebClient(client);
        authService.logout(jwt.getSubject(), ((Number) jwt.getClaim("sid")).longValue());
        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, refreshTokenCookie.expire().toString())
                .body(CommonResponse.noData());
    }

    // 웹 본인 비밀번호 변경: PATCH /api/auth/web/password
    @Operation(
            summary = "웹 본인 비밀번호 변경 (현재 비밀번호, 새 비밀번호)",
            description = """
                    - X-Client: web 헤더와 본인의 유효한 Access 토큰 필요, ACTIVE와 PENDING 허용
                    - 성공 시 모든 기존 세션 삭제와 새 인증 토큰 발급, 새 Refresh 쿠키로 교체
                    - 실패 응답은 쿠키를 변경하지 않음
                    """,
            security = @SecurityRequirement(name = "bearerAuth")
    )
    @ApiResponse(
            responseCode = "200",
            description = "비밀번호 변경 성공과 새 웹 인증 결과, Refresh 쿠키 교체",
            useReturnTypeSchema = true,
            headers = {
                    @Header(
                            name = "Set-Cookie",
                            description = "새 Refresh 토큰 쿠키",
                            schema = @Schema(type = "string", example = "skuad_refresh_token=example-refresh-token; "
                                    + "Path=/api/auth/web; Max-Age=43200; Expires=Fri, 04 Dec 2026 21:00:00 GMT; "
                                    + "Secure; HttpOnly; SameSite=Strict")
                    ),
                    @Header(name = "Cache-Control", schema = @Schema(type = "string", example = "no-store"))
            },
            content = @Content(
                    mediaType = "application/json",
                    examples = @ExampleObject(value = """
                            {"success":true,"data":{"tokenType":"Bearer","accessToken":"new-access-token",
                            "accessTokenExpiresAt":"2026-12-08T09:30:00Z","refreshTokenExpiresAt":"2026-12-08T21:00:00Z",
                            "user":{"employeeNumber":"BR002","name":"정민수","role":"BRANCH_STAFF","tenancyType":"BRANCH",
                            "tenancyCode":"WH-BR-001","status":"ACTIVE","passwordChangeRequired":false}},"error":null}
                            """)
            )
    )
    @ApiResponse(
            responseCode = "400",
            description = "X-Client 헤더 오류, 입력 검증, 확인값 불일치, 현재 비밀번호 불일치/재사용. 쿠키 변경 없음",
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = {
                            @ExampleObject(name = "REQUEST_INVALID_FORMAT", value = """
                                    {"success":false,"data":null,"error":{"code":"REQUEST_INVALID_FORMAT",
                                    "message":"요청 형식이 올바르지 않습니다.","details":null}}
                                    """),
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
                                    """)
                    }
            )
    )
    @ApiResponse(
            responseCode = "401",
            description = "AUTH_ACCESS_TOKEN_INVALID: Access 토큰 누락 또는 오류, 만료되거나 삭제된 세션. 쿠키 변경 없음",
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
    @ApiResponse(
            responseCode = "403",
            description = "AUTH_ACCOUNT_SUSPENDED: 처리 중 재확인한 계정이 SUSPENDED인 경우. 쿠키 변경 없음",
            content = @Content(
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
    public ResponseEntity<CommonResponse<WebAuthResponse>> changePassword(
            @Parameter(description = "클라이언트 구분 헤더 (웹 인증 API 필수, web 고정)", example = "web", required = true)
            @RequestHeader(CLIENT_HEADER) String client,
            @Parameter(hidden = true) @AuthenticationPrincipal Jwt jwt,
            @Valid @RequestBody PasswordChangeRequest request
    ) {
        requireWebClient(client);
        return withRefreshCookie(authService.changePassword(
                jwt.getSubject(),
                ((Number) jwt.getClaim("sid")).longValue(),
                request
        ));
    }

    // X-Client 헤더 값 검사: 다른 값은 서비스 호출 전 요청 형식 오류로 거부
    private void requireWebClient(String client) {
        if (!WEB_CLIENT.equals(client)) {
            throw new BusinessException(ErrorCode.REQUEST_INVALID_FORMAT);
        }
    }

    // 성공 응답: Refresh 토큰은 쿠키로 발급하고 본문에서 제외 (실패 응답은 GlobalExceptionHandler가 쿠키 없이 반환)
    private ResponseEntity<CommonResponse<WebAuthResponse>> withRefreshCookie(AuthResponse auth) {
        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE,
                        refreshTokenCookie.issue(auth.refreshToken(), auth.refreshTokenExpiresAt()).toString())
                .body(CommonResponse.success(WebAuthResponse.from(auth)));
    }
}

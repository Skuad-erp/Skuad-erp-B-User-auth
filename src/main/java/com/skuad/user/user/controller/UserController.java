package com.skuad.user.user.controller;

import com.skuad.user.global.response.CommonResponse;
import com.skuad.user.global.response.ListResponse;
import com.skuad.user.user.dto.UserDetailResponse;
import com.skuad.user.user.dto.UserSearchRequest;
import com.skuad.user.user.dto.UserSummaryResponse;
import com.skuad.user.user.service.UserQueryService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.headers.Header;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.ExampleObject;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springdoc.core.annotations.ParameterObject;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

// 본인 정보와 ADMIN 전용 사용자 관리 API
@Tag(name = "사용자 관리", description = "본인 정보와 ADMIN의 사용자 조회 및 관리")
@RestController
@RequestMapping("/api/users")
@RequiredArgsConstructor
public class UserController {

    // 사용자 조회 서비스: 본인 정보와 조건별 사용자 조회
    private final UserQueryService userQueryService;

    // 본인 정보 조회: GET /api/users/me
    @Operation(
            summary = "본인 정보 조회",
            description = """
                    - ACTIVE 본인만 허용, Access 토큰의 sub로 식별
                    - 날짜는 서울 기준, 없는 직급과 로그인 및 비밀번호 변경 이력은 null 반환
                    - 소속 이름은 Inventory 소속 목록의 비활성 포함 옵션으로 표시
                    """,
            security = @SecurityRequirement(name = "bearerAuth")
    )
    @ApiResponse(
            responseCode = "200",
            description = "본인 정보 조회 성공",
            useReturnTypeSchema = true,
            content = @Content(
                    mediaType = "application/json",
                    examples = @ExampleObject(value = """
                            {"success":true,"data":{"employeeNumber":"BR002","name":"정민수","position":null,
                            "role":"BRANCH_STAFF","tenancyType":"BRANCH","tenancyCode":"WH-BR-001","status":"ACTIVE",
                            "createdAt":"2026-12-16","lastLoginAt":null,"passwordChangedAt":null,
                            "passwordChangeRequired":false},"error":null}
                            """)
            )
    )
    @ApiResponse(
            responseCode = "401",
            description = "AUTH_ACCESS_TOKEN_INVALID: Access 토큰 누락 또는 오류",
            headers = @Header(name = "WWW-Authenticate", schema = @Schema(type = "string", example = "Bearer")),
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
            description = "AUTH_PASSWORD_CHANGE_REQUIRED: PENDING 계정",
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = {
                            @ExampleObject(name = "AUTH_PASSWORD_CHANGE_REQUIRED", value = """
                                    {"success":false,"data":null,"error":{"code":"AUTH_PASSWORD_CHANGE_REQUIRED",
                                    "message":"비밀번호를 변경한 후 이용해 주세요.","details":null}}
                                    """)
                    }
            )
    )
    @ApiResponse(
            responseCode = "404",
            description = "USER_NOT_FOUND: 대상 사번 없음",
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = @ExampleObject(value = """
                            {"success":false,"data":null,"error":{"code":"USER_NOT_FOUND","message":"사용자를 찾을 수 없습니다.",
                            "details":null}}
                            """)
            )
    )
    @GetMapping("/me")
    public CommonResponse<UserDetailResponse> getMe(@Parameter(hidden = true) @AuthenticationPrincipal Jwt jwt) {
        return CommonResponse.success(      // 3. 공통 성공 응답 반환
                userQueryService.getMe(     // 2. 사번으로 본인 정보 조회
                        jwt.getSubject()    // 1. 인증된 사용자의 사번 조회 (서버에서 검증한 Access 토큰을 기준으로 본인을 식별)
                )
        );
    }

    // 사용자 목록 조회: GET /api/users
    @Operation(
            summary = "사용자 목록 조회",
            description = """
                    - ACTIVE ADMIN만 허용
                    - 검색어는 이름 또는 사번의 부분 일치, 필터끼리는 AND 적용
                    - 기본 사번 오름차순, 다른 정렬의 동일 값에는 사번 오름차순 적용
                    - 범위 밖 페이지는 빈 items와 실제 totalCount, totalPages 반환
                    """,
            security = @SecurityRequirement(name = "bearerAuth")
    )
    @ApiResponse(
            responseCode = "200",
            description = "사용자 목록 조회 성공",
            useReturnTypeSchema = true,
            content = @Content(
                    mediaType = "application/json",
                    examples = @ExampleObject(value = """
                            {"success":true,"data":{"items":[{"employeeNumber":"BR002","name":"정민수",
                            "tenancyCode":"WH-BR-001","role":"BRANCH_STAFF","status":"ACTIVE","createdAt":"2026-12-16"}],
                            "totalCount":1,"totalPages":1},"error":null}
                            """)
            )
    )
    @ApiResponse(
            responseCode = "400",
            description = "VALIDATION_ERROR: 길이, 허용값과 페이지 범위 위반, REQUEST_INVALID_FORMAT: 숫자 변환 실패",
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = {
                            @ExampleObject(name = "VALIDATION_ERROR", value = """
                                    {"success":false,"data":null,"error":{"code":"VALIDATION_ERROR","message":"요청 값이 올바르지 않습니다.",
                                    "details":{"page":"페이지 번호는 1 이상이어야 합니다."}}}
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
            description = "AUTH_ACCESS_TOKEN_INVALID: Access 토큰 누락 또는 오류",
            headers = @Header(name = "WWW-Authenticate", schema = @Schema(type = "string", example = "Bearer")),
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
            description = "AUTH_PASSWORD_CHANGE_REQUIRED: PENDING 계정, AUTH_ACCESS_DENIED: ADMIN 외 역할",
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = {
                            @ExampleObject(name = "AUTH_PASSWORD_CHANGE_REQUIRED", value = """
                                    {"success":false,"data":null,"error":{"code":"AUTH_PASSWORD_CHANGE_REQUIRED",
                                    "message":"비밀번호를 변경한 후 이용해 주세요.","details":null}}
                                    """),
                            @ExampleObject(name = "AUTH_ACCESS_DENIED", value = """
                                    {"success":false,"data":null,"error":{"code":"AUTH_ACCESS_DENIED","message":"접근 권한이 없습니다.",
                                    "details":null}}
                                    """)
                    }
            )
    )
    @GetMapping
    public CommonResponse<ListResponse<UserSummaryResponse>> search(
            // 사용자 목록 조회에 필요한 검색/필터/정렬/페이지 조건을 하나의 요청 DTO로 관리하는 객체
            @Valid @ModelAttribute @ParameterObject UserSearchRequest request
    ) {
        return CommonResponse.success(              // 2. 공통 성공 응답 반환
                userQueryService.search(request)    // 1. 검색/필터/정렬/페이지 조건에 따른 사용자 목록 조회
        );
    }

    // 사용자 상세 조회: GET /api/users/{employeeNumber}
    @Operation(
            summary = "사용자 상세 조회",
            description = """
                    - ACTIVE ADMIN만 허용
                    - 날짜는 서울 기준, 없는 직급과 로그인 및 비밀번호 변경 이력은 null 반환
                    - 소속 이름은 Inventory 소속 목록의 비활성 포함 옵션으로 표시
                    """,
            security = @SecurityRequirement(name = "bearerAuth")
    )
    @ApiResponse(
            responseCode = "200",
            description = "사용자 상세 조회 성공",
            useReturnTypeSchema = true,
            content = @Content(
                    mediaType = "application/json",
                    examples = @ExampleObject(value = """
                            {"success":true,"data":{"employeeNumber":"BR002","name":"정민수","position":null,
                            "role":"BRANCH_STAFF","tenancyType":"BRANCH","tenancyCode":"WH-BR-001","status":"ACTIVE",
                            "createdAt":"2026-12-16","lastLoginAt":null,"passwordChangedAt":null,
                            "passwordChangeRequired":false},"error":null}
                            """)
            )
    )
    @ApiResponse(
            responseCode = "401",
            description = "AUTH_ACCESS_TOKEN_INVALID: Access 토큰 누락 또는 오류",
            headers = @Header(name = "WWW-Authenticate", schema = @Schema(type = "string", example = "Bearer")),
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
            description = "AUTH_PASSWORD_CHANGE_REQUIRED: PENDING 계정, AUTH_ACCESS_DENIED: ADMIN 외 역할",
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = {
                            @ExampleObject(name = "AUTH_PASSWORD_CHANGE_REQUIRED", value = """
                                    {"success":false,"data":null,"error":{"code":"AUTH_PASSWORD_CHANGE_REQUIRED",
                                    "message":"비밀번호를 변경한 후 이용해 주세요.","details":null}}
                                    """),
                            @ExampleObject(name = "AUTH_ACCESS_DENIED", value = """
                                    {"success":false,"data":null,"error":{"code":"AUTH_ACCESS_DENIED","message":"접근 권한이 없습니다.",
                                    "details":null}}
                                    """)
                    }
            )
    )
    @ApiResponse(
            responseCode = "404",
            description = "USER_NOT_FOUND: 대상 사번 없음",
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = @ExampleObject(value = """
                            {"success":false,"data":null,"error":{"code":"USER_NOT_FOUND","message":"사용자를 찾을 수 없습니다.",
                            "details":null}}
                            """)
            )
    )
    @GetMapping("/{employeeNumber}")
    public CommonResponse<UserDetailResponse> getUser(
            @Parameter(description = "사번 (조회 대상)", required = true, example = "BR002")
            @PathVariable String employeeNumber
    ) {
        return CommonResponse.success(                      // 2. 공통 성공 응답 반환
                userQueryService.getUser(employeeNumber)    // 1. 요청 경로의 사번으로 사용자 상세 정보 조회
        );
    }
}

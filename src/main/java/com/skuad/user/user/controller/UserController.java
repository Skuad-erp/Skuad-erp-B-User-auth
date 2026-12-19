package com.skuad.user.user.controller;

import com.skuad.user.global.response.CommonResponse;
import com.skuad.user.global.response.ListResponse;
import com.skuad.user.user.dto.UserCreateRequest;
import com.skuad.user.user.dto.UserCreateResponse;
import com.skuad.user.user.dto.UserDetailResponse;
import com.skuad.user.user.dto.UserPasswordResetResponse;
import com.skuad.user.user.dto.UserSearchRequest;
import com.skuad.user.user.dto.UserStatusResponse;
import com.skuad.user.user.dto.UserSummaryResponse;
import com.skuad.user.user.dto.UserUpdateRequest;
import com.skuad.user.user.service.UserCommandService;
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
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

// 본인 정보와 ADMIN 전용 사용자 관리 API
@Tag(name = "사용자 관리", description = "본인 정보와 ADMIN의 사용자 조회 및 관리")
@RestController
@RequestMapping("/api/users")
@RequiredArgsConstructor
public class UserController {

    // 사용자 조회 서비스: 본인 정보와 조건별 사용자 조회
    private final UserQueryService userQueryService;

    // 사용자 등록/수정 서비스: 역할/소속 확인, 비밀번호 발급/변경과 세션 삭제
    private final UserCommandService userCommandService;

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
                    - 마지막 로그인 정렬은 로그인 이력 없는 계정을 asc에서 맨 앞, desc에서 맨 뒤에 배치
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
                            "tenancyCode":"WH-BR-001","role":"BRANCH_STAFF","status":"ACTIVE","lastLoginAt":"2026-12-16 09:30"}],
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

    // 사용자 등록: POST /api/users
    @Operation(
            summary = "사용자 등록",
            description = """
                    - ACTIVE ADMIN만 허용, 발급 방식과 관계없이 PENDING과 강제 비밀번호 변경 의무로 등록
                    - 본사 역할은 소속 HQ, 지점 역할은 Inventory로 확인한 활성 지점의 정규 코드로 저장
                    - AUTO는 임시 비밀번호 원문을 이 응답에서만 1회 반환, MANUAL은 temporaryPassword null
                    - Inventory 확인 실패(503)는 등록하지 않으며 잠시 후 다시 시도
                    """,
            security = @SecurityRequirement(name = "bearerAuth")
    )
    @ApiResponse(
            responseCode = "201",
            description = "사용자 등록 성공",
            useReturnTypeSchema = true,
            headers = @Header(name = "Cache-Control", schema = @Schema(type = "string", example = "no-store")),
            content = @Content(
                    mediaType = "application/json",
                    examples = {
                            @ExampleObject(name = "AUTO", value = """
                                    {"success":true,"data":{"employeeNumber":"BR006","status":"PENDING",
                                    "passwordChangeRequired":true,"temporaryPassword":"Ab3dEf7hJk9m"},"error":null}
                                    """),
                            @ExampleObject(name = "MANUAL", value = """
                                    {"success":true,"data":{"employeeNumber":"BR006","status":"PENDING",
                                    "passwordChangeRequired":true,"temporaryPassword":null},"error":null}
                                    """)
                    }
            )
    )
    @ApiResponse(
            responseCode = "400",
            description = "VALIDATION_ERROR: 입력값, 사번 접두어, 발급 방식과 비밀번호 조건 위반, "
                    + "USER_EMPLOYEE_NUMBER_DUPLICATED: 사번 중복, USER_ROLE_TENANCY_MISMATCH: 역할과 소속 불일치, "
                    + "USER_TENANCY_INVALID: 없는 지점, 비활성 지점 또는 본사 창고 코드",
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = {
                            @ExampleObject(name = "VALIDATION_ERROR", value = """
                                    {"success":false,"data":null,"error":{"code":"VALIDATION_ERROR",
                                    "message":"요청 값이 올바르지 않습니다.","details":{"password":"자동 발급에서는 비밀번호를 입력하지 않습니다."}}}
                                    """),
                            @ExampleObject(name = "USER_EMPLOYEE_NUMBER_DUPLICATED", value = """
                                    {"success":false,"data":null,"error":{"code":"USER_EMPLOYEE_NUMBER_DUPLICATED",
                                    "message":"이미 사용 중인 사번입니다.","details":null}}
                                    """),
                            @ExampleObject(name = "USER_ROLE_TENANCY_MISMATCH", value = """
                                    {"success":false,"data":null,"error":{"code":"USER_ROLE_TENANCY_MISMATCH",
                                    "message":"역할과 소속이 일치하지 않습니다.","details":null}}
                                    """),
                            @ExampleObject(name = "USER_TENANCY_INVALID", value = """
                                    {"success":false,"data":null,"error":{"code":"USER_TENANCY_INVALID",
                                    "message":"사용할 수 없는 소속입니다.","details":null}}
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
    @ApiResponse(
            responseCode = "503",
            description = "USER_TENANCY_SERVICE_UNAVAILABLE: Inventory 장애, 시간 초과 또는 응답 이상, 사용자 미등록",
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = @ExampleObject(value = """
                            {"success":false,"data":null,"error":{"code":"USER_TENANCY_SERVICE_UNAVAILABLE",
                            "message":"소속을 확인할 수 없습니다. 잠시 후 다시 시도해 주세요.","details":null}}
                            """)
            )
    )
    @PostMapping(
            consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    @ResponseStatus(HttpStatus.CREATED)
    public CommonResponse<UserCreateResponse> register(
            // 사용자 등록에 필요한 사번, 이름, 직급, 역할, 소속과 비밀번호 발급 방식을 담은 요청 DTO
            @Valid @RequestBody UserCreateRequest request
    ) {
        return CommonResponse.success(                  // 2. 공통 성공 응답 반환
                userCommandService.register(request)    // 1. 역할과 소속 확인 후 사용자 등록
        );
    }

    // 사용자 정보 수정: PATCH /api/users/{employeeNumber}
    @Operation(
            summary = "사용자 정보 수정",
            description = """
                    - ACTIVE ADMIN만 허용, 이름, 직급, 역할, 소속 중 전달한 필드만 변경하고 사번은 보존
                    - 사번, 비밀번호, 상태와 강제 변경 의무는 수정할 수 없으며 전달하면 REQUEST_INVALID_FORMAT
                    - 최종 역할과 소속 조합을 검증하고, 지점으로 소속을 바꿀 때만 Inventory로 활성 여부 확인
                    - 역할이나 소속이 실제로 바뀌면 대상 사용자의 모든 세션 삭제, 이름과 직급만 바꾸면 세션 유지
                    - ADMIN 계정은 이름과 직급만 수정 가능
                    """,
            security = @SecurityRequirement(name = "bearerAuth")
    )
    @ApiResponse(
            responseCode = "200",
            description = "사용자 정보 수정 성공 (수정 후 사용자 상세)",
            useReturnTypeSchema = true,
            content = @Content(
                    mediaType = "application/json",
                    examples = @ExampleObject(value = """
                            {"success":true,"data":{"employeeNumber":"BR002","name":"정민수","position":"주임",
                            "role":"HQ_STAFF","tenancyType":"HQ","tenancyCode":"HQ","status":"ACTIVE",
                            "createdAt":"2026-12-16","lastLoginAt":null,"passwordChangedAt":null,
                            "passwordChangeRequired":false},"error":null}
                            """)
            )
    )
    @ApiResponse(
            responseCode = "400",
            description = "VALIDATION_ERROR: 빈 수정 요청, 길이, 허용값과 null 조건 위반, "
                    + "REQUEST_INVALID_FORMAT: 수정 금지 필드 전달 또는 잘못된 JSON, "
                    + "USER_ROLE_TENANCY_MISMATCH: 최종 역할과 소속 불일치, "
                    + "USER_TENANCY_INVALID: 없는 지점, 비활성 지점 또는 본사 창고 코드, "
                    + "USER_ADMIN_PROTECTED: ADMIN 계정의 역할 또는 소속 변경",
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = {
                            @ExampleObject(name = "VALIDATION_ERROR", value = """
                                    {"success":false,"data":null,"error":{"code":"VALIDATION_ERROR",
                                    "message":"요청 값이 올바르지 않습니다.","details":{"name":"이름을 입력해 주세요."}}}
                                    """),
                            @ExampleObject(name = "REQUEST_INVALID_FORMAT", value = """
                                    {"success":false,"data":null,"error":{"code":"REQUEST_INVALID_FORMAT",
                                    "message":"요청 형식이 올바르지 않습니다.","details":null}}
                                    """),
                            @ExampleObject(name = "USER_ROLE_TENANCY_MISMATCH", value = """
                                    {"success":false,"data":null,"error":{"code":"USER_ROLE_TENANCY_MISMATCH",
                                    "message":"역할과 소속이 일치하지 않습니다.","details":null}}
                                    """),
                            @ExampleObject(name = "USER_TENANCY_INVALID", value = """
                                    {"success":false,"data":null,"error":{"code":"USER_TENANCY_INVALID",
                                    "message":"사용할 수 없는 소속입니다.","details":null}}
                                    """),
                            @ExampleObject(name = "USER_ADMIN_PROTECTED", value = """
                                    {"success":false,"data":null,"error":{"code":"USER_ADMIN_PROTECTED",
                                    "message":"관리자 본인의 역할 및 소속 변경, 정지 및 비밀번호 초기화는 불가능합니다.","details":null}}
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
    @ApiResponse(
            responseCode = "503",
            description = "USER_TENANCY_SERVICE_UNAVAILABLE: Inventory 장애, 시간 초과 또는 응답 이상, 변경 미반영",
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = @ExampleObject(value = """
                            {"success":false,"data":null,"error":{"code":"USER_TENANCY_SERVICE_UNAVAILABLE",
                            "message":"소속을 확인할 수 없습니다. 잠시 후 다시 시도해 주세요.","details":null}}
                            """)
            )
    )
    @PatchMapping(
            value = "/{employeeNumber}",
            consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    public CommonResponse<UserDetailResponse> update(
            @Parameter(description = "사번 (수정 대상)", required = true, example = "BR002")
            @PathVariable String employeeNumber,
            // 이름, 직급, 역할, 소속 중 변경할 필드만 담은 요청 DTO
            @Valid @RequestBody UserUpdateRequest request
    ) {
        return CommonResponse.success(                              // 2. 공통 성공 응답 반환
                userCommandService.update(employeeNumber, request)  // 1. 검증과 소속 확인 후 사용자 정보 수정
        );
    }

    // 사용자 정지: POST /api/users/{employeeNumber}/suspend
    @Operation(
            summary = "사용자 정지",
            description = """
                    - ACTIVE ADMIN만 허용, 본문 없음
                    - 계정을 SUSPENDED로 바꾸고 대상 사용자의 모든 세션 삭제, 강제 변경 의무는 유지
                    - 이미 정지된 대상은 변경 없이 현재 상태 결과로 200
                    - 정지 후 대상 사용자의 로그인은 AUTH_ACCOUNT_SUSPENDED, 기존 토큰의 재발급은 AUTH_REFRESH_TOKEN_INVALID
                    """,
            security = @SecurityRequirement(name = "bearerAuth")
    )
    @ApiResponse(
            responseCode = "200",
            description = "사용자 정지 성공 (처리 후 상태 결과)",
            useReturnTypeSchema = true,
            content = @Content(
                    mediaType = "application/json",
                    examples = @ExampleObject(value = """
                            {"success":true,"data":{"employeeNumber":"BR002","status":"SUSPENDED","passwordChangeRequired":false},
                            "error":null}
                            """)
            )
    )
    @ApiResponse(
            responseCode = "400",
            description = "USER_ADMIN_PROTECTED: ADMIN 계정의 정지",
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = @ExampleObject(value = """
                            {"success":false,"data":null,"error":{"code":"USER_ADMIN_PROTECTED",
                            "message":"관리자 본인의 역할 및 소속 변경, 정지 및 비밀번호 초기화는 불가능합니다.","details":null}}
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
    @PostMapping("/{employeeNumber}/suspend")
    public CommonResponse<UserStatusResponse> suspend(
            @Parameter(description = "사번 (정지 대상)", required = true, example = "BR002")
            @PathVariable String employeeNumber
    ) {
        return CommonResponse.success(                      // 2. 공통 성공 응답 반환
                userCommandService.suspend(employeeNumber)  // 1. 정지와 전체 세션 삭제
        );
    }

    // 사용자 정지 해제: POST /api/users/{employeeNumber}/resume
    @Operation(
            summary = "사용자 정지 해제",
            description = """
                    - ACTIVE ADMIN만 허용, 본문 없음
                    - SUSPENDED이면 강제 변경 의무가 남았을 때 PENDING, 아니면 ACTIVE로 전환
                    - 정지 상태가 아니면 변경 없이 현재 상태 결과로 200
                    - 기존 세션 복구와 새 토큰 발급 없음, 대상 사용자는 다시 로그인
                    """,
            security = @SecurityRequirement(name = "bearerAuth")
    )
    @ApiResponse(
            responseCode = "200",
            description = "사용자 정지 해제 성공 (처리 후 상태 결과)",
            useReturnTypeSchema = true,
            content = @Content(
                    mediaType = "application/json",
                    examples = @ExampleObject(value = """
                            {"success":true,"data":{"employeeNumber":"BR002","status":"ACTIVE","passwordChangeRequired":false},
                            "error":null}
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
    @PostMapping("/{employeeNumber}/resume")
    public CommonResponse<UserStatusResponse> resume(
            @Parameter(description = "사번 (정지 해제 대상)", required = true, example = "BR002")
            @PathVariable String employeeNumber
    ) {
        return CommonResponse.success(                      // 2. 공통 성공 응답 반환
                userCommandService.resume(employeeNumber)   // 1. 정지 상태일 때만 해제
        );
    }

    // 사용자 비밀번호 초기화: POST /api/users/{employeeNumber}/password-reset
    @Operation(
            summary = "사용자 비밀번호 초기화",
            description = """
                    - ACTIVE ADMIN만 허용, 본문 없음
                    - 새 임시 비밀번호를 자동 발급해 해시로 저장하고 대상 사용자의 모든 세션 삭제, 강제 변경 의무 true
                    - SUSPENDED는 유지하고 그 외 계정은 PENDING으로 전환, 비밀번호 마지막 변경일은 유지
                    - 임시 비밀번호 원문은 이 응답에서만 1회 반환 (Cache-Control: no-store)
                    - 자동 재시도 금지, 응답을 받지 못해 다시 호출하면 새 임시 비밀번호 발급
                    """,
            security = @SecurityRequirement(name = "bearerAuth")
    )
    @ApiResponse(
            responseCode = "200",
            description = "사용자 비밀번호 초기화 성공 (초기화 결과와 임시 비밀번호)",
            useReturnTypeSchema = true,
            content = @Content(
                    mediaType = "application/json",
                    examples = @ExampleObject(value = """
                            {"success":true,"data":{"employeeNumber":"BR002","status":"PENDING","passwordChangeRequired":true,
                            "temporaryPassword":"Ab3dEf7hJk9m"},"error":null}
                            """)
            )
    )
    @ApiResponse(
            responseCode = "400",
            description = "USER_ADMIN_PROTECTED: ADMIN 계정의 비밀번호 초기화",
            content = @Content(
                    mediaType = "application/json",
                    schema = @Schema(implementation = CommonResponse.class),
                    examples = @ExampleObject(value = """
                            {"success":false,"data":null,"error":{"code":"USER_ADMIN_PROTECTED",
                            "message":"관리자 본인의 역할 및 소속 변경, 정지 및 비밀번호 초기화는 불가능합니다.","details":null}}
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
    @PostMapping("/{employeeNumber}/password-reset")
    public CommonResponse<UserPasswordResetResponse> resetPassword(
            @Parameter(description = "사번 (비밀번호 초기화 대상)", required = true, example = "BR002")
            @PathVariable String employeeNumber
    ) {
        return CommonResponse.success(                              // 2. 공통 성공 응답 반환
                userCommandService.resetPassword(employeeNumber)    // 1. 임시 비밀번호 발급과 전체 세션 삭제
        );
    }
}

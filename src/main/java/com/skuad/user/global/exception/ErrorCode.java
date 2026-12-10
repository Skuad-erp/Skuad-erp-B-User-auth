package com.skuad.user.global.exception;

import org.springframework.http.HttpStatus;

// 공통 API 오류 Enum (HTTP 상태, 기본 안내 문구)
public enum ErrorCode {

    // 요청 값의 검증 조건 위반
    VALIDATION_ERROR(HttpStatus.BAD_REQUEST, "요청 값이 올바르지 않습니다."),

    // 잘못된 JSON 또는 요청 값의 형식 변환 실패
    REQUEST_INVALID_FORMAT(HttpStatus.BAD_REQUEST, "요청 형식이 올바르지 않습니다."),

    // 요청 경로와 일치하는 API 또는 리소스 없음
    ENDPOINT_NOT_FOUND(HttpStatus.NOT_FOUND, "요청한 주소를 찾을 수 없습니다."),

    // 요청 경로에서 허용하지 않는 HTTP 메서드
    REQUEST_METHOD_NOT_ALLOWED(HttpStatus.METHOD_NOT_ALLOWED, "지원하지 않는 요청 메서드입니다."),

    // 서버에서 지원하지 않는 요청 본문의 미디어 타입
    REQUEST_MEDIA_TYPE_NOT_SUPPORTED(HttpStatus.UNSUPPORTED_MEDIA_TYPE, "지원하지 않는 요청 미디어 타입입니다."),

    // Access 토큰 누락, 검증 실패 또는 종료된 로그인 세션
    AUTH_ACCESS_TOKEN_INVALID(HttpStatus.UNAUTHORIZED, "인증이 필요합니다. 다시 로그인해 주세요."),

    // 백엔드 서비스 토큰 누락 또는 검증 실패
    AUTH_SERVICE_TOKEN_INVALID(HttpStatus.UNAUTHORIZED, "서비스 인증 정보가 유효하지 않습니다."),

    // 인증된 사용자 또는 백엔드 서비스의 접근 권한 부족
    AUTH_ACCESS_DENIED(HttpStatus.FORBIDDEN, "접근 권한이 없습니다."),

    // 사번 없음 또는 비밀번호 불일치의 동일한 로그인 실패 안내
    AUTH_LOGIN_FAILED(HttpStatus.UNAUTHORIZED, "사번 또는 비밀번호가 일치하지 않습니다."),

    // Refresh 토큰 불일치, 교체, 삭제 또는 세션 만료
    AUTH_REFRESH_TOKEN_INVALID(HttpStatus.UNAUTHORIZED, "로그인이 만료되었습니다. 다시 로그인해 주세요."),

    // 비밀번호가 일치하지만 사용이 정지된 계정의 인증 거부
    AUTH_ACCOUNT_SUSPENDED(HttpStatus.FORBIDDEN, "비활성 계정입니다. 관리자에게 문의해 주세요."),

    // 강제 비밀번호 변경이 필요한 사용자의 업무 접근 거부
    AUTH_PASSWORD_CHANGE_REQUIRED(HttpStatus.FORBIDDEN, "비밀번호를 변경한 후 이용해 주세요."),

    // 본인 비밀번호 변경 시 현재 비밀번호 불일치
    AUTH_CURRENT_PASSWORD_MISMATCH(HttpStatus.BAD_REQUEST, "현재 비밀번호가 일치하지 않습니다."),

    // 새 비밀번호와 현재 비밀번호가 같은 경우의 변경 거부
    AUTH_PASSWORD_SAME_AS_CURRENT(HttpStatus.BAD_REQUEST, "현재 비밀번호와 다른 비밀번호를 입력해 주세요."),

    // 반환값 검증 실패 또는 예상하지 못한 서버 오류
    INTERNAL_SERVER_ERROR(HttpStatus.INTERNAL_SERVER_ERROR, "서버 오류가 발생했습니다.");

    // 오류별 HTTP 상태
    private final HttpStatus status;
    // 오류별 기본 안내 문구
    private final String message;

    // 생성자: 오류별 HTTP 상태와 기본 안내 문구 초기화
    ErrorCode(HttpStatus status, String message) {
        this.status = status;
        this.message = message;
    }

    // getter: 오류 응답에 사용할 HTTP 상태 조회
    public HttpStatus getStatus() {
        return status;
    }

    // getter: 사용자에게 표시할 기본 안내 문구 조회
    public String getMessage() {
        return message;
    }
}

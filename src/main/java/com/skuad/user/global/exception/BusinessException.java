package com.skuad.user.global.exception;

import lombok.Getter;

// 서비스 예외 (예상한 오류의 코드, 안내 문구, 추가 정보)
@Getter
public class BusinessException extends RuntimeException {

    // 오류 코드: 오류 응답의 HTTP 상태와 기본 안내 제공
    private final ErrorCode errorCode;

    // 오류 상세 정보: 오류 응답의 details에 포함 (미제공 시 null)
    private final Object details;

    // 생성자: errorCode의 기본 안내 문구를 message로 사용하고 details는 null로 설정
    public BusinessException(ErrorCode errorCode) {
        this(errorCode, errorCode.getMessage(), null);
    }

    // 생성자: errorCode, message, details를 전달받아 예외 생성
    public BusinessException(
            ErrorCode errorCode,
            String message,
            Object details
    ) {
        super(message);
        this.errorCode = errorCode;
        this.details = details;
    }
}

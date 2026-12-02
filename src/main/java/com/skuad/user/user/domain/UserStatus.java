package com.skuad.user.user.domain;

// 계정 상태 구분 (DB의 ck_users_status 제약조건과 대응)
public enum UserStatus {
    PENDING,  // 비밀번호 변경 대기
    ACTIVE,   // 사용 가능
    SUSPENDED // 관리자 정지
}

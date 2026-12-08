package com.skuad.user.user.domain;

// 역할 구분 (DB의 ck_users_role 제약조건과 대응)
public enum UserRole {
    ADMIN,          // 시스템 관리자
    HQ_MANAGER,     // 본사 매니저
    HQ_STAFF,       // 본사 직원
    BRANCH_MANAGER, // 지점장
    BRANCH_STAFF;   // 지점 직원

    // getter: 역할에 따른 소속 유형 반환
    public String getTenancyType() {
        return switch (this) {
            case ADMIN, HQ_MANAGER, HQ_STAFF -> "HQ";
            case BRANCH_MANAGER, BRANCH_STAFF -> "BRANCH";
        };
    }
}

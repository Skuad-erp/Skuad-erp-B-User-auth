package com.skuad.user.user.domain;

// 사용자 역할 구분 (DB의 ck_users_role 제약조건과 대응)
public enum UserRole {
    ADMIN,          // 시스템 관리자
    HQ_MANAGER,     // 본사 매니저
    HQ_STAFF,       // 본사 직원
    BRANCH_MANAGER, // 지점장
    BRANCH_STAFF    // 지점 직원
}

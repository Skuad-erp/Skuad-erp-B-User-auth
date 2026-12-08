package com.skuad.user.user.domain;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.assertj.core.api.Assertions.assertThat;

// 역할별 소속 유형 계산 검증
class UserRoleTest {

    // 본사 역할 3종과 지점 역할 2종의 공통 소속 유형 확인
    @ParameterizedTest
    @CsvSource({
            "ADMIN, HQ", "HQ_MANAGER, HQ", "HQ_STAFF, HQ",
            "BRANCH_MANAGER, BRANCH", "BRANCH_STAFF, BRANCH"
    })
    @DisplayName("역할에 따른 소속 유형 계산")
    void 역할에_따른_소속_유형_계산(UserRole role, String expected) {
        assertThat(role.getTenancyType()).isEqualTo(expected);
    }
}

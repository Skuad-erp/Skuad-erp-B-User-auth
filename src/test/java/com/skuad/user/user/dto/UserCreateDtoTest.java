package com.skuad.user.user.dto;

import com.skuad.user.user.domain.UserStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

// 사용자 등록 요청과 응답의 문자열 출력에서 비밀번호 원문 제외 검증
class UserCreateDtoTest {

    // 로그나 예외 메시지에 객체가 출력되어도 직접 입력 비밀번호와 임시 비밀번호 원문 미포함
    @Test
    @DisplayName("등록 요청과 응답 문자열 출력의 비밀번호 마스킹")
    void 등록_요청과_응답_문자열_출력의_비밀번호_마스킹() {
        UserCreateRequest request = new UserCreateRequest(
                "BR006",
                "문채이",
                null,
                "BRANCH_STAFF",
                "WH-BR-001",
                "MANUAL",
                "Manual1234"
        );
        UserCreateResponse response = new UserCreateResponse("BR006", UserStatus.PENDING, true, "Temp2345abcd");

        assertThat(request.toString()).doesNotContain("Manual1234").contains("password=***", "BR006");
        assertThat(response.toString()).doesNotContain("Temp2345abcd").contains("temporaryPassword=***", "BR006");
    }
}

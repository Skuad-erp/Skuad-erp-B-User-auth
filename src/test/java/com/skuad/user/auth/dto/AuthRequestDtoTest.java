package com.skuad.user.auth.dto;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

// 로그인과 비밀번호 변경 요청의 문자열 출력에서 비밀번호 원문 제외 검증
class AuthRequestDtoTest {

    // 로그나 예외 메시지에 객체가 출력되어도 로그인 비밀번호 원문 미포함
    @Test
    @DisplayName("로그인 요청 문자열 출력의 비밀번호 마스킹")
    void 로그인_요청_문자열_출력의_비밀번호_마스킹() {
        LoginRequest request = new LoginRequest("BR006", "Login1234");

        assertThat(request.toString()).doesNotContain("Login1234").contains("password=***", "BR006");
    }

    // 로그나 예외 메시지에 객체가 출력되어도 현재, 새, 확인 비밀번호 원문 미포함
    @Test
    @DisplayName("비밀번호 변경 요청 문자열 출력의 비밀번호 마스킹")
    void 비밀번호_변경_요청_문자열_출력의_비밀번호_마스킹() {
        PasswordChangeRequest request = new PasswordChangeRequest(
                "OldPass123",
                "NewPass456",
                "NewPass789"
        );

        assertThat(request.toString())
                .doesNotContain("OldPass123", "NewPass456", "NewPass789")
                .contains("currentPassword=***", "newPassword=***", "newPasswordConfirm=***");
    }
}

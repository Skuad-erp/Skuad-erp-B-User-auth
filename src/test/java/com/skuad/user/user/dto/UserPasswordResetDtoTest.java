package com.skuad.user.user.dto;

import com.skuad.user.user.domain.UserStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;

// 비밀번호 초기화 응답의 문자열 출력 마스킹과 JSON 원문 반환 검증
class UserPasswordResetDtoTest {

    // 로그나 예외 메시지에 객체가 출력되어도 임시 비밀번호 원문은 미포함, JSON 응답에는 원문 포함
    @Test
    @DisplayName("초기화 응답 문자열 출력의 마스킹과 JSON 원문 반환")
    void 초기화_응답_문자열_출력의_마스킹과_JSON_원문_반환() {
        UserPasswordResetResponse response =
                new UserPasswordResetResponse("BR002", UserStatus.PENDING, true, "Temp2345abcd");

        assertThat(response.toString()).doesNotContain("Temp2345abcd").contains("temporaryPassword=***", "BR002");
        assertThat(JsonMapper.builder().build().writeValueAsString(response))
                .contains("\"temporaryPassword\":\"Temp2345abcd\"");
    }
}

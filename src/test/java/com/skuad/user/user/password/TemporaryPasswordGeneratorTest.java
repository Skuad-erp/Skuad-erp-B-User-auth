package com.skuad.user.user.password;

import com.skuad.user.global.validation.PasswordValidator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

// 임시 비밀번호의 길이, 문자 구성과 신규 비밀번호 정책 충족 검증
class TemporaryPasswordGeneratorTest {

    // 임시 비밀번호 생성기: 검증 대상
    private final TemporaryPasswordGenerator generator = new TemporaryPasswordGenerator();

    // 반복 생성한 모든 결과가 12자, 대소문자와 숫자 포함, 헷갈리는 문자 제외, 정책 위반 없음
    @Test
    @DisplayName("임시 비밀번호 1000회 생성의 길이와 문자 구성 및 정책 충족")
    void 임시_비밀번호_1000회_생성의_길이와_문자_구성_및_정책_충족() {
        for (int i = 0; i < 1000; i++) {
            String password = generator.generate();
            assertThat(password).hasSize(12);
            assertThat(password).containsPattern("[A-Z]").containsPattern("[a-z]").containsPattern("[0-9]");
            assertThat(password).doesNotContain("0", "O", "1", "l", "I");
            assertThat(PasswordValidator.violation(password, true)).isNull();
        }
    }
}

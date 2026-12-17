package com.skuad.user.global.validation;

import com.skuad.user.auth.dto.LoginRequest;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import jakarta.validation.ValidatorFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

// 로그인과 신규 비밀번호의 검증 정책, 경계값과 첫 오류 선택 검증
class PasswordValidatorTest {

    // Validator(검증기) 생성기: 테스트 종료 후 자원 정리
    private static final ValidatorFactory FACTORY = Validation.buildDefaultValidatorFactory();

    // 요청 Validator(검증기): Spring과 DB 없이 실제 어노테이션 검사
    private final Validator validator = FACTORY.getValidator();

    // 테스트에서 생성한 Validator(검증기) 생성기 자원 정리
    @AfterAll
    static void close() {
        FACTORY.close();
    }

    // 로그인은 기존 비밀번호의 최소 길이와 조합 정책을 다시 요구하지 않음
    @Test
    @DisplayName("로그인 비밀번호 원문 유지와 신규 정책 미적용")
    void 로그인_비밀번호_원문_유지와_신규_정책_미적용() {
        LoginRequest request = new LoginRequest(" BR002 ", " a ");

        assertThat(request.employeeNumber()).isEqualTo("BR002");
        assertThat(request.password()).isEqualTo(" a ");
        assertThat(validator.validate(request)).isEmpty();
        assertThat(validator.validate(new NewPassword(" a "))).isNotEmpty();
    }

    // 빈 값은 길이와 조합 검사보다 먼저 필수값 오류 반환
    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    @DisplayName("비밀번호 필수값의 첫 오류 반환")
    void 비밀번호_필수값의_첫_오류_반환(String password) {
        assertThat(validator.validate(new LoginRequest("BR002", password)))
                .extracting(violation -> violation.getMessage())
                .containsExactly("비밀번호를 입력해 주세요.");
    }

    // 글자 수보다 먼저 비밀번호를 자르지 않으며 여러 조건 위반 시 길이 오류 우선
    @Test
    @DisplayName("64자와 72바이트 경계 및 길이 오류 우선")
    void 글자와_바이트_경계_및_길이_오류_우선() {
        assertThat(validator.validate(new LoginRequest("BR002", "a".repeat(64)))).isEmpty();
        assertThat(validator.validate(new LoginRequest("BR002", "가".repeat(24)))).isEmpty();
        assertThat(validator.validate(new LoginRequest("BR002", "가".repeat(24) + "a")))
                .extracting(violation -> violation.getMessage())
                .containsExactly("비밀번호는 UTF-8 기준 72바이트 이하여야 합니다.");
        assertThat(validator.validate(new LoginRequest("BR002", "가".repeat(65))))
                .extracting(violation -> violation.getMessage())
                .containsExactly("비밀번호는 64자 이하여야 합니다.");
    }

    // 신규 비밀번호에서만 최소 길이와 영문 및 숫자 포함 조건 검사
    @Test
    @DisplayName("신규 비밀번호의 최소 길이와 조합 정책")
    void 신규_비밀번호의_최소_길이와_조합_정책() {
        assertThat(validator.validate(new NewPassword("Example123!"))).isEmpty();
        assertThat(validator.validate(new NewPassword("short1")))
                .extracting(violation -> violation.getMessage())
                .containsExactly("비밀번호는 8자 이상이어야 합니다.");
        assertThat(validator.validate(new NewPassword("abcdefgh")))
                .extracting(violation -> violation.getMessage())
                .containsExactly("비밀번호는 영문과 숫자를 각각 1자 이상 포함해야 합니다.");
    }

    // 사번의 앞뒤 공백 제거 후 32자 허용과 33자 및 빈 값 거부 확인
    @Test
    @DisplayName("로그인 사번의 필수값과 최대 32자")
    void 로그인_사번의_필수값과_최대_32자() {
        assertThat(validator.validate(new LoginRequest(" " + "A".repeat(32) + " ", "a"))).isEmpty();
        assertThat(validator.validate(new LoginRequest("A".repeat(33), "a"))).hasSize(1);
        assertThat(validator.validate(new LoginRequest("   ", "a"))).hasSize(1);
    }

    // 신규 비밀번호 정책 검증에 사용하는 최소 입력 객체
    private record NewPassword(@ValidPassword String password) {
    }
}

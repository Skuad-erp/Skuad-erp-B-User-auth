package com.skuad.user.user.password;

import org.springframework.stereotype.Component;

import java.security.SecureRandom;

// 임시 비밀번호 생성기: 신규 비밀번호 정책을 충족하는 12자 원문 생성 (사용자 등록의 자동 발급에 사용)
@Component
public class TemporaryPasswordGenerator {

    // 임시 비밀번호 길이: 12자 고정 (신규 비밀번호 정책의 8~64자 범위)
    private static final int LENGTH = 12;

    // 영문 대문자 (헷갈릴 수 있는 I, O 제외)
    private static final String UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";

    // 영문 소문자 (헷갈릴 수 있는 l 제외)
    private static final String LOWER = "abcdefghijkmnopqrstuvwxyz";

    // 숫자 (헷갈릴 수 있는 0, 1 제외)
    private static final String DIGITS = "23456789";

    // 전체 사용 문자
    private static final String ALL = UPPER + LOWER + DIGITS;

    // 난수 생성기: 예측하기 어려운 암호학적 난수 사용
    private final SecureRandom random = new SecureRandom();

    // 임시 비밀번호 생성 (영문 대문자, 소문자, 숫자 각 1자 이상 포함 후 위치 섞기)
    public String generate() {
        char[] password = new char[LENGTH];
        // 필수 문자를 각각 하나씩 먼저 선택하여 조건 충족을 보장
        password[0] = pick(UPPER);
        password[1] = pick(LOWER);
        password[2] = pick(DIGITS);
        // 나머지 9개 문자 선택
        for (int i = 3; i < LENGTH; i++) {
            password[i] = pick(ALL);
        }

        // 필수 문자가 항상 앞쪽에 오지 않도록 Fisher-Yates 알고리즘 방식으로 섞기
        // 0~11번 중 무작위로 한 칸을 골라 11번(맨 뒤) 칸과 자리를 바꾸고, 한 칸씩 앞으로 오며 미확정 범위 내에서만 골라 교환
        for (int i = LENGTH - 1; i > 0; i--) {
            int j = random.nextInt(i + 1);
            char temp = password[i];
            password[i] = password[j];
            password[j] = temp;
        }
        return new String(password);
    }

    // 문자 집합에서 한 글자 무작위 선택
    private char pick(String characters) {
        return characters.charAt(                   // 2. 선택한 인덱스의 문자 반환
                random.nextInt(characters.length()) // 1. 해당 문자열의 유효한 인덱스 중 하나를 무작위로 선택
        );
    }
}

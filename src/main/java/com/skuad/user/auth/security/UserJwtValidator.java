package com.skuad.user.auth.security;

import com.skuad.user.user.domain.UserRole;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.Arrays;
import java.util.Set;

// 사용자 정의 검증기: JWT 서명 검증 후 Payload의 클레임이 Access 토큰 규칙을 충족하는지 검사
public class UserJwtValidator implements OAuth2TokenValidator<Jwt> {

    // Access 토큰에 허용하는 계정 상태 (정지 계정 제외)
    private static final Set<String> STATUSES = Set.of("PENDING", "ACTIVE");

    // 유효하지 않은 클레임의 공통 인증 오류 (토큰 원문 미포함)
    private static final OAuth2Error INVALID = new OAuth2Error(
            OAuth2ErrorCodes.INVALID_TOKEN, "Access 토큰이 올바르지 않습니다.", null
    );

    // 백엔드 서비스 토큰 배제와 사번, 역할, 소속, 상태, 세션 및 시각 클레임 확인
    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {
        // 클레임 조회
        var claims = jwt.getClaims(); // 변수 자료형을 컴파일러가 추론
        Object role = claims.get("role");
        Object sid = claims.get("sid");


        boolean valid =
                // client_id 클레임(백엔드 서비스 토큰): 존재 X
                !claims.containsKey("client_id")

                // sub(사번): 비어 있지 않은 문자열, 최대 32자
                // name(이름): 비어 있지 않은 문자열, 최대 30자
                && text(claims.get("sub"), 32)
                && text(claims.get("name"), 30)

                // role(역할): 문자열, UserRole Enum에 정의
                && role instanceof String
                && Arrays.stream(UserRole.values()).anyMatch(value -> value.name().equals(role))

                // tenancy_code(소속 코드): 비어 있지 않은 문자열, 최대 20자
                && text(claims.get("tenancy_code"), 20)

                // status(계정 상태): 문자열 변환 결과가 PENDING 또는 ACTIVE
                && STATUSES.contains(String.valueOf(claims.get("status")))

                // sid(로그인 세션 ID): Long 또는 Integer 타입, 0보다 큰 값
                && (sid instanceof Long || sid instanceof Integer)
                && ((Number) sid).longValue() > 0

                // iat(발급 시각)와 exp(만료 시각): 필수값, 발급 시각은 만료 시각보다 이전
                && jwt.getIssuedAt() != null
                && jwt.getExpiresAt() != null
                && jwt.getIssuedAt().isBefore(jwt.getExpiresAt());

        // 필수 클레임 검증 통과 시 역할과 소속 정보의 일관성 추가 검증
        if (valid) {
            // role 클레임을 UserRole Enum으로 변환하여 해당 역할의 소속 유형 조회
            String tenancyType = UserRole.valueOf((String) role).getTenancyType();

            // tenancy_type(소속 유형): 지점 role은 BRANCH, 본사 role은 HQ
            // tenancy_code(소속 코드): 본사 role은 HQ
            valid = tenancyType.equals(claims.get("tenancy_type"))
                    && (tenancyType.equals("BRANCH") || "HQ".equals(claims.get("tenancy_code")));
        }
        // 모든 검증 통과 시 성공 결과, 실패 시 공통 인증 오류 반환
        return valid ? OAuth2TokenValidatorResult.success() : OAuth2TokenValidatorResult.failure(INVALID);
    }

    // 필수 클레임의 문자열 자료형, 공백 여부 및 최대 길이 검증
    private boolean text(Object value, int maxLength) {
        return value instanceof String text       // 문자열 자료형 확인 및 패턴 매칭
                && !text.isBlank()                // 빈 문자열과 공백으로만 구성된 문자열 제외
                && text.length() <= maxLength;    // 인자로 전달받은 최대 길이 이하
    }
}

package com.skuad.user.user.service;

import com.skuad.user.global.exception.BusinessException;
import com.skuad.user.global.exception.ErrorCode;
import com.skuad.user.support.JwtTestInitializer;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import com.skuad.user.user.dto.UserSearchRequest;
import com.skuad.user.user.repository.UserRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

// 실제 PostgreSQL에서 검색 조합, 정렬과 페이지 전체 건수 검증
@SpringBootTest
@Transactional
@ContextConfiguration(initializers = JwtTestInitializer.class)
class UserQueryServiceIntegrationTest {

    // 조회 서비스: 실제 Repository와 조건별 SQL 연결 검증
    @Autowired
    private UserQueryService userQueryService;

    // 사용자 Repository: 검증 대상 계정 저장 (테스트 종료 시 롤백)
    @Autowired
    private UserRepository userRepository;

    // 이름과 사번 중 하나가 검색어를 포함하고 나머지 필터를 모두 만족하는 행만 조회
    @Test
    @DisplayName("이름과 사번 OR 검색 및 역할 소속 상태 AND 필터")
    void 이름과_사번_OR_검색_및_역할_소속_상태_AND_필터() {
        save("BR91501", "조회검증", UserRole.BRANCH_STAFF, UserStatus.ACTIVE);
        save("BR91502", "다른이름", UserRole.BRANCH_STAFF, UserStatus.ACTIVE);
        save("BR91503", "조회검증", UserRole.BRANCH_MANAGER, UserStatus.ACTIVE);
        save("BR91504", "조회검증", UserRole.BRANCH_STAFF, UserStatus.PENDING);
        UserSearchRequest request = request();
        request.setRole("BRANCH_STAFF");
        request.setStatus("ACTIVE");
        request.setKeyword("조회검증");
        assertThat(userQueryService.search(request).items()).extracting("employeeNumber").containsExactly("BR91501");
        request.setKeyword("91502");
        assertThat(userQueryService.search(request).items()).extracting("employeeNumber").containsExactly("BR91502");
        request.setTenancyCode("WH-BR-OTHER");
        assertThat(userQueryService.search(request).items()).isEmpty();
    }

    // 같은 이름의 보조 사번 정렬과 범위 밖 페이지의 실제 전체 건수 유지
    @Test
    @DisplayName("동일 정렬값의 사번 오름차순과 페이지 정보 유지")
    void 동일_정렬값의_사번_오름차순과_페이지_정보_유지() {
        for (int i = 12; i >= 1; i--) {
            save("BR916" + String.format("%02d", i), "같은이름", UserRole.BRANCH_STAFF, UserStatus.ACTIVE);
        }
        UserSearchRequest request = request();
        request.setSize(10);
        request.setSort("name");
        request.setDirection("desc");
        var first = userQueryService.search(request);
        assertThat(first.items()).hasSize(10);
        assertThat(first.items().get(0).employeeNumber()).isEqualTo("BR91601");
        assertThat(first.items().get(9).employeeNumber()).isEqualTo("BR91610");
        assertThat(first.totalCount()).isEqualTo(12);
        assertThat(first.totalPages()).isEqualTo(2);
        request.setPage(2);
        assertThat(userQueryService.search(request).items()).extracting("employeeNumber").containsExactly("BR91611", "BR91612");
        request.setPage(3);
        var outside = userQueryService.search(request);
        assertThat(outside.items()).isEmpty();
        assertThat(outside.totalCount()).isEqualTo(12);
        assertThat(outside.totalPages()).isEqualTo(2);
        request.setPage(Integer.MAX_VALUE);
        var largePage = userQueryService.search(request);
        assertThat(largePage.items()).isEmpty();
        assertThat(largePage.totalCount()).isEqualTo(12);
        assertThat(largePage.totalPages()).isEqualTo(2);
        request.setSort("employeeNumber");
        request.setDirection("desc");
        request.setPage(1);
        assertThat(userQueryService.search(request).items().get(0).employeeNumber()).isEqualTo("BR91612");
    }

    // 로그인 이력 없는 계정은 가장 오래된 접속으로 취급하고 같은 값은 사번 오름차순
    @Test
    @DisplayName("마지막 로그인 정렬의 이력 없는 계정 위치와 목록 일시 형식")
    void 마지막_로그인_정렬의_이력_없는_계정_위치와_목록_일시_형식() {
        save("BR92001", "로그인최근", UserRole.BRANCH_STAFF, UserStatus.ACTIVE)
                .recordLogin(Instant.parse("2026-12-19T00:30:00Z"));
        save("BR92002", "로그인과거", UserRole.BRANCH_STAFF, UserStatus.ACTIVE)
                .recordLogin(Instant.parse("2026-10-01T01:00:00Z"));
        save("BR92004", "미로그인", UserRole.BRANCH_STAFF, UserStatus.PENDING);
        save("BR92003", "미로그인", UserRole.BRANCH_STAFF, UserStatus.PENDING);
        userRepository.flush();
        UserSearchRequest request = request();
        request.setSort("lastLoginAt");
        var ascending = userQueryService.search(request).items();
        assertThat(ascending).extracting("employeeNumber").containsExactly("BR92003", "BR92004", "BR92002", "BR92001");
        assertThat(ascending.get(0).lastLoginAt()).isNull();
        assertThat(ascending.get(3).lastLoginAt()).isEqualTo("2026-12-19 09:30");
        request.setDirection("desc");
        assertThat(userQueryService.search(request).items()).extracting("employeeNumber")
                .containsExactly("BR92001", "BR92002", "BR92003", "BR92004");
    }

    // 부분 일치 검색에서 SQL 와일드카드를 검색어 원문으로 처리
    @Test
    @DisplayName("와일드카드 검색어의 문자 그대로 부분 일치와 빈 결과")
    void 와일드카드_검색어의_문자_그대로_부분_일치와_빈_결과() {
        save("BR91701", "특수%_!이름", UserRole.BRANCH_STAFF, UserStatus.ACTIVE);
        save("BR91702", "일반이름", UserRole.BRANCH_STAFF, UserStatus.ACTIVE);
        UserSearchRequest request = request();
        request.setKeyword("%_!");
        assertThat(userQueryService.search(request).items()).extracting("employeeNumber").containsExactly("BR91701");
        request.setKeyword("존재하지않는검색어");
        var empty = userQueryService.search(request);
        assertThat(empty.items()).isEmpty();
        assertThat(empty.totalCount()).isZero();
        assertThat(empty.totalPages()).isZero();
    }

    // 사번과 영문 이름은 검색어의 대소문자와 관계없이 부분 일치
    @Test
    @DisplayName("사번과 이름의 대소문자 구분 없는 검색")
    void 사번과_이름의_대소문자_구분_없는_검색() {
        save("BR91901", "Kim", UserRole.BRANCH_STAFF, UserStatus.ACTIVE);
        save("BR91902", "일반이름", UserRole.BRANCH_STAFF, UserStatus.ACTIVE);
        UserSearchRequest request = request();
        request.setKeyword("br91901");
        assertThat(userQueryService.search(request).items()).extracting("employeeNumber").containsExactly("BR91901");
        request.setKeyword("KIM");
        assertThat(userQueryService.search(request).items()).extracting("employeeNumber").containsExactly("BR91901");
    }

    // 상세 조회의 변경일과 마지막 로그인은 서울 날짜 경계 및 분 단위 적용
    @Test
    @DisplayName("본인 및 상세 조회 날짜와 없는 사번 오류")
    void 본인_및_상세_조회_날짜와_없는_사번_오류() {
        User user = save("BR91801", "조회이름", UserRole.BRANCH_STAFF, UserStatus.PENDING);
        user.changePassword("new-hash", Instant.parse("2026-12-15T15:00:00Z"));
        user.recordLogin(Instant.parse("2026-12-15T15:01:59Z"));
        var detail = userQueryService.getMe("BR91801");
        assertThat(detail).isEqualTo(userQueryService.getUser("BR91801"));
        assertThat(detail.createdAt()).isEqualTo("2026-12-16");
        assertThat(detail.passwordChangedAt()).isEqualTo("2026-12-16");
        assertThat(detail.lastLoginAt()).isEqualTo("2026-12-16 00:01");
        assertThatThrownBy(() -> userQueryService.getUser("BR-NOT-FOUND"))
                .isInstanceOfSatisfying(BusinessException.class, exception ->
                        assertThat(exception.getErrorCode()).isEqualTo(ErrorCode.USER_NOT_FOUND));
    }

    // 다른 초기 데이터의 유무와 무관하게 테스트에서 만든 소속으로 조회 범위 제한
    private UserSearchRequest request() {
        UserSearchRequest request = new UserSearchRequest();
        request.setTenancyCode("WH-BR-T15");
        return request;
    }

    // 조회 전 INSERT를 완료해 실제 PostgreSQL 조건과 정렬 검증
    private User save(String number, String name, UserRole role, UserStatus status) {
        return userRepository.saveAndFlush(new User(
                number,
                name,
                null,
                "hash",
                role,
                "WH-BR-T15",
                status,
                status == UserStatus.PENDING,
                Instant.parse("2026-12-15T15:00:00Z")
        ));
    }
}

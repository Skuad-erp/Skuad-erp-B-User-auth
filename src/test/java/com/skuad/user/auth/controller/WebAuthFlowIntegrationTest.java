package com.skuad.user.auth.controller;

import com.jayway.jsonpath.JsonPath;
import com.skuad.user.auth.cookie.RefreshTokenCookie;
import com.skuad.user.support.JwtTestInitializer;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import com.skuad.user.user.repository.UserRepository;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// 실제 Bean과 PostgreSQL로 웹 로그인부터 재발급, 이전 쿠키 거부, 로그아웃까지 쿠키와 세션 연결 검증
@SpringBootTest
@AutoConfigureMockMvc
@ContextConfiguration(initializers = JwtTestInitializer.class)
class WebAuthFlowIntegrationTest {

    // Set-Cookie에서 Refresh 토큰 값을 꺼내는 패턴
    private static final Pattern COOKIE_VALUE = Pattern.compile(RefreshTokenCookie.NAME + "=([^;]*)");

    // Set-Cookie에서 Max-Age를 꺼내는 패턴
    private static final Pattern MAX_AGE = Pattern.compile("Max-Age=(\\d+)");

    // HTTP 테스트 도구: 실제 Controller, Security, 서비스와 DB 연결
    @Autowired
    private MockMvc mockMvc;

    // 사용자 Repository: 테스트 계정 저장과 정리
    @Autowired
    private UserRepository userRepository;

    // SQL 조회 도구: 세션 행의 ID, 해시와 만료 시각 확인
    @Autowired
    private JdbcTemplate jdbcTemplate;

    // 테스트 계정: 이 테스트에서 만든 계정과 세션만 정리
    private User user;

    // 실제 BCrypt 해시를 가진 테스트 계정 저장
    @BeforeEach
    void setUp() {
        user = userRepository.saveAndFlush(new User(
                "BR902",
                "웹테스트",
                null,
                new BCryptPasswordEncoder(4).encode("Example123!"),
                UserRole.BRANCH_STAFF,
                "WH-BR-001",
                UserStatus.ACTIVE,
                false,
                Instant.EPOCH
        ));
    }

    // 이번 계정과 연결된 세션과 계정만 정리
    @AfterEach
    void cleanUp() {
        jdbcTemplate.update("DELETE FROM refresh_tokens WHERE user_id = ?", user.getId());
        userRepository.deleteById(user.getId());
    }

    // 로그인 쿠키로 재발급하면 같은 세션의 해시만 교체되고, 이전 쿠키는 거부되며, 로그아웃은 세션과 쿠키 삭제
    @Test
    @DisplayName("웹 로그인, 쿠키 재발급, 이전 쿠키 거부와 로그아웃의 세션 연결")
    void 웹_로그인_쿠키_재발급_이전_쿠키_거부와_로그아웃의_세션_연결() throws Exception {
        // 1. 로그인: 쿠키 발급과 세션 생성
        // Max-Age 상한 기준 시각: 쿠키 발급 시각은 요청 전 시각 이후
        Instant beforeLogin = Instant.now();
        MvcResult login = mockMvc.perform(post("/api/auth/web/login").header("X-Client", "web")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"employeeNumber\":\"BR902\",\"password\":\"Example123!\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.refreshToken").doesNotExist())
                .andExpect(header().string(HttpHeaders.SET_COOKIE, allOf(
                        containsString("Secure"), containsString("HttpOnly"), containsString("SameSite=Strict"))))
                .andReturn();
        String firstToken = cookieValue(login);
        Map<String, Object> firstSession = session();
        long maxAge = Long.parseLong(find(MAX_AGE, login.getResponse().getHeader(HttpHeaders.SET_COOKIE)));
        long untilExpiry = Duration.between(beforeLogin, ((Timestamp) firstSession.get("expires_at")).toInstant())
                .getSeconds();
        assertThat(firstToken).isNotBlank();
        assertThat(maxAge).isPositive().isLessThanOrEqualTo(untilExpiry);

        // 2. 쿠키 재발급: 새 쿠키, 같은 세션 ID와 만료 시각, 해시 교체
        MvcResult refresh = mockMvc.perform(post("/api/auth/web/refresh").header("X-Client", "web")
                        .cookie(new Cookie(RefreshTokenCookie.NAME, firstToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.refreshToken").doesNotExist())
                .andReturn();
        String secondToken = cookieValue(refresh);
        Map<String, Object> secondSession = session();
        assertThat(secondToken).isNotBlank().isNotEqualTo(firstToken);
        assertThat(secondSession.get("id")).isEqualTo(firstSession.get("id"));
        assertThat(secondSession.get("expires_at")).isEqualTo(firstSession.get("expires_at"));
        assertThat(secondSession.get("token_hash")).isNotEqualTo(firstSession.get("token_hash"));

        // 3. 이전 쿠키로 재발급: 401과 쿠키 미변경
        mockMvc.perform(post("/api/auth/web/refresh").header("X-Client", "web")
                        .cookie(new Cookie(RefreshTokenCookie.NAME, firstToken)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("AUTH_REFRESH_TOKEN_INVALID"))
                .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE));

        // 4. 새 Access 토큰으로 로그아웃: 현재 세션 삭제와 쿠키 삭제
        String accessToken = JsonPath.read(refresh.getResponse().getContentAsString(), "$.data.accessToken");
        mockMvc.perform(post("/api/auth/web/logout").header("X-Client", "web")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("Max-Age=0")));
        assertThat(jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM refresh_tokens WHERE user_id = ?", Integer.class, user.getId()
        )).isZero();
    }

    // 테스트 계정의 유일한 세션 행 조회
    private Map<String, Object> session() {
        return jdbcTemplate.queryForMap(
                "SELECT id, token_hash, expires_at FROM refresh_tokens WHERE user_id = ?", user.getId()
        );
    }

    // 응답 Set-Cookie의 Refresh 토큰 값
    private String cookieValue(MvcResult result) {
        return find(COOKIE_VALUE, result.getResponse().getHeader(HttpHeaders.SET_COOKIE));
    }

    // 패턴의 첫 그룹 추출
    private String find(Pattern pattern, String text) {
        Matcher matcher = pattern.matcher(text);
        assertThat(matcher.find()).isTrue();
        return matcher.group(1);
    }
}

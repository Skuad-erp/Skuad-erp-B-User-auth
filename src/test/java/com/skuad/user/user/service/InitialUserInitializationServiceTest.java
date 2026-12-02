package com.skuad.user.user.service;

import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import com.skuad.user.user.repository.UserRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.jpa.test.autoconfigure.TestEntityManager;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

// 초기 사용자 계정의 저장과 재실행, 실패 시 롤백 검증 (임시 PostgreSQL 사용)
@DataJpaTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Import({InitialUserInitializationService.class, InitialUserInitializationServiceTest.PasswordConfig.class})
class InitialUserInitializationServiceTest {

    // 테스트용 초기 비밀번호 (폐기되는 DB에서만 사용)
    private static final String PASSWORD = "SeedPass123!";

    // 사용자 CSV 헤더 (운영 리소스와 같은 컬럼 순서)
    private static final String HEADER = "employee_number,name,position,role,tenancy_type,tenancy_code,status,created_at\n";

    // 초기화 서비스: 초기 사용자 생성 검증 대상
    @Autowired
    private InitialUserInitializationService initializer;

    // 사용자 Repository: 생성 결과와 기존 계정 유지 확인
    @Autowired
    private UserRepository userRepository;

    // JPA 테스트 보조 객체: 메모리의 엔티티를 비운 뒤 실제 DB 값 재조회
    @Autowired
    private TestEntityManager entityManager;

    // 비밀번호 해시 도구: 저장한 해시와 초기 비밀번호의 일치 확인
    @Autowired
    private PasswordEncoder passwordEncoder;

    // 제공된 CSV 사용자 8명의 필드와 해시 저장 확인
    @Test
    @DisplayName("CSV 초기 사용자 8명 생성과 BCrypt 비밀번호 저장")
    void CSV_초기_사용자_8명_생성과_BCrypt_비밀번호_저장() {
        initializer.initialize(new ClassPathResource("seed/users.csv"), PASSWORD);

        assertThat(userRepository.count()).isEqualTo(8);
        User admin = userRepository.findByEmployeeNumber("ADMIN").orElseThrow();
        assertThat(admin.getRole()).isEqualTo(UserRole.ADMIN);
        assertThat(admin.getStatus()).isEqualTo(UserStatus.ACTIVE);
        assertThat(admin.isPasswordChangeRequired()).isFalse();
        assertThat(admin.getPosition()).isNull();
        assertThat(admin.getCreatedAt()).isEqualTo(Instant.parse("2025-12-31T15:00:00Z"));
        assertThat(admin.getLastLoginAt()).isNull();
        assertThat(admin.getPasswordChangedAt()).isNull();
        assertThat(userRepository.findAll()).allSatisfy(user -> {
            assertThat(user.getPasswordHash()).isNotEqualTo(PASSWORD);
            assertThat(passwordEncoder.matches(PASSWORD, user.getPasswordHash())).isTrue();
            assertThat(user.getStatus()).isEqualTo(UserStatus.ACTIVE);
            assertThat(user.isPasswordChangeRequired()).isFalse();
        });
        User branch = userRepository.findByEmployeeNumber("BR005").orElseThrow();
        assertThat(branch.getTenancyCode()).isEqualTo("WH-BR-053");
        assertThat(branch.getCreatedAt()).isEqualTo(Instant.parse("2026-03-31T15:00:00Z"));
    }

    // 재실행에서 기존 사용자의 정보와 비밀번호를 유지하고 누락 계정만 생성
    @Test
    @DisplayName("재실행 시 기존 계정 유지와 누락 사용자 생성")
    void 재실행_시_기존_계정_유지와_누락_사용자_생성() {
        User existing = userRepository.saveAndFlush(new User(
                "HQ001",
                "기존 이름",
                "기존 직급",
                "existing-hash",
                UserRole.HQ_STAFF,
                "HQ",
                UserStatus.SUSPENDED,
                true,
                Instant.EPOCH
        ));

        initializer.initialize(new ClassPathResource("seed/users.csv"), PASSWORD);
        initializer.initialize(new ClassPathResource("seed/users.csv"), "");
        entityManager.flush();
        entityManager.clear();

        assertThat(userRepository.count()).isEqualTo(8);
        User found = userRepository.findByEmployeeNumber("HQ001").orElseThrow();
        assertThat(found.getId()).isEqualTo(existing.getId());
        assertThat(found.getName()).isEqualTo("기존 이름");
        assertThat(found.getPosition()).isEqualTo("기존 직급");
        assertThat(found.getPasswordHash()).isEqualTo("existing-hash");
        assertThat(found.getRole()).isEqualTo(UserRole.HQ_STAFF);
        assertThat(found.getStatus()).isEqualTo(UserStatus.SUSPENDED);
        assertThat(found.isPasswordChangeRequired()).isTrue();
        assertThat(found.getCreatedAt()).isEqualTo(Instant.EPOCH);
    }

    // 새 계정이 필요한 경우 비밀번호 누락 거부
    @Test
    @DisplayName("초기 비밀번호 누락 시 사용자 생성 거부")
    void 초기_비밀번호_누락_시_사용자_생성_거부() {
        assertThatThrownBy(() -> initializer.initialize(new ClassPathResource("seed/users.csv"), ""))
                .isInstanceOf(IllegalStateException.class);
    }

    // 테스트 바깥의 서비스 트랜잭션이 첫 행 저장까지 되돌리는지 확인
    @Test
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @DisplayName("CSV 오류 발생 시 앞서 생성한 사용자 전체 롤백")
    void CSV_오류_발생_시_앞서_생성한_사용자_전체_롤백() {
        ByteArrayResource csv = csv(
                "HQ901,테스트,,HQ_STAFF,HQ,HQ,ACTIVE,2026-01-01\n"
                + "BR901,테스트,,BRANCH_STAFF,HQ,WH-BR-001,ACTIVE,2026-01-01\n"
        );

        assertThatThrownBy(() -> initializer.initialize(csv, PASSWORD))
                .isInstanceOf(IllegalStateException.class);

        assertThat(userRepository.existsByEmployeeNumber("HQ901")).isFalse();
        assertThat(userRepository.existsByEmployeeNumber("BR901")).isFalse();
    }

    // 허용 길이와 바이트 수, 조합을 벗어난 초기 비밀번호 거부
    @ParameterizedTest
    @ValueSource(strings = {
            "short1",
            "abcdefgh",
            "12345678",
            "A1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "Ab1가가가가가가가가가가가가가가가가가가가가가가가가"
    })
    @DisplayName("초기 비밀번호 정책 위반 거부")
    void 초기_비밀번호_정책_위반_거부(String password) {
        assertThatThrownBy(() -> initializer.initialize(new ClassPathResource("seed/users.csv"), password))
                .isInstanceOf(IllegalStateException.class);
    }

    // 헤더, 컬럼 수와 날짜가 잘못된 CSV 거부
    @ParameterizedTest
    @ValueSource(strings = {
            "wrong-header\n",
            "employee_number,name,position,role,tenancy_type,tenancy_code,status,created_at\n"
                    + "HQ901,테스트\n",
            "employee_number,name,position,role,tenancy_type,tenancy_code,status,created_at\n"
                    + "HQ901,테스트,,HQ_STAFF,HQ,HQ,ACTIVE,2026-02-30\n"
    })
    @DisplayName("잘못된 CSV 형식과 날짜 거부")
    void 잘못된_CSV_형식과_날짜_거부(String content) {
        assertThatThrownBy(() -> initializer.initialize(
                new ByteArrayResource(content.getBytes(StandardCharsets.UTF_8)),
                PASSWORD
        )).isInstanceOf(IllegalStateException.class);
    }

    // UTF-8로 읽을 수 없는 바이트를 대체 문자 없이 거부
    @Test
    @DisplayName("잘못된 UTF-8 사용자 CSV 거부")
    void 잘못된_UTF8_사용자_CSV_거부() {
        ByteArrayResource csv = new ByteArrayResource(new byte[]{(byte) 0xC3, 0x28});

        assertThatThrownBy(() -> initializer.initialize(csv, PASSWORD))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("초기 사용자 CSV를 UTF-8로 읽을 수 없습니다.");
    }

    // 문자열을 UTF-8 테스트 CSV로 구성
    private static ByteArrayResource csv(String rows) {
        return new ByteArrayResource((HEADER + rows).getBytes(StandardCharsets.UTF_8));
    }

    // JPA 슬라이스에서 사용할 실제 BCrypt 비밀번호 해시 도구 구성
    @TestConfiguration(proxyBeanMethods = false)
    static class PasswordConfig {

        // 초기 사용자 저장 테스트용 BCrypt 비밀번호 해시 도구 등록
        @Bean
        PasswordEncoder passwordEncoder() {
            return new BCryptPasswordEncoder();
        }
    }
}

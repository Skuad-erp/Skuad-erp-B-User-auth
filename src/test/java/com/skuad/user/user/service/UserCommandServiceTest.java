package com.skuad.user.user.service;

import com.skuad.user.global.exception.BusinessException;
import com.skuad.user.global.exception.ErrorCode;
import com.skuad.user.user.client.InventoryTenancyClient;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import com.skuad.user.user.dto.UserCreateRequest;
import com.skuad.user.user.dto.UserCreateResponse;
import com.skuad.user.user.password.TemporaryPasswordGenerator;
import com.skuad.user.user.repository.UserRepository;
import org.hibernate.exception.ConstraintViolationException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

// 사용자 등록의 역할과 소속 확인, Inventory 호출 조건, 비밀번호 발급과 저장값 검증
class UserCommandServiceTest {

    // 등록 시각 기준 (UTC)
    private static final Instant NOW = Instant.parse("2026-12-17T03:00:00Z");

    // 사용자 Repository 대역: 중복 확인 결과와 저장 대상 확인
    private UserRepository userRepository;

    // Inventory 소속 확인 대역: 호출 여부와 정규 코드 반환 지정
    private InventoryTenancyClient inventoryTenancyClient;

    // 비밀번호 해시 도구 대역: 해시할 원문 확인
    private PasswordEncoder passwordEncoder;

    // 사용자 등록 서비스: 고정 Clock과 대역으로 등록 분기 검증
    private UserCommandService service;

    // 고정 임시 비밀번호와 단순 해시 규칙으로 서비스 구성
    @BeforeEach
    void setUp() {
        userRepository = mock(UserRepository.class);
        inventoryTenancyClient = mock(InventoryTenancyClient.class);
        passwordEncoder = mock(PasswordEncoder.class);
        TemporaryPasswordGenerator generator = mock(TemporaryPasswordGenerator.class);
        when(generator.generate()).thenReturn("Temp2345abcd");
        when(passwordEncoder.encode(any())).thenAnswer(invocation -> "hash:" + invocation.getArgument(0));
        service = new UserCommandService(
                userRepository,
                inventoryTenancyClient,
                generator,
                passwordEncoder,
                Clock.fixed(NOW, ZoneOffset.UTC)
        );
    }

    // 본사 역할은 Inventory 없이 HQ로 저장하고 AUTO 원문은 응답에만 반환
    @Test
    @DisplayName("본사 역할 AUTO 등록의 Inventory 생략과 저장값")
    void 본사_역할_AUTO_등록의_Inventory_생략과_저장값() {
        UserCreateResponse response = service.register(request("HQ003", "HQ_STAFF", "HQ", "AUTO", null));

        User saved = savedUser();
        assertThat(saved.getTenancyCode()).isEqualTo("HQ");
        assertThat(saved.getStatus()).isEqualTo(UserStatus.PENDING);
        assertThat(saved.isPasswordChangeRequired()).isTrue();
        assertThat(saved.getCreatedAt()).isEqualTo(NOW);
        assertThat(saved.getPasswordChangedAt()).isNull();
        assertThat(saved.getPasswordHash()).isEqualTo("hash:Temp2345abcd");
        assertThat(response.temporaryPassword()).isEqualTo("Temp2345abcd");
        assertThat(response.status()).isEqualTo(UserStatus.PENDING);
        verifyNoInteractions(inventoryTenancyClient);
    }

    // 지점 역할은 Inventory가 반환한 정규 코드로 저장하고 MANUAL은 입력 원문 해시와 null 응답
    @Test
    @DisplayName("지점 역할 MANUAL 등록의 정규 소속 코드와 null 임시 비밀번호")
    void 지점_역할_MANUAL_등록의_정규_소속_코드와_null_임시_비밀번호() {
        when(inventoryTenancyClient.verifyActiveBranch("wh-br-001")).thenReturn("WH-BR-001");

        UserCreateResponse response = service.register(
                request("BR006", "BRANCH_STAFF", "wh-br-001", "MANUAL", "Manual1234"));

        User saved = savedUser();
        assertThat(saved.getTenancyCode()).isEqualTo("WH-BR-001");
        assertThat(saved.getPasswordHash()).isEqualTo("hash:Manual1234");
        assertThat(response.temporaryPassword()).isNull();
    }

    // 본사 역할의 지점 소속과 지점 역할의 HQ 소속은 조회와 호출 없이 거부
    @ParameterizedTest
    @CsvSource({"HQ_STAFF,WH-BR-001", "BRANCH_MANAGER,HQ"})
    @DisplayName("역할과 소속 불일치의 조회와 호출 없는 거부")
    void 역할과_소속_불일치의_조회와_호출_없는_거부(String role, String tenancyCode) {
        String number = role.startsWith("HQ") ? "HQ003" : "BR006";

        assertError(request(number, role, tenancyCode, "AUTO", null), ErrorCode.USER_ROLE_TENANCY_MISMATCH);
        verifyNoInteractions(userRepository, inventoryTenancyClient);
    }

    // 이미 있는 사번은 Inventory 호출 전에 거부
    @Test
    @DisplayName("사번 중복의 Inventory 호출 없는 거부")
    void 사번_중복의_Inventory_호출_없는_거부() {
        when(userRepository.existsByEmployeeNumber("BR006")).thenReturn(true);

        assertError(request("BR006", "BRANCH_STAFF", "WH-BR-001", "AUTO", null),
                ErrorCode.USER_EMPLOYEE_NUMBER_DUPLICATED);
        verifyNoInteractions(inventoryTenancyClient);
    }

    // Inventory 확인 실패는 저장하지 않고 같은 오류 전달
    @Test
    @DisplayName("Inventory 확인 실패의 저장 생략")
    void Inventory_확인_실패의_저장_생략() {
        when(inventoryTenancyClient.verifyActiveBranch("WH-BR-001"))
                .thenThrow(new BusinessException(ErrorCode.USER_TENANCY_SERVICE_UNAVAILABLE));

        assertError(request("BR006", "BRANCH_STAFF", "WH-BR-001", "AUTO", null),
                ErrorCode.USER_TENANCY_SERVICE_UNAVAILABLE);
        verify(userRepository, never()).saveAndFlush(any());
    }

    // 저장 단계의 사번 UNIQUE 위반만 중복 사번으로 변환하고 다른 무결성 오류는 그대로 전달
    @Test
    @DisplayName("사번 UNIQUE 위반만 중복 사번 변환")
    void 사번_UNIQUE_위반만_중복_사번_변환() {
        when(userRepository.saveAndFlush(any())).thenThrow(integrityError("uk_users_employee_number"));
        assertError(request("HQ003", "HQ_STAFF", "HQ", "AUTO", null), ErrorCode.USER_EMPLOYEE_NUMBER_DUPLICATED);

        DataIntegrityViolationException other = integrityError("ck_users_role");
        doThrow(other).when(userRepository).saveAndFlush(any());
        assertThatThrownBy(() -> service.register(request("HQ003", "HQ_STAFF", "HQ", "AUTO", null)))
                .isSameAs(other);
    }

    // 등록 요청 생성 (이름과 직급 고정)
    private UserCreateRequest request(
            String employeeNumber,
            String role,
            String tenancyCode,
            String issueType,
            String password
    ) {
        return new UserCreateRequest(
                employeeNumber,
                "문채이",
                "직원",
                role,
                tenancyCode,
                issueType,
                password
        );
    }

    // 저장 요청된 사용자 조회
    private User savedUser() {
        ArgumentCaptor<User> captor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).saveAndFlush(captor.capture());
        return captor.getValue();
    }

    // 지정한 제약 이름을 원인으로 가진 무결성 오류 생성
    private DataIntegrityViolationException integrityError(String constraintName) {
        return new DataIntegrityViolationException("constraint violation",
                new ConstraintViolationException("violation", new SQLException("violation"), constraintName));
    }

    // 지정한 오류 코드의 업무 예외 발생 확인
    private void assertError(UserCreateRequest request, ErrorCode errorCode) {
        assertThatThrownBy(() -> service.register(request))
                .isInstanceOfSatisfying(BusinessException.class, exception ->
                        assertThat(exception.getErrorCode()).isEqualTo(errorCode));
    }
}

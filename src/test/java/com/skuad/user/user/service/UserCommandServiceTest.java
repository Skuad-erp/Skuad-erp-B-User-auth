package com.skuad.user.user.service;

import com.skuad.user.auth.repository.RefreshTokenRepository;
import com.skuad.user.global.exception.BusinessException;
import com.skuad.user.global.exception.ErrorCode;
import com.skuad.user.user.client.InventoryTenancyClient;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import com.skuad.user.user.dto.UserCreateRequest;
import com.skuad.user.user.dto.UserCreateResponse;
import com.skuad.user.user.dto.UserDetailResponse;
import com.skuad.user.user.dto.UserPasswordResetResponse;
import com.skuad.user.user.dto.UserStatusResponse;
import com.skuad.user.user.dto.UserUpdateRequest;
import com.skuad.user.user.password.TemporaryPasswordGenerator;
import com.skuad.user.user.repository.UserRepository;
import org.hibernate.exception.ConstraintViolationException;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

// 사용자 등록, 수정, 정지/해제/비밀번호 초기화의 역할과 소속 확인, Inventory 호출 조건, 비밀번호 발급, 저장값과 세션 삭제 검증
class UserCommandServiceTest {

    // 등록 시각 기준 (UTC)
    private static final Instant NOW = Instant.parse("2026-12-17T03:00:00Z");

    // JSON 변환 도구: 수정 요청의 생략과 null을 실제 요청과 같은 방식으로 변환
    private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

    // 사용자 Repository 대역: 중복 확인 결과와 저장 대상 확인
    private UserRepository userRepository;

    // Inventory 소속 확인 대역: 호출 여부와 정규 코드 반환 지정
    private InventoryTenancyClient inventoryTenancyClient;

    // 비밀번호 해시 도구 대역: 해시할 원문 확인
    private PasswordEncoder passwordEncoder;

    // Refresh 토큰 Repository 대역: 역할이나 소속 변경, 정지/비밀번호 초기화 시 세션 삭제 호출 확인
    private RefreshTokenRepository refreshTokenRepository;

    // 트랜잭션 관리자 대역: 수정 실패 시 롤백 요청 확인
    private PlatformTransactionManager transactionManager;

    // 사용자 등록과 수정 서비스: 고정 Clock과 대역으로 등록, 수정, 정지/해제/비밀번호 초기화 분기 검증
    private UserCommandService service;

    // 고정 임시 비밀번호와 단순 해시 규칙으로 서비스 구성
    @BeforeEach
    void setUp() {
        userRepository = mock(UserRepository.class);
        inventoryTenancyClient = mock(InventoryTenancyClient.class);
        passwordEncoder = mock(PasswordEncoder.class);
        refreshTokenRepository = mock(RefreshTokenRepository.class);
        transactionManager = mock(PlatformTransactionManager.class);
        TemporaryPasswordGenerator generator = mock(TemporaryPasswordGenerator.class);
        when(generator.generate()).thenReturn("Temp2345abcd");
        when(passwordEncoder.encode(any())).thenAnswer(invocation -> "hash:" + invocation.getArgument(0));
        service = new UserCommandService(
                userRepository,
                inventoryTenancyClient,
                generator,
                passwordEncoder,
                Clock.fixed(NOW, ZoneOffset.UTC),
                refreshTokenRepository,
                new TransactionTemplate(transactionManager)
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

    // 이름만 전달하면 나머지 값을 유지하고 Inventory 호출과 세션 삭제 생략
    @Test
    @DisplayName("이름만 수정의 나머지 값 유지와 Inventory, 세션 삭제 생략")
    void 이름만_수정의_나머지_값_유지와_Inventory_세션_삭제_생략() {
        User user = user(UserRole.BRANCH_STAFF, "WH-BR-001");
        givenUser(user, user);

        UserDetailResponse response = service.update("BR006", update("{\"name\":\"새이름\"}"));

        assertThat(response.name()).isEqualTo("새이름");
        assertThat(response.position()).isEqualTo("직원");
        assertThat(response.role()).isEqualTo(UserRole.BRANCH_STAFF);
        assertThat(response.tenancyCode()).isEqualTo("WH-BR-001");
        verifyNoInteractions(inventoryTenancyClient);
        verify(refreshTokenRepository, never()).deleteAllByUser_Id(any());
    }

    // 직급의 명시적인 null은 직급 제거, 생략한 이름은 유지
    @Test
    @DisplayName("직급 null의 직급 제거와 이름 유지")
    void 직급_null의_직급_제거와_이름_유지() {
        User user = user(UserRole.BRANCH_STAFF, "WH-BR-001");
        givenUser(user, user);

        UserDetailResponse response = service.update("BR006", update("{\"position\":null}"));

        assertThat(response.position()).isNull();
        assertThat(response.name()).isEqualTo("기존이름");
        verify(refreshTokenRepository, never()).deleteAllByUser_Id(any());
    }

    // 본사에서 지점으로 이동하면 Inventory 정규 코드로 저장하고 사번, 상태, 변경 의무를 유지한 채 세션 삭제
    @Test
    @DisplayName("본사에서 지점 이동의 정규 코드 저장과 사번 보존 및 세션 삭제")
    void 본사에서_지점_이동의_정규_코드_저장과_사번_보존_및_세션_삭제() {
        User user = new User("HQ003", "기존이름", "직원", "hash", UserRole.HQ_STAFF, "HQ", UserStatus.PENDING, true, NOW);
        givenUser(user, user);
        when(inventoryTenancyClient.verifyActiveBranch("wh-br-002")).thenReturn("WH-BR-002");

        UserDetailResponse response = service.update(
                "BR006",
                update("{\"role\":\"BRANCH_MANAGER\",\"tenancyCode\":\"wh-br-002\"}")
        );

        assertThat(response.employeeNumber()).isEqualTo("HQ003");
        assertThat(response.role()).isEqualTo(UserRole.BRANCH_MANAGER);
        assertThat(response.tenancyCode()).isEqualTo("WH-BR-002");
        assertThat(response.status()).isEqualTo(UserStatus.PENDING);
        assertThat(response.passwordChangeRequired()).isTrue();
        verify(inventoryTenancyClient).verifyActiveBranch("wh-br-002");
        verify(refreshTokenRepository).deleteAllByUser_Id(user.getId());
    }

    // 소속이 유지되는 같은 지점 안의 역할 변경은 Inventory를 호출하지 않고 세션 삭제
    @Test
    @DisplayName("같은 지점 역할 변경의 Inventory 생략과 세션 삭제")
    void 같은_지점_역할_변경의_Inventory_생략과_세션_삭제() {
        User user = user(UserRole.BRANCH_STAFF, "WH-BR-001");
        givenUser(user, user);

        UserDetailResponse response = service.update("BR006", update("{\"role\":\"BRANCH_MANAGER\"}"));

        assertThat(response.role()).isEqualTo(UserRole.BRANCH_MANAGER);
        verifyNoInteractions(inventoryTenancyClient);
        verify(refreshTokenRepository).deleteAllByUser_Id(user.getId());
    }

    // 표기만 다른 같은 소속을 보내면 Inventory 정규 코드가 현재 값과 같아 실제 변경 없음
    @Test
    @DisplayName("정규 코드가 같은 소속 재전송의 세션 유지")
    void 정규_코드가_같은_소속_재전송의_세션_유지() {
        User user = user(UserRole.BRANCH_STAFF, "WH-BR-001");
        givenUser(user, user);
        when(inventoryTenancyClient.verifyActiveBranch("wh-br-001")).thenReturn("WH-BR-001");

        UserDetailResponse response = service.update("BR006", update("{\"tenancyCode\":\"wh-br-001\"}"));

        assertThat(response.tenancyCode()).isEqualTo("WH-BR-001");
        verify(refreshTokenRepository, never()).deleteAllByUser_Id(any());
    }

    // 역할과 소속 조합 오류와 ADMIN 보호는 Inventory 호출과 사용자 락 전에 거부
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "BRANCH_STAFF|WH-BR-001|{\"role\":\"HQ_STAFF\"}|USER_ROLE_TENANCY_MISMATCH",
            "HQ_STAFF|HQ|{\"tenancyCode\":\"WH-BR-001\"}|USER_ROLE_TENANCY_MISMATCH",
            "ADMIN|HQ|{\"role\":\"HQ_MANAGER\"}|USER_ADMIN_PROTECTED",
            "ADMIN|HQ|{\"tenancyCode\":\"WH-BR-001\"}|USER_ADMIN_PROTECTED"
    })
    @DisplayName("조합 오류와 ADMIN 보호의 Inventory와 락 생략")
    void 조합_오류와_ADMIN_보호의_Inventory와_락_생략(UserRole role, String tenancyCode, String body, ErrorCode errorCode) {
        User user = user(role, tenancyCode);
        givenUser(user, user);

        assertUpdateError(body, errorCode);
        verifyNoInteractions(inventoryTenancyClient);
        verify(userRepository, never()).findByEmployeeNumberForUpdate(any());
    }

    // ADMIN 계정은 같은 HQ 소속을 보내도 이름과 직급 수정 허용
    @Test
    @DisplayName("ADMIN 이름과 직급 수정 허용")
    void ADMIN_이름과_직급_수정_허용() {
        User admin = user(UserRole.ADMIN, "HQ");
        givenUser(admin, admin);

        UserDetailResponse response = service.update(
                "BR006",
                update("{\"name\":\"관리자\",\"position\":\"팀장\",\"tenancyCode\":\"HQ\"}")
        );

        assertThat(response.name()).isEqualTo("관리자");
        assertThat(response.position()).isEqualTo("팀장");
        assertThat(response.role()).isEqualTo(UserRole.ADMIN);
        verify(refreshTokenRepository, never()).deleteAllByUser_Id(any());
    }

    // Inventory의 잘못된 소속과 확인 실패는 사용자 락 전에 종료되어 변경 미반영
    @ParameterizedTest
    @EnumSource(value = ErrorCode.class, names = {"USER_TENANCY_INVALID", "USER_TENANCY_SERVICE_UNAVAILABLE"})
    @DisplayName("Inventory 400과 503의 변경 미반영")
    void Inventory_400과_503의_변경_미반영(ErrorCode errorCode) {
        User user = user(UserRole.BRANCH_STAFF, "WH-BR-001");
        givenUser(user, user);
        when(inventoryTenancyClient.verifyActiveBranch("WH-BR-002")).thenThrow(new BusinessException(errorCode));

        assertUpdateError("{\"name\":\"새이름\",\"tenancyCode\":\"WH-BR-002\"}", errorCode);
        assertThat(user.getName()).isEqualTo("기존이름");
        assertThat(user.getTenancyCode()).isEqualTo("WH-BR-001");
        verify(userRepository, never()).findByEmployeeNumberForUpdate(any());
    }

    // 대상 사번이 없으면 404
    @Test
    @DisplayName("없는 사번 수정의 404")
    void 없는_사번_수정의_404() {
        when(userRepository.findByEmployeeNumber("BR006")).thenReturn(Optional.empty());

        assertUpdateError("{\"name\":\"새이름\"}", ErrorCode.USER_NOT_FOUND);
    }

    // 현재와 같은 소속 코드를 다시 보내면 소속 변경이 없어 Inventory를 호출하지 않고 이름만 수정
    @Test
    @DisplayName("같은 소속 재전송의 Inventory 생략과 이름 수정")
    void 같은_소속_재전송의_Inventory_생략과_이름_수정() {
        User user = user(UserRole.BRANCH_STAFF, "WH-BR-001");
        givenUser(user, user);

        UserDetailResponse response = service.update(
                "BR006",
                update("{\"name\":\"새이름\",\"tenancyCode\":\"WH-BR-001\"}")
        );

        assertThat(response.name()).isEqualTo("새이름");
        assertThat(response.tenancyCode()).isEqualTo("WH-BR-001");
        verifyNoInteractions(inventoryTenancyClient);
        verify(refreshTokenRepository, never()).deleteAllByUser_Id(any());
    }

    // 사전 조회 이후 다른 수정으로 소속이 바뀌면 락 해제 후 Inventory를 확인하고 다시 처리하며 생략한 직급은 최신 값 유지
    @Test
    @DisplayName("사전 조회 이후 소속 변경의 락 해제 후 Inventory 확인과 재처리")
    void 사전_조회_이후_소속_변경의_락_해제_후_Inventory_확인과_재처리() {
        User current = user(UserRole.BRANCH_STAFF, "WH-BR-002");
        User latest = new User("BR006", "기존이름", "팀장", "hash", UserRole.BRANCH_STAFF, "WH-BR-001",
                UserStatus.ACTIVE, false, NOW);
        givenUser(current, latest);
        when(inventoryTenancyClient.verifyActiveBranch("WH-BR-002")).thenReturn("WH-BR-002");

        UserDetailResponse response = service.update("BR006", update("{\"tenancyCode\":\"WH-BR-002\"}"));

        assertThat(response.tenancyCode()).isEqualTo("WH-BR-002");
        assertThat(response.position()).isEqualTo("팀장");
        // 첫 락 트랜잭션이 끝난 뒤 Inventory를 호출하고 두 번째 락에서 변경
        InOrder order = inOrder(userRepository, transactionManager, inventoryTenancyClient);
        order.verify(userRepository).findByEmployeeNumberForUpdate("BR006");
        order.verify(transactionManager).commit(any());
        order.verify(inventoryTenancyClient).verifyActiveBranch("WH-BR-002");
        order.verify(userRepository).findByEmployeeNumberForUpdate("BR006");
        verify(inventoryTenancyClient, times(1)).verifyActiveBranch(any());
        verify(refreshTokenRepository).deleteAllByUser_Id(latest.getId());
    }

    // 사전 조회 이후 다른 수정으로 역할이 바뀌어 최종 조합이 어긋나면 락 이후 거부하고 롤백
    @Test
    @DisplayName("사전 조회 이후 역할 변경의 락 이후 조합 오류와 롤백")
    void 사전_조회_이후_역할_변경의_락_이후_조합_오류와_롤백() {
        User current = user(UserRole.HQ_STAFF, "HQ");
        User latest = user(UserRole.BRANCH_STAFF, "WH-BR-001");
        givenUser(current, latest);

        assertUpdateError("{\"name\":\"새이름\",\"tenancyCode\":\"HQ\"}", ErrorCode.USER_ROLE_TENANCY_MISMATCH);
        assertThat(latest.getName()).isEqualTo("기존이름");
        verify(transactionManager).rollback(any());
        verify(refreshTokenRepository, never()).deleteAllByUser_Id(any());
    }

    // 정지는 강제 변경 의무를 유지한 채 SUSPENDED로 바꾸고 전체 세션 삭제
    @ParameterizedTest
    @CsvSource({"ACTIVE, false", "PENDING, true"})
    @DisplayName("정지의 SUSPENDED 전환과 변경 의무 유지 및 세션 삭제")
    void 정지의_SUSPENDED_전환과_변경_의무_유지_및_세션_삭제(UserStatus status, boolean passwordChangeRequired) {
        User user = givenLockedUser(UserRole.BRANCH_STAFF, status, passwordChangeRequired);

        UserStatusResponse response = service.suspend("BR006");

        assertThat(response.status()).isEqualTo(UserStatus.SUSPENDED);
        assertThat(response.passwordChangeRequired()).isEqualTo(passwordChangeRequired);
        verify(refreshTokenRepository).deleteAllByUser_Id(user.getId());
    }

    // 이미 정지된 대상의 정지는 변경 없이 현재 상태 반환
    @Test
    @DisplayName("이미 정지된 대상 정지의 현재 상태 반환과 세션 삭제 생략")
    void 이미_정지된_대상_정지의_현재_상태_반환과_세션_삭제_생략() {
        givenLockedUser(UserRole.BRANCH_STAFF, UserStatus.SUSPENDED, false);

        UserStatusResponse response = service.suspend("BR006");

        assertThat(response.status()).isEqualTo(UserStatus.SUSPENDED);
        verify(refreshTokenRepository, never()).deleteAllByUser_Id(any());
    }

    // 정지 해제는 강제 변경 의무가 남아 있으면 PENDING, 없으면 ACTIVE로 전환하고 세션은 건드리지 않음
    @ParameterizedTest
    @CsvSource({"true, PENDING", "false, ACTIVE"})
    @DisplayName("정지 해제의 변경 의무에 따른 상태 전환")
    void 정지_해제의_변경_의무에_따른_상태_전환(boolean passwordChangeRequired, UserStatus expected) {
        givenLockedUser(UserRole.BRANCH_STAFF, UserStatus.SUSPENDED, passwordChangeRequired);

        UserStatusResponse response = service.resume("BR006");

        assertThat(response.status()).isEqualTo(expected);
        assertThat(response.passwordChangeRequired()).isEqualTo(passwordChangeRequired);
        verifyNoInteractions(refreshTokenRepository);
    }

    // 정지 상태가 아닌 대상의 해제는 ADMIN을 포함해 변경 없이 현재 상태 반환
    @ParameterizedTest
    @CsvSource({"BRANCH_STAFF, PENDING", "BRANCH_STAFF, ACTIVE", "ADMIN, ACTIVE"})
    @DisplayName("정지 상태가 아닌 대상 해제의 현재 상태 반환")
    void 정지_상태가_아닌_대상_해제의_현재_상태_반환(UserRole role, UserStatus status) {
        givenLockedUser(role, status, status == UserStatus.PENDING);

        UserStatusResponse response = service.resume("BR006");

        assertThat(response.status()).isEqualTo(status);
        verifyNoInteractions(refreshTokenRepository);
    }

    // 초기화는 새 임시 비밀번호 해시와 변경 의무를 저장하고 PENDING 전환, 마지막 변경 시각은 유지
    @Test
    @DisplayName("초기화의 임시 비밀번호 해시 저장과 PENDING 전환 및 세션 삭제")
    void 초기화의_임시_비밀번호_해시_저장과_PENDING_전환_및_세션_삭제() {
        User user = givenLockedUser(UserRole.BRANCH_STAFF, UserStatus.ACTIVE, false);
        Instant changedAt = NOW.minusSeconds(3600);
        user.changePassword("old-hash", changedAt);

        UserPasswordResetResponse response = service.resetPassword("BR006");

        assertThat(response.temporaryPassword()).isEqualTo("Temp2345abcd");
        assertThat(response.status()).isEqualTo(UserStatus.PENDING);
        assertThat(response.passwordChangeRequired()).isTrue();
        assertThat(user.getPasswordHash()).isEqualTo("hash:Temp2345abcd");
        assertThat(user.getPasswordChangedAt()).isEqualTo(changedAt);
        verify(refreshTokenRepository).deleteAllByUser_Id(user.getId());
    }

    // 정지된 대상의 초기화는 SUSPENDED를 유지한 채 비밀번호와 변경 의무만 변경
    @Test
    @DisplayName("정지된 대상 초기화의 SUSPENDED 유지")
    void 정지된_대상_초기화의_SUSPENDED_유지() {
        givenLockedUser(UserRole.BRANCH_STAFF, UserStatus.SUSPENDED, false);

        UserPasswordResetResponse response = service.resetPassword("BR006");

        assertThat(response.status()).isEqualTo(UserStatus.SUSPENDED);
        assertThat(response.passwordChangeRequired()).isTrue();
    }

    // ADMIN 계정의 정지/비밀번호 초기화는 상태, 비밀번호와 세션 변경 없이 거부
    @Test
    @DisplayName("ADMIN 정지와 초기화의 거부와 변경 없음")
    void ADMIN_정지와_초기화의_거부와_변경_없음() {
        User admin = givenLockedUser(UserRole.ADMIN, UserStatus.ACTIVE, false);

        assertBusinessError(() -> service.suspend("BR006"), ErrorCode.USER_ADMIN_PROTECTED);
        assertBusinessError(() -> service.resetPassword("BR006"), ErrorCode.USER_ADMIN_PROTECTED);
        assertThat(admin.getStatus()).isEqualTo(UserStatus.ACTIVE);
        assertThat(admin.getPasswordHash()).isEqualTo("hash");
        verifyNoInteractions(refreshTokenRepository, passwordEncoder);
    }

    // 대상 사번이 없으면 정지/해제/비밀번호 초기화 모두 404
    @Test
    @DisplayName("없는 사번 정지, 해제와 초기화의 404")
    void 없는_사번_정지_해제와_초기화의_404() {
        when(userRepository.findByEmployeeNumberForUpdate("BR006")).thenReturn(Optional.empty());

        assertBusinessError(() -> service.suspend("BR006"), ErrorCode.USER_NOT_FOUND);
        assertBusinessError(() -> service.resume("BR006"), ErrorCode.USER_NOT_FOUND);
        assertBusinessError(() -> service.resetPassword("BR006"), ErrorCode.USER_NOT_FOUND);
    }

    // 락 조회가 반환할 상태 변경 대상 사용자 지정 (사번 BR006, 소속은 역할에 맞춰 지정)
    private User givenLockedUser(UserRole role, UserStatus status, boolean passwordChangeRequired) {
        String tenancyCode = "HQ".equals(role.getTenancyType()) ? "HQ" : "WH-BR-001";
        User user = new User("BR006", "기존이름", "직원", "hash", role, tenancyCode, status, passwordChangeRequired, NOW);
        when(userRepository.findByEmployeeNumberForUpdate("BR006")).thenReturn(Optional.of(user));
        return user;
    }

    // 지정한 오류 코드의 업무 예외 발생 확인 (정지/해제/비밀번호 초기화)
    private void assertBusinessError(ThrowingCallable action, ErrorCode errorCode) {
        assertThatThrownBy(action)
                .isInstanceOfSatisfying(BusinessException.class, exception ->
                        assertThat(exception.getErrorCode()).isEqualTo(errorCode));
    }

    // 수정 대상 사용자 생성 (사번 BR006, 이름과 직급 고정, ACTIVE)
    private User user(UserRole role, String tenancyCode) {
        return new User("BR006", "기존이름", "직원", "hash", role, tenancyCode, UserStatus.ACTIVE, false, NOW);
    }

    // 사전 조회와 락 조회가 각각 반환할 사용자 지정
    private void givenUser(User current, User latest) {
        when(userRepository.findByEmployeeNumber("BR006")).thenReturn(Optional.of(current));
        when(userRepository.findByEmployeeNumberForUpdate("BR006")).thenReturn(Optional.of(latest));
    }

    // 실제 JSON 변환으로 수정 요청 생성 (생략과 null 구분 유지)
    private UserUpdateRequest update(String json) {
        return JSON_MAPPER.readValue(json, UserUpdateRequest.class);
    }

    // 지정한 오류 코드의 수정 실패 확인
    private void assertUpdateError(String body, ErrorCode errorCode) {
        assertThatThrownBy(() -> service.update("BR006", update(body)))
                .isInstanceOfSatisfying(BusinessException.class, exception ->
                        assertThat(exception.getErrorCode()).isEqualTo(errorCode));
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

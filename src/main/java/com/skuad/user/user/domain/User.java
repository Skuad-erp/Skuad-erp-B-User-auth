package com.skuad.user.user.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;

// 사용자 계정 엔티티 (사번, 역할, 소속과 비밀번호 변경 의무)
@Entity
@Table(name = "users")
@Getter
// 필드 임의 변경 방지를 위한 전체 Setter 미사용

@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    // 사번: 로그인과 다른 서비스의 사용자 참조에 사용
    @Column(name = "employee_number", nullable = false, unique = true, length = 32)
    private String employeeNumber;

    // 이름: 화면 표시와 업무 처리자 기록에 사용
    @Column(nullable = false, length = 30)
    private String name;

    // 사용자 직급 (미입력 시 null)
    @Column(length = 20)
    private String position;

    // 비밀번호 해시: 원문 대신 BCrypt 해시로 저장
    @Column(name = "password_hash", nullable = false, length = 100)
    private String passwordHash;

    // 역할: API 접근 권한 구분 (enum 이름 문자열로 저장)
    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private UserRole role;

    // 소속 코드: 본사는 HQ, 지점은 Inventory의 지점 창고 코드로 저장
    @Column(name = "tenancy_code", nullable = false, length = 20)
    private String tenancyCode;

    // 계정 상태: 비밀번호 변경 대기, 사용 가능과 정지 구분 (enum 이름 문자열로 저장)
    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private UserStatus status;

    // 등록일: 기존 초기 데이터의 등록일 보존을 위해 Auditing 대신 직접 지정
    // TIMESTAMPTZ와 대응하는 UTC 시점인 Instant로 저장하고 화면 응답에서 서울 기준으로 변환
    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    // 마지막 로그인 시각 (로그인 이력이 없으면 null)
    @Column(name = "last_login_at")
    private Instant lastLoginAt;

    // 마지막 비밀번호 변경 시각 (변경 이력이 없으면 null)
    @Column(name = "password_changed_at")
    private Instant passwordChangedAt;

    // 비밀번호 변경 의무: 업무 이용 전 변경 필요 여부 (정지 중에도 보존)
    @Column(name = "password_change_required", nullable = false)
    private boolean passwordChangeRequired;

    // 생성자: 로그인과 비밀번호 변경 이력이 없는 사용자 계정 생성
    // 호출하는 쪽에서 검증한 사번, 역할과 소속, 비밀번호 해시와 초기 상태를 전달해야 함
    public User(
            String employeeNumber,
            String name,
            String position,
            String passwordHash,
            UserRole role,
            String tenancyCode,
            UserStatus status,
            boolean passwordChangeRequired,
            Instant createdAt
    ) {
        this.employeeNumber = employeeNumber;
        this.name = name;
        this.position = position;
        this.passwordHash = passwordHash;
        this.role = role;
        this.tenancyCode = tenancyCode;
        this.status = status;
        this.passwordChangeRequired = passwordChangeRequired;
        this.createdAt = createdAt;
    }

    // 비밀번호와 상태 확인을 마친 로그인 시각 반영 (Dirty Checking: JPA 변경 감지로 DB에 반영)
    public void recordLogin(Instant loggedInAt) {
        this.lastLoginAt = loggedInAt;
    }

    // 이름/직급 변경 (Dirty Checking: JPA 변경 감지로 DB에 반영)
    public void updateProfile(String name, String position) {
        this.name = name;
        this.position = position;
    }

    // 역할/소속 변경, 그 외 값은 유지 (Dirty Checking: JPA 변경 감지로 DB에 반영)
    // 호출하는 쪽에서 역할과 소속 조합, 지점 활성 여부를 확인한 값을 전달해야 함
    public void changeAffiliation(UserRole role, String tenancyCode) {
        this.role = role;
        this.tenancyCode = tenancyCode;
    }

    // 비밀번호 해시와 변경 시각 갱신, 변경 의무 해제 및 PENDING의 ACTIVE 전환 (Dirty Checking: JPA 변경 감지로 DB에 반영)
    public void changePassword(String passwordHash, Instant changedAt) {
        this.passwordHash = passwordHash;
        this.passwordChangedAt = changedAt;

        this.passwordChangeRequired = false;

        if (this.status == UserStatus.PENDING) {
            this.status = UserStatus.ACTIVE;
        }
    }

    // 계정 정지 상태(SUSPENDED)로 변경, 그 외 값은 유지 (Dirty Checking: JPA 변경 감지로 DB에 반영)
    public void suspend() {
        this.status = UserStatus.SUSPENDED;
    }

    // 정지 해제: 변경 의무가 남아 있으면 PENDING, 없으면 ACTIVE (Dirty Checking: JPA 변경 감지로 DB에 반영)
    // 호출하는 쪽에서 정지 상태를 확인해야 함
    public void resume() {
        this.status =
                this.passwordChangeRequired
                ? UserStatus.PENDING
                : UserStatus.ACTIVE;
    }

    // 임시 비밀번호 해시 저장과 변경 의무 설정: SUSPENDED는 유지, 그 외는 PENDING 전환 (Dirty Checking: JPA 변경 감지로 DB에 반영)
    // 사용자가 직접 바꾼 시각이 아니므로 비밀번호 마지막 변경 시각은 유지
    public void resetPassword(String passwordHash) {
        this.passwordHash = passwordHash;
        this.passwordChangeRequired = true;

        if (this.status != UserStatus.SUSPENDED) {
            this.status = UserStatus.PENDING;
        }
    }
}

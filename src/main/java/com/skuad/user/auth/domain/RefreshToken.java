package com.skuad.user.auth.domain;

import com.skuad.user.user.domain.User;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;

// Refresh 토큰 엔티티 (로그인 세션별 토큰 해시, 고정 만료 시각)
@Entity
@Table(name = "refresh_tokens")
@Getter
// 필드 임의 변경 방지를 위한 전체 Setter 미사용

@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class RefreshToken {

    // Access 토큰의 sid로 사용하는 로그인 세션 식별자
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    // 사용자: 세션 소유자 연결 (한 사용자의 여러 로그인 세션 허용 - 회사pc, 노트북, 핸드폰 등)
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    // Refresh 토큰 해시: 원문 대신 SHA-256 해시로 저장 (64자리 16진수)
    // 토큰 회전(Refresh Token Rotation - RTR): 재발급 시 새 Refresh 토큰 발급과 저장된 해시 교체
    @Column(name = "token_hash", nullable = false, unique = true, length = 64)
    private String tokenHash;

    // 세션 만료 시각: 최초 로그인 시각 + Refresh 토큰 유효기간 (재발급 시 연장 없음)
    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    // 생성 시각: 로그인으로 세션을 생성한 시점
    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    // 재발급한 Refresh 토큰 해시 반영 (세션 식별자와 생성 및 만료 시각 유지)
    // Dirty Checking: JPA 변경 감지로 DB에 반영
    public void changeTokenHash(String tokenHash) {
        this.tokenHash = tokenHash;
    }

    // 생성자: 사용자와 Refresh 토큰 해시, 만료 시각과 생성 시각을 전달받아 로그인 세션 생성
    public RefreshToken(
            User user,
            String tokenHash,
            Instant expiresAt,
            Instant createdAt
    ) {
        this.user = user;
        this.tokenHash = tokenHash;
        this.expiresAt = expiresAt;
        this.createdAt = createdAt;
    }
}

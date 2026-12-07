package com.skuad.user.auth.repository;

import com.skuad.user.auth.domain.RefreshToken;
import org.springframework.data.jpa.repository.JpaRepository;

// Refresh 토큰 Repository (로그인 세션별 토큰 해시와 고정 만료 시각 저장)
public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Long> {
}

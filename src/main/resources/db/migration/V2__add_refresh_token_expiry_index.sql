-- 만료 세션을 만료 시각과 세션 ID 순으로 조회하기 위한 복합 인덱스
CREATE INDEX idx_refresh_tokens_expires_at_id
    ON refresh_tokens (expires_at, id);

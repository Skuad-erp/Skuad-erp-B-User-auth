-- 사용자 계정 테이블
CREATE TABLE users (
    id BIGINT GENERATED ALWAYS AS IDENTITY,

    -- 사번: 로그인과 다른 서비스의 사용자 참조에 사용
    employee_number VARCHAR(32) NOT NULL,

    -- 이름: 화면 표시와 업무 처리자 기록에 사용
    name VARCHAR(30) NOT NULL,

    -- 사용자 직급 (미입력 시 null)
    position VARCHAR(20),

    -- 비밀번호 해시: 원문 대신 BCrypt 해시로 저장
    password_hash VARCHAR(100) NOT NULL,

    -- 역할: API 접근 권한 구분
    role VARCHAR(20) NOT NULL,

    -- 소속 코드: 본사는 HQ, 지점은 Inventory의 지점 창고 코드로 저장
    tenancy_code VARCHAR(20) NOT NULL,

    -- 계정 상태: 비밀번호 변경 대기, 사용 가능과 정지 구분
    status VARCHAR(20) NOT NULL,

    -- 등록일: 계정 생성 시각 (초기 데이터의 기존 등록일 보존)
    created_at TIMESTAMPTZ NOT NULL,

    -- 마지막 로그인 시각 (로그인 이력이 없으면 null)
    last_login_at TIMESTAMPTZ,

    -- 마지막 비밀번호 변경 시각 (변경 이력이 없으면 null)
    password_changed_at TIMESTAMPTZ,

    -- 비밀번호 변경 의무: 업무 이용 전 변경 필요 여부 (정지 중에도 보존)
    password_change_required BOOLEAN NOT NULL,

    CONSTRAINT pk_users PRIMARY KEY (id),

    -- 사용자 사번 중복 방지
    CONSTRAINT uk_users_employee_number UNIQUE (employee_number),

    -- 정의되지 않은 사용자 역할 저장 방지
    CONSTRAINT ck_users_role CHECK (role IN ('ADMIN', 'HQ_MANAGER', 'HQ_STAFF', 'BRANCH_MANAGER', 'BRANCH_STAFF')),

    -- 정의되지 않은 계정 상태 저장 방지
    CONSTRAINT ck_users_status CHECK (status IN ('PENDING', 'ACTIVE', 'SUSPENDED'))
);

COMMENT ON TABLE users IS '사용자 계정';
COMMENT ON COLUMN users.id IS '내부 식별자';
COMMENT ON COLUMN users.employee_number IS '사번';
COMMENT ON COLUMN users.name IS '이름';
COMMENT ON COLUMN users.position IS '직급';
COMMENT ON COLUMN users.password_hash IS '비밀번호 해시(BCrypt)';
COMMENT ON COLUMN users.role IS '역할 ADMIN/HQ_MANAGER/HQ_STAFF/BRANCH_MANAGER/BRANCH_STAFF';
COMMENT ON COLUMN users.tenancy_code IS '소속 코드(HQ 또는 지점 창고 코드)';
COMMENT ON COLUMN users.status IS '상태 PENDING/ACTIVE/SUSPENDED';
COMMENT ON COLUMN users.created_at IS '등록일';
COMMENT ON COLUMN users.last_login_at IS '마지막 로그인';
COMMENT ON COLUMN users.password_changed_at IS '비밀번호 마지막 변경일';
COMMENT ON COLUMN users.password_change_required IS '강제 비밀번호 변경 의무';

-- 로그인 세션별 Refresh 토큰 테이블
CREATE TABLE refresh_tokens (
    -- JWT의 sid로 사용하는 로그인 세션 식별자
    id BIGINT GENERATED ALWAYS AS IDENTITY,

    -- 사용자 ID: 세션 소유자의 users.id 참조 (한 사용자의 여러 로그인 세션 허용)
    user_id BIGINT NOT NULL,

    -- 리프레시 토큰 해시: 원문 대신 SHA-256 해시로 저장하고 재발급마다 교체 (64자리 16진수)
    token_hash VARCHAR(64) NOT NULL,

    -- 세션 만료 시각: 최초 로그인 시각 + 유효기간 (기본 12시간, 재발급 시 연장 없음)
    expires_at TIMESTAMPTZ NOT NULL,

    -- 생성 시각: 로그인으로 세션을 생성한 시점
    created_at TIMESTAMPTZ NOT NULL,

    CONSTRAINT pk_refresh_tokens PRIMARY KEY (id),

    -- 리프레시 토큰 해시 중복 방지
    CONSTRAINT uk_refresh_tokens_token_hash UNIQUE (token_hash),

    -- 존재하지 않는 사용자의 세션 저장 방지
    CONSTRAINT fk_refresh_tokens_user FOREIGN KEY (user_id) REFERENCES users (id)
);

-- 정지, 비밀번호 초기화와 변경 시 사용자별 세션 일괄 삭제 조회용 인덱스
CREATE INDEX idx_refresh_tokens_user_id ON refresh_tokens (user_id);

COMMENT ON TABLE refresh_tokens IS '로그인 세션';
COMMENT ON COLUMN refresh_tokens.id IS '세션 식별자(sid)';
COMMENT ON COLUMN refresh_tokens.user_id IS '사용자 ID';
COMMENT ON COLUMN refresh_tokens.token_hash IS '리프레시 토큰 해시(SHA-256, 재발급마다 교체)';
COMMENT ON COLUMN refresh_tokens.expires_at IS '세션 만료 시각: 최초 로그인 시각 + 유효기간 (기본 12시간, 재발급 시 연장 없음)';
COMMENT ON COLUMN refresh_tokens.created_at IS '생성 시각(로그인 시각)';

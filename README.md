# SKUad ERP User/Auth

사용자 인증과 백엔드 서비스 간 인증을 담당하는 서비스

- [백엔드 서비스의 사용자 인증 가이드](docs/user-auth-guide.md)
- [백엔드 서비스 간 인증 가이드](docs/service-auth-guide.md)

## 실행 준비

- Docker Desktop 또는 Docker Engine (Linux 컨테이너 실행 환경)
- 명령 실행 위치: 이 레포의 최상위 폴더
- 환경설정: `.env.example`을 `.env`로 복사 후 아래 값 설정

| 환경변수 | 설정값 및 설명 |
| --- | --- |
| `DB_URL` | `jdbc:postgresql://skuad-user-db:5432/skuad_user` |
| `DB_USERNAME` | `postgres` |
| `DB_PASSWORD` | 아래 DB 컨테이너의 `YOUR_DB_PASSWORD`와 같은 비밀번호 |
| `SEED_USER_ENABLED` | 초기 사용자 계정 자동 생성 여부. `true` 시 생성(현재 설정), `false` 시 생략(기본값) |
| `SEED_USER_PASSWORD` | 신규 초기 계정 생성 시 필수. 8~64자, 영문과 숫자 각각 1자 이상, UTF-8 72바이트 이하 |
| `AUTH_ISSUER_URI` | `http://user-auth:8080`, 토큰 발급과 검증에 공통 적용 |
| `AUTH_PRIVATE_KEY` | 2048비트 이상 RSA 개인키, PKCS#8 DER 형식의 Base64 인코딩 값 |
| `*_CLIENT_SECRET` | 서비스별 client 비밀값, 5개 모두 필수 ([.env.example](.env.example) 참고) |
| `INVENTORY_BASE_URL` | Inventory 내부 API 주소 (기본값은 통합 Compose의 `http://inventory:8080`) |
| `AUTH_REFRESH_COOKIE_SECURE` | 웹 Refresh 쿠키의 Secure 속성. HTTPS 적용 전 HTTP 개발 서버에서만 `false` |

- 초기 계정: ADMIN 포함 8명, `ACTIVE`, 비밀번호 변경 의무 없음
- 재실행: 기존 계정 정보 유지, 누락 계정만 생성
- DB 주소: 컨테이너 실행 시 `skuad-user-db:5432`, 로컬 PostgreSQL에 직접 연결 시 `localhost:5432` 사용 (컨테이너의 `localhost`는 컨테이너 자신)

RSA 개인키 생성, 출력값을 `.env`의 `AUTH_PRIVATE_KEY`에 설정

```shell
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 | openssl pkcs8 -topk8 -nocrypt -outform DER | openssl base64 -A
```

client 비밀값 생성, 서비스마다 실행해 서로 다른 값 사용

```shell
openssl rand -hex 32
```

- RSA 개인키는 재기동과 이미지 갱신 시 동일한 값 유지
- 서비스별 client 비밀값은 User/Auth와 해당 호출 서비스에 동일하게 설정
- `.env`의 비밀번호, 개인키와 client 비밀값은 Git에 커밋하지 않음 (`.gitignore` 적용)
- 공개키 조회: `GET /oauth2/jwks` (내부 접근, 인증 불필요)

| 토큰 | 기본 유효기간 | 비고 |
| --- | --- | --- |
| 사용자 Access 토큰 | 30분 | |
| Refresh 토큰 | 12시간 | 로그인 시점 기준, 재발급 시 연장 없음 |
| 백엔드 서비스 토큰 | 5분 | Refresh 토큰 미발급 |

- 개인 로컬 개발 환경에서만 Refresh 토큰 유효기간 변경 가능 (예: `REFRESH_TOKEN_TTL=30d`)

## 인증 API

| 클라이언트 | 경로 | Refresh 토큰 전달 |
| --- | --- | --- |
| 모바일 앱 | `/api/auth/app/login`, `/refresh`, `/logout`, `/password` | 요청과 응답 본문 |
| 웹 | `/api/auth/web/login`, `/refresh`, `/logout`, `/password` | httpOnly 쿠키 `skuad_refresh_token` |

- 웹 요청: `X-Client: web` 헤더와 `credentials: 'include'` 필수, 응답 본문에 Refresh 토큰 미포함
- 쿠키 변경: 로그인, 재발급, 비밀번호 변경 성공 시 교체, 로그아웃 성공 시 삭제, 오류 응답은 변경 없음
- 쿠키 전송 조건: `SameSite=Strict`로 Gateway와 같은 사이트의 요청에만 전송. 로컬 웹 개발은 Vite 개발 서버의 프록시로 Gateway 호출

## 로컬 이미지 빌드와 실행

### DB 준비

최초 실행 시 아래 명령으로 Docker 네트워크와 PostgreSQL 컨테이너 생성  
`YOUR_DB_PASSWORD`를 `.env`에 설정한 DB 비밀번호로 교체 후 실행  
DB 비밀번호는 최초 DB 초기화 시 설정되며, 기존 볼륨 사용 시 자동 변경되지 않음

```shell
docker network create skuad-user-local
docker run -d --name skuad-user-db --network skuad-user-local -v skuad-user-data:/var/lib/postgresql/data -e POSTGRES_DB=skuad_user -e 'POSTGRES_PASSWORD=YOUR_DB_PASSWORD' postgres:17-alpine
docker exec skuad-user-db pg_isready -U postgres -d skuad_user
```

- DB 준비 확인: `pg_isready`의 `accepting connections` 응답
- 기존 DB 컨테이너 재시작: `docker start skuad-user-db`
- DB 연결: 호스트 포트 공개 없이 같은 Docker 네트워크 사용

### 애플리케이션 실행

```shell
docker build -t skuad-user-auth:local .
docker run --rm --network skuad-user-local --env-file .env -p 127.0.0.1:18081:8080 skuad-user-auth:local
```

- 포트 연결: 호스트 `18081` → 컨테이너 `8080`, 충돌 시 호스트 포트만 변경
- 환경변수 설정: `--env-file .env`를 통해 컨테이너에 환경변수 주입
- 기동 확인: [헬스 체크](http://localhost:18081/actuator/health)의 HTTP 200과 `status: "UP"`
- API 문서: [Swagger](http://localhost:18081/swagger-ui.html)
- 로그 확인: 실행 터미널
- Inventory 연동: 단독 실행에서는 Inventory에 연결되지 않아 지점 사용자 등록과 지점 소속 변경은 503 (그 외 정상 동작), 연동은 Infra 통합 Compose에서 확인
- 애플리케이션 종료: `Ctrl+C`, 종료 후 애플리케이션 컨테이너 자동 제거
- DB 종료: `docker stop skuad-user-db`, 볼륨에 데이터 유지

## GHCR 이미지 내려받기와 실행

### 비공개 이미지 조회 인증

| 항목 | 조건 |
| --- | --- |
| GitHub 계정 | 해당 패키지의 읽기 권한 보유 |
| 인증 토큰 | `read:packages` 권한의 Personal access token (classic) |

`YOUR_GITHUB_USERNAME`을 본인 GitHub 아이디로 교체 후 실행, Password 입력란에 토큰 입력

```shell
docker login ghcr.io --username YOUR_GITHUB_USERNAME
```

### SHA 이미지 실행

- 실행 준비와 DB 준비: 로컬 이미지 실행과 동일, 로컬 이미지 빌드는 불필요
- `MAIN_COMMIT_SHA`: **main의 GHCR 발행 작업이 성공한 40자리 커밋 SHA**로 교체
- 로컬 이미지 실행 중이면 `Ctrl+C`로 종료 후 실행

```shell
docker run --rm --network skuad-user-local --env-file .env -p 127.0.0.1:18081:8080 ghcr.io/skuad-erp/user-auth:MAIN_COMMIT_SHA
```

- 이미지 내려받기: 로컬에 없으면 실행 시 자동 다운로드
- 기동 확인과 종료: 로컬 실행과 동일

## 로컬 빌드와 테스트

실행 환경: JDK 17, PostgreSQL 17의 별도 테스트 DB

- 테스트 DB: Flyway 적용에 따른 개발 DB 변경 방지를 위해 별도 DB 지정
- 접속 정보: 아래 예시를 실제 테스트 DB 값으로 교체
- 실행 설정: 개발용 `.env`를 수정하지 않고 현재 터미널에서 테스트 DB 접속 정보 지정
- 인증 설정: 테스트 전용 설정 사용 (임시 RSA 개인키와 테스트용 client 비밀값 자동 적용)

**Windows PowerShell**

```powershell
$env:DB_URL="jdbc:postgresql://localhost:5432/skuad_user_test"
$env:DB_USERNAME="YOUR_TEST_DB_USERNAME"
$env:DB_PASSWORD="YOUR_TEST_DB_PASSWORD"
$env:SEED_USER_ENABLED="false"
.\gradlew.bat build --no-daemon
```

**macOS**

```shell
chmod +x gradlew
export DB_URL="jdbc:postgresql://localhost:5432/skuad_user_test"
export DB_USERNAME="YOUR_TEST_DB_USERNAME"
export DB_PASSWORD="YOUR_TEST_DB_PASSWORD"
export SEED_USER_ENABLED="false"
./gradlew build --no-daemon
```

환경변수: `.env`보다 우선 적용되며 현재 터미널 세션 종료 시 해제

## CI와 이미지 발행

| 실행 조건 | 처리 |
| --- | --- |
| `main` 대상 PR | PostgreSQL 17 기반 Gradle 빌드와 테스트 성공 후 Docker 이미지 빌드 검증, 발행 없음 |
| `main` push | Gradle 빌드와 테스트 성공 후 커밋 SHA 태그의 이미지를 GHCR에 발행 |

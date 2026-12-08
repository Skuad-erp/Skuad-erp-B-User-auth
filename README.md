# SKUad ERP User/Auth

- User/Auth 설정 및 실행 가이드: README.md
- 백엔드 서비스의 사용자 인증 적용 가이드: [auth-guide.md](docs/auth-guide.md)

## 실행 준비

- Docker Desktop 또는 Docker Engine (Linux 컨테이너 실행 환경)
- 명령 실행 위치: 이 레포의 최상위 폴더
- 환경설정: `.env.example`을 `.env`로 복사 후 아래 값 설정

| 환경변수 | Docker 실행 설정                                             |
| --- |----------------------------------------------------------|
| `DB_URL` | `jdbc:postgresql://skuad-user-db:5432/skuad_user`        |
| `DB_USERNAME` | `postgres`                                               |
| `DB_PASSWORD` | 아래 DB 컨테이너의 `YOUR_DB_PASSWORD`와 같은 비밀번호                  |
| `SEED_USER_ENABLED` | 초기 사용자 계정 자동 생성 여부. `true` 시 생성, `false` 시 생략(기본값)       |
| `SEED_USER_PASSWORD` | 신규 초기 계정 생성 시 필수. 8~64자, 영문과 숫자 각각 1자 이상, UTF-8 72바이트 이하 |
| `AUTH_ISSUER_URI` | `http://user-auth:8080`, 토큰 발급과 검증에 공통 적용                |
| `AUTH_PRIVATE_KEY` | 2048비트 이상 RSA 개인키, PKCS#8 DER 형식의 Base64 인코딩 값           |

- 초기 계정: ADMIN 포함 8명, `ACTIVE`, 비밀번호 변경 의무 없음
- 재실행: 기존 계정 정보 유지, 누락 계정만 생성
- 모든 초기 계정이 존재하면 초기 비밀번호 없이 재실행 가능
- DB 주소: 컨테이너 실행 시 `skuad-user-db:5432`, 로컬 PostgreSQL에 직접 연결 시 `localhost:5432` 사용 (컨테이너의 `localhost`는 컨테이너 자신)

- RSA 개인키 생성, 출력값을 `.env`의 `AUTH_PRIVATE_KEY`에 설정

```shell
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 | openssl pkcs8 -topk8 -nocrypt -outform DER | openssl base64 -A
```

- 재기동과 이미지 갱신 시 동일한 개인키 유지
- 공개키 조회: `GET /oauth2/jwks` (내부 접근, 인증 불필요)
- Refresh 토큰 유효기간: 12시간, 재발급에 따른 연장 없음
- 개인 로컬 개발용 변경: `.env`에 `REFRESH_TOKEN_TTL=30d` 설정

## 로컬 이미지 빌드와 실행

### DB 준비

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

기동 확인: 브라우저에서 [헬스 체크](http://localhost:18081/actuator/health) 접속 후 HTTP 200과 응답의 `status: "UP"` 확인

- 로그 확인: 실행 터미널
- 애플리케이션 종료: `Ctrl+C`, 종료 후 애플리케이션 컨테이너 자동 제거
- DB 종료: `docker stop skuad-user-db`, 볼륨에 데이터 유지

## CI와 이미지 발행

| 실행 조건 | 처리 |
| --- | --- |
| `main` 대상 PR | PostgreSQL 17 기반 Gradle 빌드와 테스트 성공 후 Docker 이미지 빌드 검증, 발행 없음 |
| `main` push | Gradle 빌드와 테스트 성공 후 커밋 SHA 태그의 이미지를 GHCR에 발행 |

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

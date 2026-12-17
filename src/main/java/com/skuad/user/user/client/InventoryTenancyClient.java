package com.skuad.user.user.client;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.skuad.user.auth.service.ServiceTokenService;
import com.skuad.user.global.exception.BusinessException;
import com.skuad.user.global.exception.ErrorCode;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClient.RequestHeadersSpec.ConvertibleClientHttpResponse;
import org.springframework.web.client.RestClientException;

// Inventory 소속 확인 클라이언트: 지점 소속의 존재와 활성 여부 확인 후 정규 소속 코드 반환
// @Slf4j(Lombok): 컴파일 시 이 클래스의 Logger를 log 필드로 생성
// Logger(SLF4J 제공): 로그를 남기기 위한 도구
@Slf4j
@Component
@RequiredArgsConstructor
public class InventoryTenancyClient {

    // 소속 없음 오류 코드: Inventory가 존재하지 않는 소속 코드와 본사 창고 코드에 404와 함께 반환
    private static final String TENANCY_NOT_FOUND = "TENANCY_NOT_FOUND";

    // 소속 코드 최대 길이: users.tenancy_code 컬럼 길이와 동일
    private static final int MAX_TENANCY_CODE_LENGTH = 20;

    // Inventory 호출 클라이언트: 기본 주소와 제한 시간 적용 (InventoryClientConfig)
    private final RestClient inventoryRestClient;

    // 백엔드 서비스 토큰 발급 서비스: Inventory 호출용 Bearer 토큰 발급
    private final ServiceTokenService serviceTokenService;

    // === 지점 소속 확인 요청 ===
    // 활성 지점: Inventory가 반환한 정규 코드 / 잘못된 소속: 400 / 확인 실패: 503
    public String verifyActiveBranch(String tenancyCode) {
        // Inventory 호출용 백엔드 서비스 토큰 발급
        Jwt jwt = serviceTokenService.issueForInventory();

        // JWT 객체에서 실제 토큰 문자열 추출
        String token = jwt.getTokenValue();

        // Inventory 응답 결과를 저장할 변수 선언 (아래에 정의한 record 자료형)
        InventoryResult result;

        // Inventory 내부 API 호출
        try {
            result = inventoryRestClient
                    .get()      // GET 메서드 사용 (소속 정보 조회 API)
                    .uri(       // 호출할 API의 경로 지정
                            "/internal/inventory/tenancies/{tenancyCode}",  // 경로 템플릿
                            tenancyCode                                     // 경로에 들어갈 실제 값
                    )
                    .header(    // HTTP 요청에 인증 헤더 추가
                            HttpHeaders.AUTHORIZATION,
                            "Bearer " + token
                    )
                    .accept(    // 상대 서버로부터 받고 싶은 응답의 데이터 형식 설정 (JSON)
                            MediaType.APPLICATION_JSON
                    )
                    .exchange(  // 실제 HTTP 요청 전송 및 응답 처리 (오류 응답도 직접 판정)
                            (request, response)
                                    -> new InventoryResult( // 상태 코드와 응답 본문을 하나의 객체로 반환
                                            response
                                                    .getStatusCode()   // 응답의 HTTP 상태 코드 객체 조회
                                                    .value(),          // 상태 코드를 정수로 반환
                                            readBody(response)         // TenancyApiResponse 객체로 변환한 응답 본문
                            )
                    );
        } catch (RestClientException e) {
            // RestClientException: RestClient 사용 과정에서 발생하는 여러 예외의 상위 예외

            // 연결 실패, 시간 초과 등 HTTP 요청 처리 실패 시 예외 종류를 경고 로그에 기록
            log.warn("Inventory 소속 확인 호출 실패: {}", e.getClass().getSimpleName());
            // 소속 확인 불가 예외 발생 (503)
            throw unavailable();
        }

        // HTTP 통신으로 얻은 응답 결과의 유효성 및 소속 등록 가능 여부 판정
        return classify(result);
    }

    // === Inventory 응답 판정 ===
    // 응답 구조와 필수값을 먼저 확인한 뒤 소속 유형과 활성 여부 검사
    // 비정상 응답을 사용자 입력 오류(400)로 잘못 처리하지 않기 위한 순서
    private String classify(InventoryResult result) {
        // InventoryResult에 저장된 응답 본문 조회
        TenancyApiResponse body = result.body();

        // HTTP 상태 코드가 404이면 실제 소속 없음 오류인지 확인
        if (result.status() == 404) {
            if (
                    body != null                                        // 응답 본문 존재
                    && body.error() != null                             // 응답 본문에 오류 객체 존재
                    && TENANCY_NOT_FOUND.equals(body.error().code())    // Inventory의 오류 코드 일치
            ) {
                // 세 조건을 모두 충족하면 등록할 수 없는 소속으로 판단 (400)
                throw new BusinessException(ErrorCode.USER_TENANCY_INVALID);
            }
            // 소속 없음 오류 코드가 확인되지 않은 404 응답 기록
            log.warn("Inventory 소속 확인 응답 이상: 계약에 없는 404");
            // 소속 존재 여부를 판단할 수 없으므로 소속 확인 불가 예외 발생 (503)
            throw unavailable();
        }

        // 정상적인 소속 확인 응답이 아니라면 503으로 처리
        if (                                            // 아래 중 하나라도 해당하면 응답 이상
                result.status() != 200                  // HTTP 상태 코드가 200이 아님
                || body == null                         // 응답 본문이 없음
                || !Boolean.TRUE.equals(body.success()) // success가 true가 아님 (false 또는 null)
                || body.data() == null                  // 소속 정보가 없음
        ) {
            // 비정상 응답의 HTTP 상태 코드를 경고 로그에 기록
            log.warn("Inventory 소속 확인 응답 이상: status={}", result.status());
            // 소속 확인 불가 예외 발생 (503)
            throw unavailable();
        }

        // Inventory가 반환한 공통 응답에서 실제 소속 정보 조회
        TenancyData data = body.data();

        // 저장 및 판정에 필요한 소속 정보의 유효성 검사
        if (
                data.code() == null                                 // 소속 코드 누락
                || data.code().isBlank()                            // 소속 코드가 비어 있거나 공백
                || data.code().length() > MAX_TENANCY_CODE_LENGTH   // DB 저장 가능 최대 길이 초과
                || data.active() == null                            // 활성 여부 누락
        ) {
            // 소속 정보의 필수값 누락 또는 코드 길이 초과 기록
            log.warn("Inventory 소속 확인 응답 이상: 필수값 누락 또는 코드 길이 초과");
            // 소속 확인 불가 예외 발생 (503)
            throw unavailable();
        }

        // 소속 유형 검사: 본사는 지점 역할의 소속이 될 수 없음
        if ("HQ".equals(data.type())) {
            // 등록할 수 없는 소속 예외 발생 (400)
            throw new BusinessException(ErrorCode.USER_TENANCY_INVALID);
        }

        // 본사와 지점 이외의 유형 또는 유형 누락 여부 검사
        if (!"BRANCH".equals(data.type())) {
            // 계약에 정의되지 않은 소속 유형을 경고 로그에 기록
            log.warn("Inventory 소속 확인 응답 이상: 알 수 없는 소속 유형");
            // 소속 유형을 판단할 수 없으므로 소속 확인 불가 예외 발생 (503)
            throw unavailable();
        }

        // 지점의 활성 여부 검사: 비활성 지점은 등록할 수 없는 소속
        if (!data.active()) {
            // 등록할 수 없는 소속 예외 발생 (400)
            throw new BusinessException(ErrorCode.USER_TENANCY_INVALID);
        }

        // 모든 검사를 통과하면 Inventory가 반환한 정규 소속 코드 반환
        return data.code();
    }

    // === 응답 본문 변환 ===
    // 본문 없음 또는 JSON 변환 실패 시 null을 반환하고 classify()에서 응답 이상 처리
    private static TenancyApiResponse readBody(ConvertibleClientHttpResponse response) {
        try {
            // Inventory의 JSON 응답 본문을 TenancyApiResponse 객체로 변환
            return response.bodyTo(TenancyApiResponse.class);
        } catch (RuntimeException e) {
            // 본문 변환 과정에서 예외가 발생하면 null 반환
            return null;
        }
    }

    // === 소속 확인 불가 예외 생성 ===
    // 503에 해당하는 BusinessException을 생성하여 호출한 곳에 반환 (예외 발생은 호출부의 throw에서 수행)
    private static BusinessException unavailable() {
        return new BusinessException(ErrorCode.USER_TENANCY_SERVICE_UNAVAILABLE);
    }

    // === Inventory 응답 처리를 위한 내부 자료형 ===

    // 응답 판정 대상: HTTP 상태 코드와 변환한 응답 본문
    record InventoryResult(
            int status,             // Inventory의 HTTP 상태 코드
            TenancyApiResponse body // Inventory의 JSON 응답을 Java 객체로 변환한 결과 (변환 실패 시 null)
    ) {
    }

    // Inventory 공통 응답 구조 (JSON 응답 본문 변환에 사용)
    // @JsonIgnoreProperties(ignoreUnknown = true): record에 정의되지 않은 JSON 필드는 무시
    @JsonIgnoreProperties(ignoreUnknown = true)
    record TenancyApiResponse(
            Boolean success,  // 요청 처리 성공 여부 (true일 때만 정상 응답)
            TenancyData data, // 소속 정보
            ErrorBody error   // 오류 정보
    ) {
    }

    // Inventory에서 반환한 소속 정보 (등록 가능 여부 판정 및 정규 코드 저장에 사용)
    @JsonIgnoreProperties(ignoreUnknown = true)
    record TenancyData(
            String code,    // 정규 소속 코드
            String type,    // 소속 유형 (HQ, BRANCH)
            Boolean active  // 활성 여부 (누락과 false 구분)
    ) {
    }

    // Inventory 오류 응답 정보 (소속 없음 오류 판정에 사용)
    @JsonIgnoreProperties(ignoreUnknown = true)
    record ErrorBody(
            String code  // Inventory가 반환한 오류 코드
    ) {
    }
}

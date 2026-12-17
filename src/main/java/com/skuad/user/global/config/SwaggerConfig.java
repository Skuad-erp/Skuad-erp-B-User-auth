package com.skuad.user.global.config;

import io.swagger.v3.oas.annotations.enums.SecuritySchemeType;
import io.swagger.v3.oas.annotations.security.SecurityScheme;
import io.swagger.v3.oas.models.media.Schema;
import org.springdoc.core.customizers.OpenApiCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.Comparator;
import java.util.List;
import java.util.Set;

// Swagger Bearer 인증 방식과 기능 흐름에 따른 태그 순서 구성
@SecurityScheme(
        name = "bearerAuth", // 식별자: API의 @SecurityRequirement에서 참조할 때 사용
        type = SecuritySchemeType.HTTP,
        scheme = "bearer",
        bearerFormat = "JWT",
        description = "로그인 응답의 accessToken 입력, Bearer 접두사는 Swagger UI에서 자동 추가"
)
@SecurityScheme(
        name = "serviceBearerAuth",
        type = SecuritySchemeType.HTTP,
        scheme = "bearer",
        bearerFormat = "JWT",
        description = "백엔드 서비스 토큰 입력, Bearer 접두사는 Swagger UI에서 자동 추가"
)
@Configuration
public class SwaggerConfig {

    // Swagger 태그 표시 순서 (새 태그는 기능 흐름에 맞는 위치에 추가)
    private static final List<String> TAG_ORDER = List.of("인증 (앱)", "인증 (웹)", "사용자 관리", "공개키", "내부 인증");

    // 공통 응답의 data와 error 필드에 null 허용 조건 추가
    @Bean
    public OpenApiCustomizer commonResponseSchemaCustomizer() {
        return openApi -> {
            // 컴포넌트 또는 스키마 목록이 없으면 처리 생략
            if (openApi.getComponents() == null || openApi.getComponents().getSchemas() == null) {
                return;
            }

            // 이름이 CommonResponse로 시작하는 스키마만 선택
            for (var entry : openApi.getComponents().getSchemas().entrySet()) {
                if (!entry.getKey().startsWith("CommonResponse")) {
                    continue;
                }

                Schema<?> response = entry.getValue();

                // 공통 응답의 data와 error 필드 스키마 조회
                for (String name : List.of("data", "error")) {
                    Schema<?> property = response.getProperties().get(name);

                    // 필드가 존재하고 다른 스키마를 참조하는 경우에만 null 허용 조건 추가
                    // ($ref: 다른 스키마의 정의를 재사용하기 위한 참조 경로)
                    if (property != null && property.get$ref() != null) {

                        // 기존 필드의 참조 경로를 유지한 스키마 생성
                        Schema<Object> reference = new Schema<>();
                        reference.set$ref(property.get$ref());

                        // null 자료형을 정의하는 스키마 생성
                        Schema<Object> nullValue = new Schema<>();
                        nullValue.setTypes(Set.of("null"));

                        // 기존 필드 설명 유지 및 anyOf로 참조 스키마 또는 null 허용
                        Schema<Object> nullable = new Schema<>();
                        nullable.setDescription(property.getDescription());
                        nullable.setAnyOf(List.of(reference, nullValue));

                        // 기존 필드 스키마를 null 허용 조건이 추가된 스키마로 교체
                        response.addProperty(name, nullable);
                    }
                }
            }
        };
    }

    // Swagger 로그인 요청 명세의 사번 최소 길이를 1로 설정
    @Bean
    public OpenApiCustomizer loginRequestSchemaCustomizer() {
        return openApi -> {
            // 컴포넌트 또는 스키마 목록이 없으면 처리 생략
            if (openApi.getComponents() == null || openApi.getComponents().getSchemas() == null) {
                return;
            }

            // LoginRequest 스키마 조회
            Schema<?> request = openApi.getComponents().getSchemas().get("LoginRequest");

            // 로그인 요청 스키마가 존재하면 사번의 최소 길이를 1로 지정
            // (@Size의 기본 최소값 0 대신 @NotBlank의 빈 문자열 금지 조건 반영)
            if (request != null) {
                request.getProperties().get("employeeNumber").setMinLength(1);
            }
        };
    }

    // 지정 태그의 기능 순서와 미지정 태그의 뒤쪽 배치
    @Bean
    public OpenApiCustomizer tagOrderCustomizer() {
        return openApi -> {
            // 문서화된 API가 없어 태그 목록이 null이면 정렬 생략
            if (openApi.getTags() == null) {
                return;
            }

            openApi.getTags().sort(
                    Comparator.comparingInt(tag -> {
                        int order = TAG_ORDER.indexOf(tag.getName());
                        // 목록에 없는 태그끼리는 기존 순서를 유지한 뒤쪽 배치
                        return order < 0 ? TAG_ORDER.size() : order;
                    })
            );
        };
    }
}

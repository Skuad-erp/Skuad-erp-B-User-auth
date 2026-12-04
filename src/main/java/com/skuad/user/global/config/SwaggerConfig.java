package com.skuad.user.global.config;

import io.swagger.v3.oas.annotations.enums.SecuritySchemeType;
import io.swagger.v3.oas.annotations.security.SecurityScheme;
import org.springdoc.core.customizers.OpenApiCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.Comparator;
import java.util.List;

// Swagger Bearer 인증 방식과 기능 흐름에 따른 태그 순서 구성
@SecurityScheme(
        name = "bearerAuth", // API의 @SecurityRequirement에서 참조할 인증 방식 이름
        type = SecuritySchemeType.HTTP,
        scheme = "bearer",
        bearerFormat = "JWT",
        description = "로그인 응답의 accessToken 입력, Bearer 접두사는 Swagger UI에서 자동 추가"
)
@Configuration
public class SwaggerConfig {

    // Swagger 태그 표시 순서 (새 태그는 기능 흐름에 맞는 위치에 추가)
    // 실제 API의 태그만 정렬하며, 목록에만 있는 태그를 문서에 추가하지 않음
    private static final List<String> TAG_ORDER = List.of("공개키");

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

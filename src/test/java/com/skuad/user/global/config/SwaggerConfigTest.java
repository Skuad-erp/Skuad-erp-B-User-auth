package com.skuad.user.global.config;

import com.skuad.user.support.JwtTestInitializer;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.tags.Tag;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.web.servlet.MockMvc;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// 실제 API 문서의 Bearer 보안 스킴과 공개키 경로 및 태그 정렬 검증
@SpringBootTest
@AutoConfigureMockMvc
@ContextConfiguration(initializers = JwtTestInitializer.class)
class SwaggerConfigTest {

    // HTTP 테스트 도구: 요청과 응답 검증에 사용
    @Autowired
    private MockMvc mockMvc;

    // Swagger 설정: 태그 정렬 동작 검증에 사용
    @Autowired
    private SwaggerConfig swaggerConfig;

    // 공개키 경로가 포함된 문서의 미인증 200 응답과 인증 방식 확인
    @Test
    @DisplayName("공개키 문서의 200 응답과 Bearer 보안 스킴")
    void 공개키_문서의_200_응답과_Bearer_보안_스킴() throws Exception {
        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.openapi").exists())
                .andExpect(jsonPath("$.components.securitySchemes.bearerAuth.type").value("http"))
                .andExpect(jsonPath("$.components.securitySchemes.bearerAuth.scheme").value("bearer"))
                .andExpect(jsonPath("$.components.securitySchemes.bearerAuth.bearerFormat").value("JWT"))
                .andExpect(jsonPath("$.paths['/oauth2/jwks'].get").exists())
                .andExpect(jsonPath("$.paths['/oauth2/jwks'].get.security").doesNotExist())
                .andExpect(jsonPath("$.tags[0].name").value("공개키"))
                .andExpect(jsonPath("$.security").doesNotExist())
                .andExpect(jsonPath("$.success").doesNotExist());
    }

    // 정렬 기준에 없는 테스트용 태그 사이의 기존 순서 유지 확인
    @Test
    @DisplayName("정렬 기준이 없는 태그의 기존 순서 유지")
    void 정렬_기준이_없는_태그의_기존_순서_유지() {
        OpenAPI openApi = new OpenAPI().tags(new ArrayList<>(List.of(
                new Tag().name("테스트 태그 B"),
                new Tag().name("테스트 태그 A")
        )));

        swaggerConfig.tagOrderCustomizer().customise(openApi);

        assertThat(openApi.getTags())
                .extracting(Tag::getName)
                .containsExactly("테스트 태그 B", "테스트 태그 A");
    }

    // 태그 목록 자체가 없는 문서에 불필요한 태그를 추가하지 않는 동작 확인
    @Test
    @DisplayName("태그 목록이 없는 문서의 정렬 생략")
    void 태그_목록이_없는_문서의_정렬_생략() {
        OpenAPI openApi = new OpenAPI();

        swaggerConfig.tagOrderCustomizer().customise(openApi);

        assertThat(openApi.getTags()).isNull();
    }

    // 빈 목록에서도 태그 생성 없이 정렬을 마치는 동작 확인
    @Test
    @DisplayName("빈 태그 목록 유지")
    void 빈_태그_목록_유지() {
        OpenAPI openApi = new OpenAPI().tags(new ArrayList<>());

        swaggerConfig.tagOrderCustomizer().customise(openApi);

        assertThat(openApi.getTags()).isEmpty();
    }
}

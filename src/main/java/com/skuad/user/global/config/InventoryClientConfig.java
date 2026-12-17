package com.skuad.user.global.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

import java.net.http.HttpClient;
import java.time.Duration;

// Inventory 내부 API 호출용 HTTP 통신 도구 설정 및 등록 (연결 3초, 응답 읽기 5초 제한)
@Configuration
public class InventoryClientConfig {

    // Inventory 호출용 RestClient 구성 (기본 주소, 연결 3초와 응답 읽기 5초 제한)
    // Inventory가 응답하지 않을 때 사용자 등록 요청이 계속 대기하지 않도록 시간 제한
    @Bean
    public RestClient inventoryRestClient(@Value("${app.inventory.base-url}") String baseUrl) {
        HttpClient httpClient =
                HttpClient.newBuilder()                         // Java 기본 제공 HTTP 통신 객체(HttpClient) 생성
                        .connectTimeout(Duration.ofSeconds(3))  // 연결 대기 제한: 3초
                        .build();

        JdkClientHttpRequestFactory requestFactory =            // RestClient가 HttpClient를 이용해 HTTP 요청을 보낼 수 있도록 연결
                new JdkClientHttpRequestFactory(httpClient);    // 앞에서 연결 제한 시간을 설정한 httpClient를 생성자에 전달
        requestFactory.setReadTimeout(Duration.ofSeconds(5));   // HTTP 응답 읽기 제한: 5초

        // 최종 RestClient 객체 생성, 반환 (앞에서 구성한 설정을 모두 적용)
        return RestClient.builder()
                .baseUrl(baseUrl)                   // Inventory 서버의 기본 주소 설정
                .requestFactory(requestFactory)     // 앞에서 구성한 HTTP 요청 생성 도구를 RestClient에 연결 (제한 시간 적용)
                .build();
    }
}

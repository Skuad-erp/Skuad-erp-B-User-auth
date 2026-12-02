package com.skuad.user.user.init;

import com.skuad.user.user.service.InitialUserInitializationService;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

// 서버 기동 시 users.csv 기반 초기 계정 자동 생성
// SEED_USER_ENABLED=true일 때만 Bean으로 등록하여 초기 계정 생성 실행 (기본값 false)
@Component
@ConditionalOnProperty(name = "app.initial-users.enabled", havingValue = "true")
public class InitialUserInitializer implements ApplicationRunner {

    // 초기화 서비스: CSV 검증과 계정 생성 트랜잭션 처리
    private final InitialUserInitializationService initializationService;

    // 초기 사용자 공통 비밀번호 (신규 계정이 필요한 경우 필수)
    private final String password;

    // 생성자: 초기화 서비스와 환경변수의 초기 비밀번호 연결
    public InitialUserInitializer(
            InitialUserInitializationService initializationService,
            @Value("${app.initial-users.password:}") String password
    ) {
        this.initializationService = initializationService;
        this.password = password;
    }

    // 서버 기동 시 초기 계정 생성, 오류 발생 시 기동 실패
    @Override
    public void run(ApplicationArguments args) {
        initializationService.initialize(new ClassPathResource("seed/users.csv"), password);
    }
}

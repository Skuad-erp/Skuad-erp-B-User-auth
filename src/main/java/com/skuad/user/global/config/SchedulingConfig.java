package com.skuad.user.global.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;

// Spring Scheduling 활성화
@Configuration(proxyBeanMethods = false)
@EnableScheduling // Spring에서 @Scheduled가 지정된 메서드를 자동으로 찾아 실행 일정을 관리하도록 활성화하는 어노테이션
public class SchedulingConfig {
}

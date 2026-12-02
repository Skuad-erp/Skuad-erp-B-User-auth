# Java 17 JDK 기반 빌드 및 실행 JAR 생성
FROM eclipse-temurin:17-jdk AS builder
WORKDIR /app

COPY gradlew build.gradle settings.gradle ./
COPY gradle/wrapper/ gradle/wrapper/
COPY src/main/ src/main/

# 전체 테스트는 로컬과 CI에서 수행하고 이미지 빌드에서는 실행 JAR만 생성
# src/main/resources의 설정, Flyway SQL과 초기 사용자 CSV도 JAR에 포함
RUN chmod +x gradlew \
    && ./gradlew bootJar --no-daemon \
    && cp build/libs/*.jar /app/app.jar

# 빌드 도구와 소스를 제외한 Java 17 JRE 기반 실행 환경
FROM eclipse-temurin:17-jre
WORKDIR /app

# 관리자(root) 권한 없이 애플리케이션을 실행할 일반 사용자 생성
RUN useradd --create-home --shell /usr/sbin/nologin spring
COPY --from=builder --chown=spring:spring /app/app.jar app.jar
USER spring

# 컨테이너 내부 서비스 포트 명시 (호스트 포트 공개와 별개)
EXPOSE 8080

ENTRYPOINT ["java", "-jar", "/app/app.jar"]

package com.skuad.user.user.service;

import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import com.skuad.user.user.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.core.io.Resource;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.HashSet;
import java.util.Set;

// 초기 사용자 CSV 검증과 누락 계정 생성 (실패 시 이번 생성 작업 전체 롤백)
@Service
@RequiredArgsConstructor
public class InitialUserInitializationService {

    // 사용자 CSV 헤더 (제공된 원본의 컬럼 순서)
    private static final String HEADER = "employee_number,name,position,role,tenancy_type,tenancy_code,status,created_at";

    // 사용자 Repository: 기존 사번 확인과 누락 계정 저장에 사용
    private final UserRepository userRepository;

    // 비밀번호 해시 도구: 초기 비밀번호를 BCrypt 해시로 변환
    private final PasswordEncoder passwordEncoder;

    // CSV의 사용자 정보를 검증하고 신규 사용자 생성
    @Transactional
    public void initialize(Resource csv, String password) {
        // 잘못된 UTF-8은 대체 문자로 읽지 않고 오류 처리
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                csv.getInputStream(), StandardCharsets.UTF_8.newDecoder()
        ))) {
            String header = reader.readLine();

            // UTF-8 BOM(인코딩 표식)이 포함된 CSV의 경우 헤더 앞 BOM 제거
            if (header != null && header.startsWith("\uFEFF")) {
                header = header.substring(1);
            }
            if (!HEADER.equals(header)) {
                throw new IllegalStateException("초기 사용자 CSV 헤더가 올바르지 않습니다.");
            }

            // CSV 내부의 사번 중복 확인
            Set<String> employeeNumbers = new HashSet<>();
            String line;
            int lineNumber = 1;
            while ((line = reader.readLine()) != null) {
                lineNumber++;
                // 쉼표로 구분된 8개 컬럼의 CSV 사용 (따옴표 및 필드 내 쉼표 미지원)
                // split(",", -1)로 빈 컬럼도 유지
                String[] fields = line.split(",", -1);
                if (fields.length != 8 || line.contains("\"")) {
                    throw invalidRow(lineNumber);
                }

                String employeeNumber = fields[0];
                String name = fields[1];
                String position = fields[2];
                String tenancyType = fields[4];
                String tenancyCode = fields[5];

                UserRole role;
                LocalDate createdDate;
                try {
                    role = UserRole.valueOf(fields[3]);
                    createdDate = LocalDate.parse(fields[7]);
                } catch (IllegalArgumentException | DateTimeException exception) {
                    throw invalidRow(lineNumber);
                }

                // ADMIN과 본사 매니저 및 직원은 본사 소속으로 구분
                boolean headquarters = role == UserRole.ADMIN
                        || role == UserRole.HQ_MANAGER || role == UserRole.HQ_STAFF;

                // 사번 형식과 중복, 필드 길이, 계정 상태
                // 역할에 따른 소속 유형과 소속 코드 및 사번 일치 여부 검증
                if (!employeeNumber.matches("ADMIN|(?:HQ|BR)[0-9]{3,}")
                        || employeeNumber.length() > 32
                        || !employeeNumbers.add(employeeNumber)
                        || name.isBlank() || name.length() > 30
                        || position.length() > 20
                        || !fields[6].equals("ACTIVE")
                        || !tenancyType.equals(headquarters ? "HQ" : "BRANCH")
                        || tenancyCode.length() > 20
                        || (headquarters ? !tenancyCode.equals("HQ") : !tenancyCode.matches("WH-BR-[0-9]+"))
                        || (role == UserRole.ADMIN ? !employeeNumber.equals("ADMIN") : employeeNumber.equals("ADMIN"))
                        || (role != UserRole.ADMIN && !employeeNumber.startsWith(headquarters ? "HQ" : "BR"))) {
                    throw invalidRow(lineNumber);
                }

                // 이미 존재하는 사번은 건너뛰어 기존 계정 정보 유지
                if (userRepository.existsByEmployeeNumber(employeeNumber)) {
                    continue;
                }
                // 새로 생성할 계정이 있을 때만 초기 비밀번호 검증
                validatePassword(password);

                // ACTIVE 상태 및 비밀번호 변경 의무가 없는 초기 계정 생성
                userRepository.save(new User(
                        employeeNumber,
                        name,
                        position.isEmpty() ? null : position,
                        passwordEncoder.encode(password),
                        role,
                        tenancyCode,
                        UserStatus.ACTIVE,
                        false,
                        // CSV 등록일을 서울 기준 00:00의 Instant로 변환
                        createdDate.atStartOfDay(ZoneId.of("Asia/Seoul")).toInstant()
                ));
            }
            if (employeeNumbers.isEmpty()) {
                throw new IllegalStateException("초기 사용자 CSV에 사용자 데이터가 없습니다.");
            }
        } catch (IOException exception) {
            throw new IllegalStateException("초기 사용자 CSV를 UTF-8로 읽을 수 없습니다.");
        }
    }

    // 초기 비밀번호 정책 검증
    // 8~64자, 영문과 숫자 각각 1자 이상, UTF-8 72바이트 이하
    private void validatePassword(String password) {
        if (password == null || password.isBlank()
                || password.length() < 8 || password.length() > 64
                || password.getBytes(StandardCharsets.UTF_8).length > 72
                || !password.matches(".*[A-Za-z].*") || !password.matches(".*[0-9].*")) {
            throw new IllegalStateException("SEED_USER_PASSWORD에 비밀번호 정책을 만족하는 값을 설정해 주세요.");
        }
    }

    // CSV 원문 노출 없이 오류가 발생한 행 번호만 안내
    private IllegalStateException invalidRow(int lineNumber) {
        return new IllegalStateException("초기 사용자 CSV의 " + lineNumber + "번째 행이 올바르지 않습니다.");
    }
}

package com.skuad.user.user.service;

import com.skuad.user.global.exception.BusinessException;
import com.skuad.user.global.exception.ErrorCode;
import com.skuad.user.global.response.ListResponse;
import com.skuad.user.user.domain.User;
import com.skuad.user.user.domain.UserRole;
import com.skuad.user.user.domain.UserStatus;
import com.skuad.user.user.dto.UserDetailResponse;
import com.skuad.user.user.dto.UserSearchRequest;
import com.skuad.user.user.dto.UserSummaryResponse;
import com.skuad.user.user.repository.UserRepository;
import jakarta.persistence.criteria.Predicate;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

// 본인 정보와 ADMIN의 사용자 목록 및 상세 조회
@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class UserQueryService {

    // 사용자 Repository: 사번 기준 조회와 조건별 페이지 조회
    private final UserRepository userRepository;

    // Access 토큰의 sub로 본인 정보 조회 (인증된 요청 기준)
    public UserDetailResponse getMe(String employeeNumber) {
        return getUser(employeeNumber);
    }

    // 사번에 해당하는 사용자 상세 조회 (없으면 USER_NOT_FOUND)
    public UserDetailResponse getUser(String employeeNumber) {
        User user = userRepository.findByEmployeeNumber(employeeNumber)
                .orElseThrow(() -> new BusinessException(ErrorCode.USER_NOT_FOUND));
        return UserDetailResponse.from(user);
    }

    // 사용자 목록 페이지 조회 (검색/필터/정렬 적용, 마지막 페이지를 넘는 요청은 빈 목록과 실제 전체 건수 반환)
    public ListResponse<UserSummaryResponse> search(UserSearchRequest request) {
        Sort.Order order = new Sort.Order(Sort.Direction.fromString(request.getDirection()), request.getSort());
        // 로그인 이력 없는 계정은 가장 오래된 접속으로 취급. 오래된 순에서 맨 앞, 최근 순에서 맨 뒤
        if ("lastLoginAt".equals(request.getSort())) {
            order = order.isAscending() ? order.nullsFirst() : order.nullsLast();
        }
        Sort sort = Sort.by(order);
        if (!"employeeNumber".equals(request.getSort())) {
            sort = sort.and(Sort.by("employeeNumber"));
        }

        Specification<User> specification = conditions(request);
        // JPA 조회 오프셋은 int 범위이므로 큰 페이지는 건수만 조회해 빈 목록 반환
        long offset = (long) (request.getPage() - 1) * request.getSize();
        if (offset > Integer.MAX_VALUE) {
            long totalCount = userRepository.count(specification);
            return ListResponse.page(
                    List.of(),
                    totalCount,
                    (int) Math.ceil((double) totalCount / request.getSize())
            );
        }

        // 외부 페이지 번호를 JPA의 0부터 시작하는 번호로 변환
        var page = userRepository.findAll(
                specification,
                PageRequest.of(request.getPage() - 1, request.getSize(), sort)
        );
        return ListResponse.page(
                page.getContent().stream().map(UserSummaryResponse::from).toList(),
                page.getTotalElements(),
                page.getTotalPages()
        );
    }

    // 전달된 필터만 AND로 결합하고 이름과 사번의 검색 조건은 OR로 결합
    private Specification<User> conditions(UserSearchRequest request) {
        return (root, query, builder) -> {
            List<Predicate> filters = new ArrayList<>();
            if (request.getKeyword() != null && !request.getKeyword().isEmpty()) {
                // LIKE의 특수 문자를 이스케이프해 입력한 검색어 자체로 대소문자 구분 없이 부분 일치
                String keyword = "%" + request.getKeyword()
                        .toLowerCase(Locale.ROOT)
                        .replace("!", "!!")
                        .replace("%", "!%")
                        .replace("_", "!_") + "%";
                filters.add(builder.or(
                        builder.like(builder.lower(root.get("name")), keyword, '!'),
                        builder.like(builder.lower(root.get("employeeNumber")), keyword, '!')
                ));
            }
            if (request.getRole() != null) {
                filters.add(builder.equal(root.get("role"), UserRole.valueOf(request.getRole())));
            }
            if (request.getTenancyCode() != null) {
                filters.add(builder.equal(root.get("tenancyCode"), request.getTenancyCode()));
            }
            if (request.getStatus() != null) {
                filters.add(builder.equal(root.get("status"), UserStatus.valueOf(request.getStatus())));
            }
            return builder.and(filters.toArray(Predicate[]::new));
        };
    }
}

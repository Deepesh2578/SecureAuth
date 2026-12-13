package com.secureauth.role;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface UserRoleRepository extends JpaRepository<UserRole, UserRoleId> {

    List<UserRole> findAllByIdUserId(UUID userId);

    boolean existsByIdUserIdAndIdRoleId(UUID userId, UUID roleId);

    @Query(value = """
            select r.name
              from user_roles ur
              join roles r on r.id = ur.role_id
             where ur.user_id = :userId
             order by r.name
            """, nativeQuery = true)
    List<String> findRoleNamesByUserId(@Param("userId") UUID userId);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("delete from UserRole ur where ur.id.userId = :userId")
    int deleteAllForUser(@Param("userId") UUID userId);
}

package com.secureauth.auth;

import com.secureauth.role.Role;
import com.secureauth.role.RoleRepository;
import com.secureauth.role.UserRole;
import com.secureauth.role.UserRoleRepository;
import com.secureauth.user.User;
import com.secureauth.user.UserRepository;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Creates a user and its default role in one transaction. Kept separate from the
 * orchestrating service so a unique-index violation can be handled after the transaction
 * has fully rolled back.
 */
@Component
public class AccountRegistrar {

    public static final String DEFAULT_ROLE = "ROLE_USER";

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final UserRoleRepository userRoleRepository;

    public AccountRegistrar(
            UserRepository userRepository,
            RoleRepository roleRepository,
            UserRoleRepository userRoleRepository) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.userRoleRepository = userRoleRepository;
    }

    @Transactional
    public User create(String normalizedEmail, String passwordHash, String displayName) {
        Role role = roleRepository.findByName(DEFAULT_ROLE)
                .orElseThrow(() -> new IllegalStateException("Default role is not seeded"));

        User user = userRepository.saveAndFlush(
                new User(normalizedEmail, passwordHash, displayName));
        userRoleRepository.saveAndFlush(new UserRole(user.getId(), role.getId()));
        return user;
    }
}

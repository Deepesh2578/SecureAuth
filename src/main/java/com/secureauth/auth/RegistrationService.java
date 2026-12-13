package com.secureauth.auth;

import com.secureauth.audit.AuditEventType;
import com.secureauth.audit.AuditOutcome;
import com.secureauth.audit.AuditService;
import com.secureauth.common.ClientRequest;
import com.secureauth.common.EmailNormalizer;
import com.secureauth.exception.RegistrationValidationException;
import com.secureauth.user.User;
import com.secureauth.user.UserRepository;
import java.util.Map;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

/**
 * Registration orchestration.
 *
 * <p>The response is deliberately identical for new and duplicate addresses. A duplicate
 * request still performs a BCrypt hash so response timing does not reveal whether the
 * address already exists.</p>
 */
@Service
public class RegistrationService {

    private static final int MAX_DISPLAY_NAME_LENGTH = 100;

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final PasswordPolicy passwordPolicy;
    private final AuthRateLimitService rateLimitService;
    private final AccountRegistrar accountRegistrar;
    private final AuditService auditService;

    public RegistrationService(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            PasswordPolicy passwordPolicy,
            AuthRateLimitService rateLimitService,
            AccountRegistrar accountRegistrar,
            AuditService auditService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.passwordPolicy = passwordPolicy;
        this.rateLimitService = rateLimitService;
        this.accountRegistrar = accountRegistrar;
        this.auditService = auditService;
    }

    public void register(RegisterRequest request, ClientRequest client) {
        rateLimitService.checkRegistration(client.rateLimitIp());

        String email = EmailNormalizer.normalize(request.email());
        passwordPolicy.validate(request.password(), email);
        String displayName = normalizeDisplayName(request.displayName());

        // Hash before the existence check so duplicate and new addresses have similar cost.
        String passwordHash = passwordEncoder.encode(request.password());

        if (userRepository.existsByEmailIgnoreCase(email)) {
            auditDuplicate(email, client);
            return;
        }

        try {
            User user = accountRegistrar.create(email, passwordHash, displayName);
            auditService.record(
                    AuditEventType.USER_REGISTERED,
                    AuditOutcome.SUCCESS,
                    user.getId(),
                    email,
                    client,
                    Map.of("role", AccountRegistrar.DEFAULT_ROLE));
        } catch (DataIntegrityViolationException ex) {
            // A concurrent request won the unique email index. Treat it identically.
            auditDuplicate(email, client);
        }
    }

    private void auditDuplicate(String email, ClientRequest client) {
        auditService.record(
                AuditEventType.REGISTRATION_DUPLICATE,
                AuditOutcome.FAILURE,
                null,
                email,
                client,
                Map.of("reason", "duplicate_email"));
    }

    private static String normalizeDisplayName(String rawDisplayName) {
        if (rawDisplayName == null) {
            return null;
        }
        String trimmed = rawDisplayName.strip();
        if (trimmed.isEmpty()) {
            return null;
        }
        if (trimmed.length() > MAX_DISPLAY_NAME_LENGTH) {
            throw new RegistrationValidationException(
                    "displayName", "Display name must be at most 100 characters");
        }
        if (trimmed.codePoints().anyMatch(Character::isISOControl)) {
            throw new RegistrationValidationException(
                    "displayName", "Display name must not contain control characters");
        }
        return trimmed;
    }
}

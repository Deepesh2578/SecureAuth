-- Stable role identifiers used by authorization rules and tests.
INSERT INTO roles (id, name, description)
VALUES
    ('00000000-0000-0000-0000-000000000001', 'ROLE_USER',  'Standard authenticated user'),
    ('00000000-0000-0000-0000-000000000002', 'ROLE_ADMIN', 'Administrator; MFA is required')
ON CONFLICT (name) DO NOTHING;

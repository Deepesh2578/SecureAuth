-- Preserve the authentication strength of the login session across access-token refreshes.
-- A session that completed MFA keeps that fact; a password-only session never gains it.
ALTER TABLE refresh_token_families
    ADD COLUMN mfa_authenticated BOOLEAN NOT NULL DEFAULT FALSE;

COMMENT ON COLUMN refresh_token_families.mfa_authenticated IS
    'True when the login session completed a second factor.';

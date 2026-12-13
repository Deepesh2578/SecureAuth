export const PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 64;
export const BCRYPT_MAX_BYTES = 72;

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const CONTROL_CHARACTER = /[\u0000-\u001f\u007f]/;

export type FieldErrors = Record<string, string>;

export function validateEmail(value: string): string | null {
  const email = value.trim();
  if (!email) {
    return 'Email is required.';
  }
  if (email.length > 254) {
    return 'Email must be 254 characters or fewer.';
  }
  if (!EMAIL_PATTERN.test(email)) {
    return 'Enter a valid email address.';
  }
  return null;
}

export function validateLoginPassword(value: string): string | null {
  if (!value) {
    return 'Password is required.';
  }
  if (value.length > 72) {
    return 'Password must be 72 characters or fewer.';
  }
  return null;
}

/** Mirrors the server-side registration policy. The server remains authoritative. */
export function validateNewPassword(password: string, email: string): string | null {
  if (!password) {
    return 'Password is required.';
  }

  const characters = Array.from(password).length;
  if (characters < PASSWORD_MIN_LENGTH) {
    return `Password must be at least ${PASSWORD_MIN_LENGTH} characters.`;
  }
  if (characters > PASSWORD_MAX_LENGTH) {
    return `Password must be ${PASSWORD_MAX_LENGTH} characters or fewer.`;
  }
  if (new TextEncoder().encode(password).length > BCRYPT_MAX_BYTES) {
    return 'This password is too long; choose a shorter password.';
  }
  if (CONTROL_CHARACTER.test(password)) {
    return 'Password must not contain control characters.';
  }
  if (!/\p{L}/u.test(password)) {
    return 'Password must contain at least one letter.';
  }
  if (!/\p{N}/u.test(password)) {
    return 'Password must contain at least one digit.';
  }
  if (email.trim() && password.toLowerCase() === email.trim().toLowerCase()) {
    return 'Password must not be your email address.';
  }
  return null;
}

export function validateDisplayName(value: string): string | null {
  if (!value) {
    return null;
  }
  if (Array.from(value).length > 100) {
    return 'Display name must be 100 characters or fewer.';
  }
  if (CONTROL_CHARACTER.test(value)) {
    return 'Display name must not contain control characters.';
  }
  return null;
}

export function validateTotpCode(value: string): string | null {
  const code = value.trim();
  if (!code) {
    return 'Enter the code from your authenticator app.';
  }
  if (!/^\d{6}$/.test(code)) {
    return 'Enter the 6-digit code.';
  }
  return null;
}

export function validateRecoveryCode(value: string): string | null {
  const code = value.trim();
  if (!code) {
    return 'Enter one of your recovery codes.';
  }
  if (code.length > 64) {
    return 'Recovery codes are at most 64 characters.';
  }
  return null;
}

/**
 * Only same-origin, relative paths are accepted. This prevents an open redirect through
 * `returnTo` values supplied in navigation state or persistence.
 */
export function safeReturnTo(value: unknown): string {
  if (typeof value !== 'string') {
    return '/';
  }
  const candidate = value.trim();
  if (!candidate.startsWith('/') || candidate.startsWith('//') || candidate.includes('\\')) {
    return '/';
  }
  if (candidate === '/login' || candidate === '/register') {
    return '/';
  }
  return candidate;
}

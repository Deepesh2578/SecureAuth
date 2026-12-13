import { describe, expect, it } from 'vitest';
import { isCsrfFailure, normalizeError } from './errors';
import { apiError } from '../test/testUtils';

describe('normalizeError', () => {
  it('maps application problem codes to safe user-facing messages', () => {
    const error = apiError(401, {
      title: 'Unauthorized',
      status: 401,
      detail: 'Invalid email or password',
      code: 'invalid_credentials',
    });

    const normalized = normalizeError(error);
    expect(normalized.status).toBe(401);
    expect(normalized.code).toBe('invalid_credentials');
    expect(normalized.message).toContain('Email or password is incorrect');
    expect(normalized.message).not.toContain('Invalid email or password');
  });

  it('exposes field-level validation errors and registration field details', () => {
    const validationError = normalizeError(
      apiError(400, {
        code: 'validation_error',
        detail: 'Request validation failed',
        errors: { email: 'Enter a valid email address.', password: 'Password is too short.' },
      }),
    );
    expect(validationError.fieldErrors).toEqual({
      email: 'Enter a valid email address.',
      password: 'Password is too short.',
    });

    const fieldError = normalizeError(
      apiError(400, {
        code: 'validation_error',
        detail: 'Password must contain at least one digit',
        field: 'password',
      }),
    );
    expect(fieldError.field).toBe('password');
    expect(fieldError.fieldErrors.password).toBe('Password must contain at least one digit');
  });

  it('includes Retry-After seconds for rate limits', () => {
    const normalized = normalizeError(
      apiError(429, { code: 'rate_limited', detail: 'Too many requests' }, { 'retry-after': '42' }),
    );
    expect(normalized.retryAfterSeconds).toBe(42);
    expect(normalized.message).toContain('42 seconds');
  });

  it('does not treat an arbitrary 403 as a CSRF failure', () => {
    const forbidden = apiError(403, {
      title: 'Forbidden',
      status: 403,
      detail: 'You do not have permission to perform this action',
    });

    expect(isCsrfFailure(forbidden)).toBe(false);
    expect(normalizeError(forbidden).message).toContain("don't have permission");
  });

  it('identifies CSRF failures only when the server says so', () => {
    expect(isCsrfFailure(apiError(403, { code: 'csrf_invalid', detail: 'Invalid CSRF token' }))).toBe(true);
    expect(isCsrfFailure(apiError(403, { detail: 'CSRF token is missing' }))).toBe(true);
    expect(isCsrfFailure(apiError(403, { code: 'forbidden' }))).toBe(false);
  });

  it('handles network failures and timeouts', () => {
    expect(normalizeError(new Error('offline')).message).toBe('offline');

    const network = normalizeError({ isAxiosError: true, message: 'Network Error' });
    expect(network.network).toBe(true);
    expect(network.message).toContain('Cannot reach the SecureAuth API');

    const timeout = normalizeError({ isAxiosError: true, code: 'ECONNABORTED' });
    expect(timeout.timedOut).toBe(true);
  });
});

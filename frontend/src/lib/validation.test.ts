import { describe, expect, it } from 'vitest';
import {
  safeReturnTo,
  validateDisplayName,
  validateEmail,
  validateLoginPassword,
  validateNewPassword,
  validateRecoveryCode,
  validateTotpCode,
} from './validation';

describe('validation', () => {
  it('requires an email and rejects malformed addresses', () => {
    expect(validateEmail('')).toBe('Email is required.');
    expect(validateEmail('not-an-email')).toBe('Enter a valid email address.');
    expect(validateEmail('user@example.com')).toBeNull();
  });

  it('limits login passwords to 72 characters without applying registration policy', () => {
    expect(validateLoginPassword('')).toBe('Password is required.');
    expect(validateLoginPassword('short')).toBeNull();
    expect(validateLoginPassword('a'.repeat(73))).toBe('Password must be 72 characters or fewer.');
  });

  it('enforces the registration password length range', () => {
    expect(validateNewPassword('short1A', 'user@example.com')).toContain('at least 12');
    expect(validateNewPassword(`a1${'x'.repeat(63)}`, 'user@example.com')).toContain('64 characters or fewer');
  });

  it('requires a letter and a digit', () => {
    expect(validateNewPassword('alllettersonly', 'user@example.com')).toContain('one digit');
    expect(validateNewPassword('123456789012', 'user@example.com')).toContain('one letter');
  });

  it('rejects passwords equal to the email', () => {
    expect(validateNewPassword('User1@example.com', 'user1@example.com')).toContain(
      'email address',
    );
    expect(validateNewPassword('user1@example.com', 'user1@example.com')).toContain(
      'email address',
    );
  });

  it('enforces the bcrypt 72-byte ceiling for multibyte passwords', () => {
    const multibyte = `é1${'é'.repeat(40)}`;
    expect(validateNewPassword(multibyte, 'user@example.com')).toContain('too long');
  });

  it('returns null for a valid password', () => {
    expect(validateNewPassword('CorrectHorse9', 'user@example.com')).toBeNull();
  });

  it('validates display names', () => {
    expect(validateDisplayName('')).toBeNull();
    expect(validateDisplayName('x'.repeat(101))).toContain('100 characters');
    expect(validateDisplayName('bad\u0000name')).toContain('control characters');
  });

  it('validates six-digit TOTP codes', () => {
    expect(validateTotpCode('')).toContain('Enter the code');
    expect(validateTotpCode('12345')).toBe('Enter the 6-digit code.');
    expect(validateTotpCode('12345a')).toBe('Enter the 6-digit code.');
    expect(validateTotpCode('123456')).toBeNull();
  });

  it('validates recovery codes', () => {
    expect(validateRecoveryCode('')).toContain('Enter one of your recovery codes');
    expect(validateRecoveryCode('x'.repeat(65))).toContain('at most 64');
    expect(validateRecoveryCode('ABCD-EFGH')).toBeNull();
  });

  it('accepts only same-origin relative return paths', () => {
    expect(safeReturnTo('/security?tab=mfa')).toBe('/security?tab=mfa');
    expect(safeReturnTo('https://evil.example.com')).toBe('/');
    expect(safeReturnTo('//evil.example.com')).toBe('/');
    expect(safeReturnTo('/\\evil.example.com')).toBe('/');
    expect(safeReturnTo('/login')).toBe('/');
    expect(safeReturnTo(undefined)).toBe('/');
  });
});

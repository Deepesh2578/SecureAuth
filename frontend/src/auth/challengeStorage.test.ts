import { describe, expect, it } from 'vitest';
import {
  clearStoredChallenge,
  loadStoredChallenge,
  saveChallenge,
} from './challengeStorage';

describe('challengeStorage', () => {
  it('stores only non-sensitive challenge metadata', () => {
    saveChallenge({
      purpose: 'login',
      methods: ['totp', 'recovery'],
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
      returnTo: '/security',
    });

    const raw = sessionStorage.getItem('secureauth.mfa.challenge');
    expect(raw).not.toBeNull();
    expect(raw).not.toContain('accessToken');
    expect(raw).not.toContain('refreshToken');
    expect(raw).not.toContain('password');

    expect(loadStoredChallenge()).toMatchObject({
      purpose: 'login',
      returnTo: '/security',
    });
  });

  it('drops expired challenges', () => {
    saveChallenge({
      purpose: 'login',
      methods: ['totp'],
      expiresAt: new Date(Date.now() - 60_000).toISOString(),
    });

    expect(loadStoredChallenge()).toBeNull();
    expect(sessionStorage.getItem('secureauth.mfa.challenge')).toBeNull();
  });

  it('drops malformed values', () => {
    sessionStorage.setItem('secureauth.mfa.challenge', '{not-json');
    expect(loadStoredChallenge()).toBeNull();

    sessionStorage.setItem('secureauth.mfa.challenge', JSON.stringify({ purpose: 'other' }));
    expect(loadStoredChallenge()).toBeNull();

    clearStoredChallenge();
    expect(loadStoredChallenge()).toBeNull();
  });
});

import type { MfaChallengeInfo, MfaChallengePurpose } from '../api/types';

/**
 * The MFA challenge cookie is HttpOnly, so after a reload the browser still holds the
 * server-side challenge but the UI needs its non-sensitive metadata. Only the purpose,
 * accepted methods, expiry, and a validated return path are stored. No token, OTP,
 * password, or recovery code is ever written here.
 */
const STORAGE_KEY = 'secureauth.mfa.challenge';
const EXPIRY_SKEW_MS = 5_000;

function isPurpose(value: unknown): value is MfaChallengePurpose {
  return value === 'login' || value === 'enroll';
}

export function saveChallenge(challenge: MfaChallengeInfo): void {
  try {
    sessionStorage.setItem(STORAGE_KEY, JSON.stringify(challenge));
  } catch {
    // A blocked storage API must not break authentication.
  }
}

export function clearStoredChallenge(): void {
  try {
    sessionStorage.removeItem(STORAGE_KEY);
  } catch {
    // Ignore unavailable storage.
  }
}

export function loadStoredChallenge(): MfaChallengeInfo | null {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEY);
    if (!raw) {
      return null;
    }
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object') {
      clearStoredChallenge();
      return null;
    }

    const candidate = parsed as Partial<MfaChallengeInfo>;
    if (!isPurpose(candidate.purpose) || typeof candidate.expiresAt !== 'string') {
      clearStoredChallenge();
      return null;
    }

    const expiry = new Date(candidate.expiresAt).getTime();
    if (Number.isNaN(expiry) || expiry <= Date.now() - EXPIRY_SKEW_MS) {
      clearStoredChallenge();
      return null;
    }

    const methods = Array.isArray(candidate.methods)
      ? candidate.methods.filter((method): method is string => typeof method === 'string')
      : [];

    return {
      purpose: candidate.purpose,
      expiresAt: candidate.expiresAt,
      methods: methods.length > 0 ? methods : ['totp', 'recovery'],
      ...(typeof candidate.returnTo === 'string' && candidate.returnTo.startsWith('/')
        ? { returnTo: candidate.returnTo }
        : {}),
    };
  } catch {
    clearStoredChallenge();
    return null;
  }
}

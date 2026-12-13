import { render } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { vi } from 'vitest';
import type { ReactElement } from 'react';
import type { CurrentUser, MfaEnrollment } from '../api/types';
import type { AuthContextValue, AuthState } from '../auth/context';
import { AuthContext } from '../auth/context';

export const testUser: CurrentUser = {
  userId: '11111111-1111-4111-8111-111111111111',
  sessionId: '22222222-2222-4222-8222-222222222222',
  roles: ['ROLE_USER'],
  mfaAuthenticated: true,
  expiresAt: new Date(Date.now() + 10 * 60 * 1_000).toISOString(),
};

export const adminUser: CurrentUser = {
  ...testUser,
  userId: '33333333-3333-4333-8333-333333333333',
  roles: ['ROLE_ADMIN'],
};

export const testEnrollment: MfaEnrollment = {
  secret: 'JBSWY3DPEHPK3PXP',
  otpauthUri: 'otpauth://totp/SecureAuth:test?secret=JBSWY3DPEHPK3PXP',
  qrCodePngBase64: 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAFgwJ/lK3Q6wAAAABJRU5ErkJggg==',
  expiresAt: new Date(Date.now() + 15 * 60 * 1_000).toISOString(),
  issuer: 'SecureAuth',
  digits: 6,
  periodSeconds: 30,
};

export function authenticatedState(user: CurrentUser = testUser): AuthState {
  return { status: 'authenticated', user };
}

export function anonymousState(
  reason: 'initial' | 'expired' | 'logout' | 'logout_incomplete' | 'mfa_disabled' = 'initial',
): AuthState {
  return { status: 'anonymous', reason };
}

export function createAuthValue(
  overrides: Partial<AuthContextValue> = {},
  state: AuthState = authenticatedState(),
): AuthContextValue {
  return {
    state,
    login: vi.fn(async () => ({ kind: 'authenticated' as const })),
    registerAccount: vi.fn(async () => 'Registration accepted.'),
    verifyMfa: vi.fn(async () => undefined),
    verifyRecoveryCode: vi.fn(async () => undefined),
    startEnrollment: vi.fn(async () => testEnrollment),
    confirmEnrollment: vi.fn(async () => ['AAAA-BBBB-CCCC-DDDD']),
    disableMfa: vi.fn(async () => undefined),
    regenerateRecoveryCodes: vi.fn(async () => ['EEEE-FFFF-GGGG-HHHH']),
    logout: vi.fn(async () => ({ revoked: true as const })),
    cancelChallenge: vi.fn(async () => undefined),
    refreshUser: vi.fn(async () => undefined),
    dismissNotice: vi.fn(),
    ...overrides,
  };
}

export function renderWithAuth(
  ui: ReactElement,
  value: AuthContextValue = createAuthValue(),
  initialEntry = '/',
) {
  return render(
    <MemoryRouter initialEntries={[initialEntry]}>
      <AuthContext.Provider value={value}>{ui}</AuthContext.Provider>
    </MemoryRouter>,
  );
}

export function apiError(
  status: number,
  data: unknown,
  headers: Record<string, string> = {},
): unknown {
  return {
    isAxiosError: true,
    name: 'AxiosError',
    message: 'Request failed',
    response: { status, data, headers },
    config: {},
  };
}

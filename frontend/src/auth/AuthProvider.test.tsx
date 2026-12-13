import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AuthTokenResponse } from '../api/types';
import { AuthProvider } from './AuthProvider';
import { useAuth } from './useAuth';
import { loadStoredChallenge, saveChallenge } from './challengeStorage';
import {
  clearAccessToken,
  ensureCsrfToken,
  refreshTokens,
  setAccessToken,
  setSessionExpiredHandler,
} from '../api/client';
import { authApi } from '../api/authApi';
import { apiError, testEnrollment, testUser } from '../test/testUtils';

vi.mock('../api/client', () => ({
  ensureCsrfToken: vi.fn(),
  refreshTokens: vi.fn(),
  setAccessToken: vi.fn(),
  clearAccessToken: vi.fn(),
  setSessionExpiredHandler: vi.fn(),
}));

vi.mock('../api/authApi', () => ({
  authApi: {
    register: vi.fn(),
    login: vi.fn(),
    logout: vi.fn(),
    me: vi.fn(),
    getMfaStatus: vi.fn(),
    reauthenticateEnrollment: vi.fn(),
    enrollMfa: vi.fn(),
    confirmEnrollment: vi.fn(),
    verifyTotp: vi.fn(),
    verifyRecovery: vi.fn(),
    disableMfa: vi.fn(),
    regenerateRecoveryCodes: vi.fn(),
  },
}));

const ensureCsrfMock = vi.mocked(ensureCsrfToken);
const refreshMock = vi.mocked(refreshTokens);
const setTokenMock = vi.mocked(setAccessToken);
const clearTokenMock = vi.mocked(clearAccessToken);
const handlerMock = vi.mocked(setSessionExpiredHandler);
const loginMock = vi.mocked(authApi.login);
const meMock = vi.mocked(authApi.me);
const logoutMock = vi.mocked(authApi.logout);
const verifyMock = vi.mocked(authApi.verifyTotp);
const disableMock = vi.mocked(authApi.disableMfa);
const reauthEnrollMock = vi.mocked(authApi.reauthenticateEnrollment);
const enrollMock = vi.mocked(authApi.enrollMfa);

const tokens: AuthTokenResponse = {
  accessToken: 'access-new',
  tokenType: 'Bearer',
  expiresIn: 600,
  mfaAuthenticated: true,
};

let expiredHandler: (() => void) | null = null;

function Harness() {
  const auth = useAuth();
  const [logoutOutcome, setLogoutOutcome] = useState('');
  const status =
    auth.state.status === 'anonymous'
      ? `anonymous:${auth.state.reason}`
      : auth.state.status;

  return (
    <div>
      <span data-testid="status">{status}</span>
      <span data-testid="logout-outcome">{logoutOutcome}</span>
      <button
        onClick={() => {
          void auth.login('user@example.com', 'password12345', { returnTo: '/security' });
        }}
      >
        login
      </button>
      <button
        onClick={() => {
          void auth.verifyMfa('123456');
        }}
      >
        verify
      </button>
      <button
        onClick={() => {
          void auth
            .logout()
            .then((result) =>
              setLogoutOutcome(result.revoked ? 'revoked' : result.reason),
            )
            .catch(() => setLogoutOutcome('rejected'));
        }}
      >
        logout
      </button>
      <button
        onClick={() => {
          void auth.disableMfa({ password: 'password12345', code: '123456', factor: 'totp' });
        }}
      >
        disable
      </button>
      <button
        onClick={() => {
          void auth.startEnrollment('password12345');
        }}
      >
        start-enroll
      </button>
    </div>
  );
}

function renderProvider() {
  return render(
    <AuthProvider>
      <Harness />
    </AuthProvider>,
  );
}

describe('AuthProvider', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    expiredHandler = null;
    ensureCsrfMock.mockResolvedValue({ headerName: 'X-XSRF-TOKEN', token: 'csrf' });
    refreshMock.mockRejectedValue(apiError(401, { code: 'session_invalid' }));
    meMock.mockResolvedValue(testUser);
    handlerMock.mockImplementation((handler) => {
      expiredHandler = handler;
    });
  });

  it('bootstraps an authenticated session through refresh + me', async () => {
    refreshMock.mockResolvedValue(tokens);
    renderProvider();

    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('authenticated'),
    );
    expect(refreshMock).toHaveBeenCalledTimes(1);
    expect(meMock).toHaveBeenCalled();
  });

  it('stays anonymous when no refresh session exists', async () => {
    renderProvider();
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('anonymous:initial'),
    );
  });

  it('restores a pending MFA challenge after a reload', async () => {
    saveChallenge({
      purpose: 'login',
      methods: ['totp', 'recovery'],
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    });
    renderProvider();

    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('mfa_challenge'),
    );
  });

  it('enters an isolated MFA challenge state on mfa_required', async () => {
    const user = userEvent.setup();
    loginMock.mockRejectedValue(
      apiError(403, {
        code: 'mfa_required',
        methods: ['totp', 'recovery'],
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      }),
    );
    renderProvider();
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('anonymous:initial'),
    );

    await user.click(screen.getByRole('button', { name: 'login' }));

    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('mfa_challenge'),
    );
    expect(loadStoredChallenge()).toMatchObject({
      purpose: 'login',
      returnTo: '/security',
    });
    expect(setTokenMock).not.toHaveBeenCalledWith('access-new');
  });

  it('upgrades an MFA challenge to an authenticated session after verification', async () => {
    const user = userEvent.setup();
    loginMock.mockRejectedValue(
      apiError(403, {
        code: 'mfa_required',
        methods: ['totp', 'recovery'],
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      }),
    );
    verifyMock.mockResolvedValue(tokens);
    renderProvider();
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('anonymous:initial'),
    );

    await user.click(screen.getByRole('button', { name: 'login' }));
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('mfa_challenge'),
    );

    await user.click(screen.getByRole('button', { name: 'verify' }));

    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('authenticated'),
    );
    expect(setTokenMock).toHaveBeenCalledWith('access-new');
    expect(loadStoredChallenge()).toBeNull();
  });

  it('clears in-memory authentication on a confirmed logout', async () => {
    const user = userEvent.setup();
    refreshMock.mockResolvedValue(tokens);
    logoutMock.mockResolvedValue(undefined);
    renderProvider();
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('authenticated'),
    );

    await user.click(screen.getByRole('button', { name: 'logout' }));

    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('anonymous:logout'),
    );
    await waitFor(() =>
      expect(screen.getByTestId('logout-outcome')).toHaveTextContent('revoked'),
    );
    expect(clearTokenMock).toHaveBeenCalled();
  });

  it('keeps the session when logout is rejected before server-side revocation', async () => {
    const user = userEvent.setup();
    refreshMock.mockResolvedValue(tokens);
    logoutMock.mockRejectedValue(apiError(403, { code: 'csrf_invalid' }));
    renderProvider();
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('authenticated'),
    );

    await user.click(screen.getByRole('button', { name: 'logout' }));

    await waitFor(() =>
      expect(screen.getByTestId('logout-outcome')).toHaveTextContent('rejected'),
    );
    expect(screen.getByTestId('status')).toHaveTextContent('authenticated');
    expect(clearTokenMock).not.toHaveBeenCalled();
  });

  it('reports a partial sign-out when access-token revocation was not persisted', async () => {
    const user = userEvent.setup();
    refreshMock.mockResolvedValue(tokens);
    logoutMock.mockRejectedValue(
      apiError(503, { code: 'revocation_unavailable' }),
    );
    renderProvider();
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('authenticated'),
    );

    await user.click(screen.getByRole('button', { name: 'logout' }));

    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent(
        'anonymous:logout_incomplete',
      ),
    );
    await waitFor(() =>
      expect(screen.getByTestId('logout-outcome')).toHaveTextContent(
        'revocation_unavailable',
      ),
    );
    expect(clearTokenMock).toHaveBeenCalled();
  });

  it('clears authentication after MFA is disabled', async () => {
    const user = userEvent.setup();
    refreshMock.mockResolvedValue(tokens);
    disableMock.mockResolvedValue(undefined);
    renderProvider();
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('authenticated'),
    );

    await user.click(screen.getByRole('button', { name: 'disable' }));

    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('anonymous:mfa_disabled'),
    );
    expect(disableMock).toHaveBeenCalledWith({
      password: 'password12345',
      code: '123456',
      factor: 'totp',
    });
    expect(clearTokenMock).toHaveBeenCalled();
  });

  it('re-authenticates with the password before starting enrollment', async () => {
    const user = userEvent.setup();
    refreshMock.mockResolvedValue(tokens);
    reauthEnrollMock.mockResolvedValue(undefined);
    enrollMock.mockResolvedValue(testEnrollment);
    renderProvider();
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('authenticated'),
    );

    await user.click(screen.getByRole('button', { name: 'start-enroll' }));

    await waitFor(() => expect(enrollMock).toHaveBeenCalled());
    expect(reauthEnrollMock).toHaveBeenCalledWith('password12345');
    expect(reauthEnrollMock.mock.invocationCallOrder[0]).toBeLessThan(
      enrollMock.mock.invocationCallOrder[0],
    );
  });

  it('clears authentication when the client reports an expired refresh session', async () => {
    refreshMock.mockResolvedValue(tokens);
    renderProvider();
    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('authenticated'),
    );
    expect(expiredHandler).not.toBeNull();

    act(() => {
      expiredHandler?.();
    });

    await waitFor(() =>
      expect(screen.getByTestId('status')).toHaveTextContent('anonymous:expired'),
    );
    expect(clearTokenMock).toHaveBeenCalled();
  });
});

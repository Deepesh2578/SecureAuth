import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { authApi } from '../api/authApi';
import {
  clearAccessToken,
  ensureCsrfToken,
  refreshTokens,
  setAccessToken,
  setSessionExpiredHandler,
} from '../api/client';
import { isRefreshInProgress, problemOf, statusOf } from '../api/errors';
import type { AuthTokenResponse, MfaChallengeInfo, MfaReauthInput } from '../api/types';
import { safeReturnTo } from '../lib/validation';
import {
  AuthContext,
  type AnonymousReason,
  type AuthContextValue,
  type AuthState,
  type LoginOptions,
  type LogoutResult,
} from './context';
import {
  clearStoredChallenge,
  loadStoredChallenge,
  saveChallenge,
} from './challengeStorage';

interface AuthProviderProps {
  children: ReactNode;
}

const REFRESH_LEEWAY_MS = 30_000;
const MIN_REFRESH_DELAY_MS = 5_000;
const DEFAULT_CHALLENGE_TTL_MS = 5 * 60 * 1_000;

export function AuthProvider({ children }: AuthProviderProps) {
  const [state, setState] = useState<AuthState>({ status: 'loading' });
  const mountedRef = useRef(true);
  const timerRef = useRef<number | null>(null);
  const generationRef = useRef(0);

  const isCurrent = useCallback(
    (generation: number) => mountedRef.current && generationRef.current === generation,
    [],
  );

  const clearTimer = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  const expireSession = useCallback(() => {
    generationRef.current += 1;
    clearTimer();
    clearAccessToken();
    clearStoredChallenge();
    if (mountedRef.current) {
      setState((previous) =>
        previous.status === 'anonymous' && previous.reason === 'expired'
          ? previous
          : { status: 'anonymous', reason: 'expired' },
      );
    }
  }, [clearTimer]);

  const clearSession = useCallback(
    (reason: AnonymousReason) => {
      generationRef.current += 1;
      clearTimer();
      clearAccessToken();
      clearStoredChallenge();
      if (mountedRef.current) {
        setState({ status: 'anonymous', reason });
      }
    },
    [clearTimer],
  );

  const scheduleRefresh = useCallback(
    function schedule(expiresInSeconds: number) {
      clearTimer();
      const delay = Math.max(
        expiresInSeconds * 1_000 - REFRESH_LEEWAY_MS,
        MIN_REFRESH_DELAY_MS,
      );
      timerRef.current = window.setTimeout(() => {
        const generation = generationRef.current;
        void (async () => {
          try {
            const tokens = await refreshTokens();
            const user = await authApi.me();
            if (!isCurrent(generation)) {
              return;
            }
            setState({ status: 'authenticated', user });
            schedule(tokens.expiresIn);
          } catch (error) {
            if (!isCurrent(generation)) {
              return;
            }
            if (isRefreshInProgress(error)) {
              // A concurrent tab owns the rotation. Retry after the winner's cookie is
              // installed instead of expiring this tab's session.
              schedule(1);
              return;
            }
            expireSession();
          }
        })();
      }, delay);
    },
    [clearTimer, expireSession, isCurrent],
  );

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      clearTimer();
    };
  }, [clearTimer]);

  useEffect(() => {
    setSessionExpiredHandler(expireSession);
    return () => setSessionExpiredHandler(null);
  }, [expireSession]);

  useEffect(() => {
    const generation = generationRef.current;
    let cancelled = false;

    void (async () => {
      try {
        await ensureCsrfToken();
      } catch {
        // If the CSRF endpoint is unreachable, the refresh attempt below will surface
        // the connectivity failure and the app will stay on the sign-in screen.
      }

      try {
        const tokens = await refreshTokens();
        const user = await authApi.me();
        if (cancelled || !isCurrent(generation)) {
          return;
        }
        setState({ status: 'authenticated', user });
        clearStoredChallenge();
        scheduleRefresh(tokens.expiresIn);
      } catch {
        if (cancelled || !isCurrent(generation)) {
          return;
        }
        const pending = loadStoredChallenge();
        if (pending) {
          setState({ status: 'mfa_challenge', challenge: pending });
        } else {
          setState({ status: 'anonymous', reason: 'initial' });
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [isCurrent, scheduleRefresh]);

  const completeTokens = useCallback(
    async (tokens: AuthTokenResponse) => {
      const generation = generationRef.current;
      setAccessToken(tokens.accessToken);
      const user = await authApi.me();
      if (!isCurrent(generation)) {
        return;
      }
      setState({ status: 'authenticated', user });
      clearStoredChallenge();
      scheduleRefresh(tokens.expiresIn);
    },
    [isCurrent, scheduleRefresh],
  );

  const login = useCallback(
    async (email: string, password: string, options?: LoginOptions) => {
      await ensureCsrfToken();
      try {
        const tokens = await authApi.login(email.trim(), password);
        const generation = generationRef.current;
        setAccessToken(tokens.accessToken);
        const user = await authApi.me();
        if (!isCurrent(generation)) {
          return { kind: 'authenticated' as const };
        }
        setState({ status: 'authenticated', user });
        clearStoredChallenge();
        scheduleRefresh(tokens.expiresIn);
        return { kind: 'authenticated' as const };
      } catch (error) {
        const problem = problemOf(error);
        if (
          problem?.code === 'mfa_required' ||
          problem?.code === 'mfa_enrollment_required'
        ) {
          const purpose: 'login' | 'enroll' =
            problem.code === 'mfa_enrollment_required' ? 'enroll' : 'login';
          const fallbackExpiry = new Date(Date.now() + DEFAULT_CHALLENGE_TTL_MS).toISOString();
          const requestedReturnTo = options?.returnTo
            ? safeReturnTo(options.returnTo)
            : undefined;
          const challenge: MfaChallengeInfo = {
            purpose,
            methods:
              problem.methods && problem.methods.length > 0
                ? problem.methods
                : purpose === 'enroll'
                  ? ['totp']
                  : ['totp', 'recovery'],
            expiresAt: problem.expiresAt ?? fallbackExpiry,
            ...(requestedReturnTo && requestedReturnTo !== '/'
              ? { returnTo: requestedReturnTo }
              : {}),
          };
          saveChallenge(challenge);
          if (mountedRef.current) {
            setState({ status: 'mfa_challenge', challenge });
          }
          return { kind: 'mfa_challenge' as const, purpose };
        }
        throw error;
      }
    },
    [isCurrent, scheduleRefresh],
  );

  const registerAccount = useCallback(async (input: {
    email: string;
    password: string;
    displayName?: string;
  }) => {
    await ensureCsrfToken();
    const response = await authApi.register(input);
    return response.message;
  }, []);

  const verifyMfa = useCallback(
    async (code: string) => {
      await ensureCsrfToken();
      const tokens = await authApi.verifyTotp(code.trim());
      await completeTokens(tokens);
    },
    [completeTokens],
  );

  const verifyRecoveryCode = useCallback(
    async (code: string) => {
      await ensureCsrfToken();
      const tokens = await authApi.verifyRecovery(code.trim());
      await completeTokens(tokens);
    },
    [completeTokens],
  );

  const startEnrollment = useCallback(async (password?: string) => {
    await ensureCsrfToken();
    if (password) {
      // Authenticated enrollment requires a password step-up that issues a short-lived
      // ENROLL challenge. The challenge, not the access token, authorizes enrollment.
      await authApi.reauthenticateEnrollment(password);
    }
    return authApi.enrollMfa();
  }, []);

  const confirmEnrollment = useCallback(
    async (code: string) => {
      await ensureCsrfToken();
      const confirmation = await authApi.confirmEnrollment(code.trim());
      await completeTokens(confirmation.tokens);
      return confirmation.recoveryCodes;
    },
    [completeTokens],
  );

  const disableMfa = useCallback(
    async (input: MfaReauthInput) => {
      await ensureCsrfToken();
      await authApi.disableMfa(input);
      clearSession('mfa_disabled');
    },
    [clearSession],
  );

  const regenerateRecoveryCodes = useCallback(async (input: MfaReauthInput) => {
    await ensureCsrfToken();
    return authApi.regenerateRecoveryCodes(input);
  }, []);

  const logout = useCallback(async (): Promise<LogoutResult> => {
    await ensureCsrfToken();
    try {
      await authApi.logout();
      clearSession('logout');
      return { revoked: true };
    } catch (error) {
      if (statusOf(error) === 503 && problemOf(error)?.code === 'revocation_unavailable') {
        // The server cleared the cookies and revoked the refresh family, but could not
        // confirm access-token revocation. Clear local state and report the partial result
        // rather than claiming a fully successful sign-out.
        clearSession('logout_incomplete');
        return { revoked: false, reason: 'revocation_unavailable' };
      }
      // CSRF/Origin, network, and other failures mean the request was not processed.
      // Keep the session so the user can retry.
      throw error;
    }
  }, [clearSession]);

  const cancelChallenge = useCallback(async () => {
    try {
      await ensureCsrfToken();
      await authApi.logout();
    } catch {
      // Cancelling the challenge is best-effort; local state is cleared regardless.
    } finally {
      clearSession('logout');
    }
  }, [clearSession]);

  const refreshUser = useCallback(async () => {
    const user = await authApi.me();
    if (mountedRef.current) {
      setState({ status: 'authenticated', user });
    }
  }, []);

  const dismissNotice = useCallback(() => {
    setState((previous) =>
      previous.status === 'anonymous' && previous.reason !== 'initial'
        ? { status: 'anonymous', reason: 'initial' }
        : previous,
    );
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({
      state,
      login,
      registerAccount,
      verifyMfa,
      verifyRecoveryCode,
      startEnrollment,
      confirmEnrollment,
      disableMfa,
      regenerateRecoveryCodes,
      logout,
      cancelChallenge,
      refreshUser,
      dismissNotice,
    }),
    [
      state,
      login,
      registerAccount,
      verifyMfa,
      verifyRecoveryCode,
      startEnrollment,
      confirmEnrollment,
      disableMfa,
      regenerateRecoveryCodes,
      logout,
      cancelChallenge,
      refreshUser,
      dismissNotice,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

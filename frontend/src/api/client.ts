import axios, { type InternalAxiosRequestConfig } from 'axios';
import { isCsrfFailure, isRefreshInProgress } from './errors';
import { withCrossTabLock } from '../lib/crossTabLock';
import { singleFlight } from '../lib/singleFlight';
import type { AuthTokenResponse, CsrfToken } from './types';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'TRACE', 'OPTIONS']);

const configuredBaseUrl = import.meta.env.VITE_API_BASE_URL?.trim();
const baseURL = (configuredBaseUrl && configuredBaseUrl.length > 0
  ? configuredBaseUrl
  : 'http://localhost:8080'
).replace(/\/+$/, '');

export const api = axios.create({
  baseURL,
  withCredentials: true,
  timeout: 20_000,
  headers: {
    Accept: 'application/json',
  },
});

interface RetriableRequestConfig extends InternalAxiosRequestConfig {
  _authRetried?: boolean;
  _csrfRetried?: boolean;
}

/**
 * Access tokens intentionally live in module memory only. They are never written to
 * localStorage, sessionStorage, IndexedDB, URLs, or application logs.
 */
let accessToken: string | null = null;
let csrfToken: CsrfToken | null = null;
let sessionExpiredHandler: (() => void) | null = null;
/**
 * Incremented whenever authentication state is replaced or cleared. A refresh response
 * only installs its access token if no newer login/logout/MFA action happened while it
 * was in flight, so a late response cannot resurrect or overwrite newer state.
 */
let authVersion = 0;

export function getAccessToken(): string | null {
  return accessToken;
}

export function setAccessToken(token: string | null): void {
  accessToken = token;
  authVersion += 1;
}

export function clearAccessToken(): void {
  accessToken = null;
  authVersion += 1;
}

export function getCsrfToken(): CsrfToken | null {
  return csrfToken;
}

export function setSessionExpiredHandler(handler: (() => void) | null): void {
  sessionExpiredHandler = handler;
}

const fetchCsrfToken = singleFlight(async () => {
  const { data } = await api.get<CsrfToken>('/api/v1/auth/csrf');
  csrfToken = data;
  return data;
});

export function ensureCsrfToken(): Promise<CsrfToken> {
  return csrfToken ? Promise.resolve(csrfToken) : fetchCsrfToken();
}

export function refreshCsrfToken(): Promise<CsrfToken> {
  csrfToken = null;
  return fetchCsrfToken();
}

/**
 * Single-flight refresh, additionally serialised across same-origin tabs when the Web
 * Locks API is available. The refresh token itself is an HttpOnly cookie and is never
 * visible to JavaScript.
 */
const REFRESH_RETRY_DELAYS_MS = [200, 500];

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

export const refreshTokens = singleFlight(() =>
  withCrossTabLock('secureauth.refresh', async () => {
    const version = authVersion;
    let data: AuthTokenResponse | null = null;

    for (let attempt = 0; data === null; attempt += 1) {
      try {
        ({ data } = await api.post<AuthTokenResponse>('/api/v1/auth/refresh'));
      } catch (error) {
        // Another tab rotated the same one-time cookie. Its response installs a fresh
        // cookie, so retrying shortly should succeed without clearing this tab's state.
        if (!isRefreshInProgress(error) || attempt >= REFRESH_RETRY_DELAYS_MS.length) {
          throw error;
        }
        await delay(REFRESH_RETRY_DELAYS_MS[attempt]);
      }
    }

    if (authVersion === version) {
      accessToken = data.accessToken;
      authVersion += 1;
    }
    return data;
  }),
);

function isRefreshExcluded(url: string): boolean {
  const normalized = url.split('?')[0].replace(/\/+$/, '');
  return (
    normalized.endsWith('/api/v1/auth/refresh') ||
    normalized.endsWith('/api/v1/auth/login') ||
    normalized.endsWith('/api/v1/auth/register') ||
    normalized.endsWith('/api/v1/auth/logout') ||
    normalized.endsWith('/api/v1/auth/csrf') ||
    normalized.endsWith('/api/v1/auth/mfa/verify') ||
    normalized.endsWith('/api/v1/auth/mfa/recovery')
  );
}

api.interceptors.request.use((config) => {
  if (accessToken) {
    config.headers.set('Authorization', `Bearer ${accessToken}`);
  }

  const method = (config.method ?? 'get').toUpperCase();
  if (!SAFE_METHODS.has(method) && csrfToken) {
    config.headers.set(csrfToken.headerName, csrfToken.token);
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  async (error: unknown) => {
    if (!axios.isAxiosError(error) || !error.config) {
      throw error;
    }

    const config = error.config as RetriableRequestConfig;
    const status = error.response?.status;
    const url = config.url ?? '';

    if (
      status === 401 &&
      !config._authRetried &&
      accessToken !== null &&
      !isRefreshExcluded(url)
    ) {
      config._authRetried = true;
      try {
        await refreshTokens();
        return api.request(config);
      } catch (refreshError) {
        if (isRefreshInProgress(refreshError)) {
          // Another tab is completing the rotation. Keep the session; a later request
          // can refresh with the cookie that the winner installed.
          throw error;
        }
        clearAccessToken();
        sessionExpiredHandler?.();
        throw error;
      }
    }

    if (status === 403 && !config._csrfRetried && isCsrfFailure(error)) {
      config._csrfRetried = true;
      try {
        await refreshCsrfToken();
        return api.request(config);
      } catch {
        // Fall through to the original, identifiable CSRF error.
      }
    }

    throw error;
  },
);

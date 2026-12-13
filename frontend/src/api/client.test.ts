import type { InternalAxiosRequestConfig } from 'axios';
import { beforeEach, describe, expect, it, vi } from 'vitest';

function success(config: InternalAxiosRequestConfig, data: unknown) {
  return Promise.resolve({
    data,
    status: 200,
    statusText: 'OK',
    headers: {},
    config,
  });
}

function failure(config: InternalAxiosRequestConfig, status: number, data: unknown) {
  return Promise.reject({
    isAxiosError: true,
    name: 'AxiosError',
    message: `Request failed with status code ${status}`,
    code: status === 401 ? 'ERR_BAD_REQUEST' : 'ERR_BAD_REQUEST',
    config,
    response: {
      data,
      status,
      statusText: '',
      headers: {},
      config,
    },
  });
}

function header(config: InternalAxiosRequestConfig, name: string): string | null {
  const headers = config.headers as unknown as {
    get?: (key: string) => string | null | undefined;
  } & Record<string, unknown>;
  const value = headers.get?.(name) ?? headers[name];
  return typeof value === 'string' ? value : null;
}

async function loadClient() {
  vi.resetModules();
  return import('./client');
}

const tokens = {
  accessToken: 'access-refreshed',
  tokenType: 'Bearer',
  expiresIn: 600,
  mfaAuthenticated: true,
};

describe('api client', () => {
  beforeEach(() => {
    vi.resetModules();
  });

  it('fetches the CSRF token once and reuses it until refreshed', async () => {
    const client = await loadClient();
    let fetches = 0;
    client.api.defaults.adapter = (async (config: InternalAxiosRequestConfig) => {
      fetches += 1;
      return success(config, { headerName: 'X-XSRF-TOKEN', token: `csrf-${fetches}` });
    });

    await expect(client.ensureCsrfToken()).resolves.toMatchObject({ token: 'csrf-1' });
    await expect(client.ensureCsrfToken()).resolves.toMatchObject({ token: 'csrf-1' });
    expect(fetches).toBe(1);

    await expect(client.refreshCsrfToken()).resolves.toMatchObject({ token: 'csrf-2' });
    expect(fetches).toBe(2);
  });

  it('attaches the in-memory bearer token and the CSRF header only to unsafe requests', async () => {
    const client = await loadClient();
    const seen: Array<{ method: string; authorization: string | null; csrf: string | null }> = [];
    client.api.defaults.adapter = (async (config: InternalAxiosRequestConfig) => {
      seen.push({
        method: (config.method ?? '').toUpperCase(),
        authorization: header(config, 'Authorization'),
        csrf: header(config, 'X-XSRF-TOKEN'),
      });
      if (config.url?.endsWith('/csrf')) {
        return success(config, { headerName: 'X-XSRF-TOKEN', token: 'csrf-token' });
      }
      return success(config, {});
    });

    await client.ensureCsrfToken();
    client.setAccessToken('access-token');

    await client.api.get('/api/v1/auth/me');
    await client.api.post('/api/v1/auth/logout');

    expect(seen[1]).toEqual({
      method: 'GET',
      authorization: 'Bearer access-token',
      csrf: null,
    });
    expect(seen[2]).toEqual({
      method: 'POST',
      authorization: 'Bearer access-token',
      csrf: 'csrf-token',
    });
    expect(client.api.defaults.withCredentials).toBe(true);
  });

  it('shares a single refresh across concurrent 401 responses and replays both requests', async () => {
    const client = await loadClient();
    let refreshes = 0;
    let meCalls = 0;
    client.api.defaults.adapter = (async (config: InternalAxiosRequestConfig) => {
      const url = config.url ?? '';
      if (url.endsWith('/api/v1/auth/refresh')) {
        refreshes += 1;
        return success(config, tokens);
      }
      if (url.endsWith('/api/v1/auth/me')) {
        meCalls += 1;
        if (!(config as InternalAxiosRequestConfig & { _authRetried?: boolean })._authRetried) {
          return failure(config, 401, { code: 'session_invalid' });
        }
        return success(config, { userId: 'user-1' });
      }
      return success(config, {});
    });

    client.setAccessToken('access-expired');

    const results = await Promise.all([
      client.api.get('/api/v1/auth/me'),
      client.api.get('/api/v1/auth/me'),
    ]);

    expect(results.map((result) => result.data)).toEqual([
      { userId: 'user-1' },
      { userId: 'user-1' },
    ]);
    expect(refreshes).toBe(1);
    expect(meCalls).toBe(4);
    expect(client.getAccessToken()).toBe('access-refreshed');
  });

  it('clears in-memory auth and notifies the app when refresh fails', async () => {
    const client = await loadClient();
    const expired = vi.fn();
    client.api.defaults.adapter = (async (config: InternalAxiosRequestConfig) => {
      const url = config.url ?? '';
      if (url.endsWith('/api/v1/auth/refresh')) {
        return failure(config, 401, { code: 'session_invalid' });
      }
      return failure(config, 401, { code: 'session_invalid' });
    });

    client.setAccessToken('access-expired');
    client.setSessionExpiredHandler(expired);

    await expect(client.api.get('/api/v1/auth/me')).rejects.toBeTruthy();

    expect(expired).toHaveBeenCalledTimes(1);
    expect(client.getAccessToken()).toBeNull();
  });

  it('retries a concurrent rotation and keeps the refreshed token', async () => {
    const client = await loadClient();
    let refreshes = 0;
    const expired = vi.fn();
    client.api.defaults.adapter = (async (config: InternalAxiosRequestConfig) => {
      const url = config.url ?? '';
      if (url.endsWith('/api/v1/auth/refresh')) {
        refreshes += 1;
        if (refreshes === 1) {
          return failure(config, 409, { code: 'refresh_in_progress' });
        }
        return success(config, tokens);
      }
      if (url.endsWith('/api/v1/auth/me')) {
        if (!(config as InternalAxiosRequestConfig & { _authRetried?: boolean })._authRetried) {
          return failure(config, 401, { code: 'session_invalid' });
        }
        return success(config, { userId: 'user-1' });
      }
      return success(config, {});
    });

    client.setAccessToken('access-expired');
    client.setSessionExpiredHandler(expired);

    const response = await client.api.get('/api/v1/auth/me');

    expect(response.data).toEqual({ userId: 'user-1' });
    expect(refreshes).toBe(2);
    expect(expired).not.toHaveBeenCalled();
    expect(client.getAccessToken()).toBe('access-refreshed');
  });

  it('does not expire the session when concurrent rotation keeps losing', async () => {
    const client = await loadClient();
    const expired = vi.fn();
    client.api.defaults.adapter = (async (config: InternalAxiosRequestConfig) => {
      if ((config.url ?? '').endsWith('/api/v1/auth/refresh')) {
        return failure(config, 409, { code: 'refresh_in_progress' });
      }
      return failure(config, 401, { code: 'session_invalid' });
    });

    client.setAccessToken('access-expired');
    client.setSessionExpiredHandler(expired);

    await expect(client.api.get('/api/v1/auth/me')).rejects.toBeTruthy();

    expect(expired).not.toHaveBeenCalled();
    expect(client.getAccessToken()).toBe('access-expired');
  });

  it('ignores a refresh response that arrives after newer authentication state', async () => {
    const client = await loadClient();
    let started!: () => void;
    const startedPromise = new Promise<void>((resolve) => {
      started = resolve;
    });
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    client.api.defaults.adapter = (async (config: InternalAxiosRequestConfig) => {
      if ((config.url ?? '').endsWith('/api/v1/auth/refresh')) {
        started();
        await gate;
        return success(config, tokens);
      }
      return success(config, {});
    });

    client.setAccessToken('older-token');
    const pending = client.refreshTokens();
    await startedPromise;
    client.setAccessToken('newer-token');
    release();
    await pending;

    expect(client.getAccessToken()).toBe('newer-token');
  });

  it('ignores a refresh response that arrives after the session was cleared', async () => {
    const client = await loadClient();
    let started!: () => void;
    const startedPromise = new Promise<void>((resolve) => {
      started = resolve;
    });
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    client.api.defaults.adapter = (async (config: InternalAxiosRequestConfig) => {
      if ((config.url ?? '').endsWith('/api/v1/auth/refresh')) {
        started();
        await gate;
        return success(config, tokens);
      }
      return success(config, {});
    });

    client.setAccessToken('older-token');
    const pending = client.refreshTokens();
    await startedPromise;
    client.clearAccessToken();
    release();
    await pending;

    expect(client.getAccessToken()).toBeNull();
  });

  it('does not attempt a refresh for the login endpoint', async () => {
    const client = await loadClient();
    let refreshes = 0;
    client.api.defaults.adapter = (async (config: InternalAxiosRequestConfig) => {
      if ((config.url ?? '').endsWith('/api/v1/auth/refresh')) {
        refreshes += 1;
      }
      return failure(config, 401, { code: 'invalid_credentials' });
    });

    client.setAccessToken('access-token');

    await expect(
      client.api.post('/api/v1/auth/login', { email: 'a@b.co', password: 'x' }),
    ).rejects.toBeTruthy();
    expect(refreshes).toBe(0);
  });

  it('retries a 403 only when the server explicitly reports a CSRF failure', async () => {
    const client = await loadClient();
    let csrfFetches = 0;
    let attempts = 0;
    const seen: Array<string | null> = [];
    client.api.defaults.adapter = (async (config: InternalAxiosRequestConfig) => {
      if ((config.url ?? '').endsWith('/api/v1/auth/csrf')) {
        csrfFetches += 1;
        return success(config, {
          headerName: 'X-XSRF-TOKEN',
          token: `csrf-${csrfFetches}`,
        });
      }
      attempts += 1;
      seen.push(header(config, 'X-XSRF-TOKEN'));
      if (attempts === 1) {
        return failure(config, 403, {
          code: 'csrf_invalid',
          detail: 'Invalid CSRF token',
        });
      }
      return success(config, { ok: true });
    });

    await client.ensureCsrfToken();
    const response = await client.api.post('/api/v1/auth/mfa/enroll');

    expect(response.data).toEqual({ ok: true });
    expect(attempts).toBe(2);
    expect(csrfFetches).toBe(2);
    expect(seen).toEqual(['csrf-1', 'csrf-2']);
  });

  it('never retries a generic 403 as if it were a CSRF failure', async () => {
    const client = await loadClient();
    let attempts = 0;
    let csrfFetches = 0;
    client.api.defaults.adapter = (async (config: InternalAxiosRequestConfig) => {
      if ((config.url ?? '').endsWith('/api/v1/auth/csrf')) {
        csrfFetches += 1;
        return success(config, { headerName: 'X-XSRF-TOKEN', token: 'csrf-1' });
      }
      attempts += 1;
      return failure(config, 403, {
        title: 'Forbidden',
        status: 403,
        detail: 'You do not have permission to perform this action',
      });
    });

    await client.ensureCsrfToken();

    await expect(
      client.api.post('/api/v1/auth/mfa/enroll'),
    ).rejects.toMatchObject({ response: { status: 403 } });

    expect(attempts).toBe(1);
    expect(csrfFetches).toBe(1);
  });
});

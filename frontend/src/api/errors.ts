import axios from 'axios';
import type { ProblemDetail } from './types';

export interface NormalizedApiError {
  status: number | null;
  code: string | null;
  message: string;
  fieldErrors: Record<string, string>;
  field: string | null;
  retryAfterSeconds: number | null;
  network: boolean;
  timedOut: boolean;
}

const MESSAGES: Record<string, string> = {
  invalid_credentials:
    "Email or password is incorrect. If you've tried several times, the account may be temporarily locked.",
  mfa_invalid_code: "That code wasn't accepted. Check your authenticator app and try again.",
  mfa_challenge_invalid: 'Your verification session has expired. Sign in again to continue.',
  mfa_locked:
    'Too many verification attempts. Multi-factor authentication is temporarily locked; try again later.',
  rate_limited: 'Too many requests. Please wait a moment and try again.',
  rate_limit_unavailable: 'Authentication is temporarily unavailable. Please try again shortly.',
  session_invalid: 'Your session has expired. Sign in again.',
  refresh_in_progress: 'Your session is already being refreshed. Please try again in a moment.',
  revocation_unavailable:
    'Sign-out could not be fully completed because the security service is unavailable. Your browser session was cleared; try again shortly if you are on a shared device.',
  mfa_required: 'Additional verification is required to finish signing in.',
  mfa_enrollment_required: 'Multi-factor authentication enrollment is required for this account.',
  mfa_already_enabled: 'Multi-factor authentication is already enabled for this account.',
  mfa_not_enabled: 'Multi-factor authentication is not enabled for this account.',
  validation_error: 'Check the highlighted fields and try again.',
  invalid_request: 'The request could not be processed. Check the form and try again.',
};

function headerValue(value: unknown): string | null {
  if (Array.isArray(value)) {
    return typeof value[0] === 'string' ? value[0] : null;
  }
  return typeof value === 'string' ? value : null;
}

export function problemOf(error: unknown): ProblemDetail | null {
  if (!axios.isAxiosError(error)) {
    return null;
  }
  const data: unknown = error.response?.data;
  if (data && typeof data === 'object' && !Array.isArray(data)) {
    return data as ProblemDetail;
  }
  return null;
}

export function statusOf(error: unknown): number | null {
  if (axios.isAxiosError(error)) {
    return error.response?.status ?? null;
  }
  return null;
}

export function isNetworkError(error: unknown): boolean {
  return axios.isAxiosError(error) && !error.response;
}

export function isTimeoutError(error: unknown): boolean {
  return axios.isAxiosError(error) && error.code === 'ECONNABORTED';
}

/**
 * A concurrent rotation is reported when another request already rotated the same
 * one-time refresh token. It is transient: the winning request installs a new cookie,
 * so the correct response is to retry rather than treat the session as expired.
 */
export function isRefreshInProgress(error: unknown): boolean {
  return statusOf(error) === 409 && problemOf(error)?.code === 'refresh_in_progress';
}

/**
 * A CSRF retry is only safe when the server explicitly identifies a CSRF failure.
 * A generic 403 is an authorization decision and must never be retried.
 */
export function isCsrfFailure(error: unknown): boolean {
  const problem = problemOf(error);
  if (!problem) {
    return false;
  }
  if (problem.code === 'csrf_invalid' || problem.code === 'csrf_missing') {
    return true;
  }
  return typeof problem.detail === 'string' && /\bcsrf\b/i.test(problem.detail);
}

export function normalizeError(error: unknown): NormalizedApiError {
  if (isTimeoutError(error)) {
    return {
      status: null,
      code: null,
      message: 'The request timed out. Check your connection and try again.',
      fieldErrors: {},
      field: null,
      retryAfterSeconds: null,
      network: false,
      timedOut: true,
    };
  }

  if (isNetworkError(error)) {
    return {
      status: null,
      code: null,
      message:
        'Cannot reach the SecureAuth API. Make sure the backend is running and that this frontend origin is allowed by CORS.',
      fieldErrors: {},
      field: null,
      retryAfterSeconds: null,
      network: true,
      timedOut: false,
    };
  }

  if (!axios.isAxiosError(error)) {
    return {
      status: null,
      code: null,
      message: error instanceof Error ? error.message : 'Something went wrong. Please try again.',
      fieldErrors: {},
      field: null,
      retryAfterSeconds: null,
      network: false,
      timedOut: false,
    };
  }

  const status = error.response?.status ?? null;
  const problem = problemOf(error);
  const code = problem?.code ?? null;
  const retryAfter = headerValue(error.response?.headers?.['retry-after']);
  const parsedRetryAfter = retryAfter === null ? null : Number.parseInt(retryAfter, 10);
  const retryAfterSeconds =
    parsedRetryAfter !== null && Number.isFinite(parsedRetryAfter) && parsedRetryAfter >= 0
      ? parsedRetryAfter
      : null;

  const fieldErrors: Record<string, string> = {};
  if (problem?.errors && typeof problem.errors === 'object') {
    for (const [field, message] of Object.entries(problem.errors)) {
      if (typeof message === 'string' && message.trim()) {
        fieldErrors[field] = message;
      }
    }
  }
  const field = typeof problem?.field === 'string' ? problem.field : null;
  if (field && problem?.detail && !fieldErrors[field]) {
    fieldErrors[field] = problem.detail;
  }

  let message = code ? MESSAGES[code] : undefined;

  if (!message) {
    if (status === 401) {
      message = 'Authentication required. Sign in again.';
    } else if (status === 403) {
      message = "You don't have permission to perform this action.";
    } else if (status === 404) {
      message = 'The requested resource was not found.';
    } else if (status === 409) {
      message = problem?.detail ?? 'The request conflicts with the current account state.';
    } else if (status === 429) {
      message = 'Too many requests. Please wait a moment and try again.';
    } else if (status !== null && status >= 500) {
      message = 'The server could not complete the request. Please try again shortly.';
    } else {
      message = problem?.detail ?? 'Something went wrong. Please try again.';
    }
  }

  if (code === 'rate_limited' && retryAfterSeconds !== null) {
    message = `Too many requests. Try again in ${retryAfterSeconds} second${
      retryAfterSeconds === 1 ? '' : 's'
    }.`;
  }

  return {
    status,
    code,
    message,
    fieldErrors,
    field,
    retryAfterSeconds,
    network: false,
    timedOut: false,
  };
}

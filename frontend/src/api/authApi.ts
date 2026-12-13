import { api } from './client';
import type {
  AuthTokenResponse,
  CurrentUser,
  MfaConfirmation,
  MfaEnrollment,
  MfaReauthInput,
  MfaStatus,
  RegistrationResponse,
} from './types';

export interface RegisterInput {
  email: string;
  password: string;
  displayName?: string;
}

export const authApi = {
  register(input: RegisterInput): Promise<RegistrationResponse> {
    const body = {
      email: input.email,
      password: input.password,
      ...(input.displayName?.trim() ? { displayName: input.displayName.trim() } : {}),
    };
    return api.post<RegistrationResponse>('/api/v1/auth/register', body).then((response) => response.data);
  },

  login(email: string, password: string): Promise<AuthTokenResponse> {
    return api
      .post<AuthTokenResponse>('/api/v1/auth/login', { email, password })
      .then((response) => response.data);
  },

  logout(): Promise<void> {
    return api.post<void>('/api/v1/auth/logout').then(() => undefined);
  },

  me(): Promise<CurrentUser> {
    return api.get<CurrentUser>('/api/v1/auth/me').then((response) => response.data);
  },

  getMfaStatus(): Promise<MfaStatus> {
    return api.get<MfaStatus>('/api/v1/auth/mfa').then((response) => response.data);
  },

  reauthenticateEnrollment(password: string): Promise<void> {
    return api
      .post<void>('/api/v1/auth/mfa/enroll/reauth', { password })
      .then(() => undefined);
  },

  enrollMfa(): Promise<MfaEnrollment> {
    return api.post<MfaEnrollment>('/api/v1/auth/mfa/enroll').then((response) => response.data);
  },

  confirmEnrollment(code: string): Promise<MfaConfirmation> {
    return api
      .post<MfaConfirmation>('/api/v1/auth/mfa/enroll/confirm', { code })
      .then((response) => response.data);
  },

  verifyTotp(code: string): Promise<AuthTokenResponse> {
    return api
      .post<AuthTokenResponse>('/api/v1/auth/mfa/verify', { code })
      .then((response) => response.data);
  },

  verifyRecovery(code: string): Promise<AuthTokenResponse> {
    return api
      .post<AuthTokenResponse>('/api/v1/auth/mfa/recovery', { code })
      .then((response) => response.data);
  },

  disableMfa(input: MfaReauthInput): Promise<void> {
    return api.post<void>('/api/v1/auth/mfa/disable', input).then(() => undefined);
  },

  regenerateRecoveryCodes(input: MfaReauthInput): Promise<string[]> {
    return api
      .post<{ recoveryCodes: string[] }>(
        '/api/v1/auth/mfa/recovery-codes/regenerate',
        input,
      )
      .then((response) => response.data.recoveryCodes);
  },
};

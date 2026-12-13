export interface AuthTokenResponse {
  accessToken: string;
  tokenType: string;
  expiresIn: number;
  mfaAuthenticated: boolean;
}

export interface CurrentUser {
  userId: string;
  sessionId: string;
  roles: string[];
  mfaAuthenticated: boolean;
  expiresAt: string;
}

export interface RegistrationResponse {
  message: string;
}

export interface CsrfToken {
  headerName: string;
  token: string;
}

export interface ProblemDetail {
  type?: string;
  title?: string;
  status?: number;
  detail?: string;
  instance?: string;
  code?: string;
  methods?: string[];
  expiresAt?: string;
  errors?: Record<string, string>;
  field?: string;
}

export type MfaChallengePurpose = 'login' | 'enroll';

export interface MfaChallengeInfo {
  purpose: MfaChallengePurpose;
  methods: string[];
  expiresAt: string;
  /** Validated relative path to return to after the challenge; never sent to the API. */
  returnTo?: string;
}

export interface MfaEnrollment {
  secret: string;
  otpauthUri: string;
  qrCodePngBase64: string;
  expiresAt: string;
  issuer: string;
  digits: number;
  periodSeconds: number;
}

export interface MfaStatus {
  enabled: boolean;
  pendingEnrollment: boolean;
  pendingExpiresAt?: string;
  confirmedAt?: string;
  lastUsedAt?: string;
  remainingRecoveryCodes: number;
  locked: boolean;
  lockedUntil?: string;
}

export interface MfaConfirmation {
  recoveryCodes: string[];
  tokens: AuthTokenResponse;
}

export interface MfaRecoveryCodes {
  recoveryCodes: string[];
}

export type MfaFactor = 'totp' | 'recovery';

export interface MfaReauthInput {
  password: string;
  code: string;
  factor: MfaFactor;
}

import { createContext } from 'react';
import type {
  CurrentUser,
  MfaChallengeInfo,
  MfaEnrollment,
  MfaReauthInput,
} from '../api/types';

export type AnonymousReason =
  | 'initial'
  | 'expired'
  | 'logout'
  | 'logout_incomplete'
  | 'mfa_disabled';

export type LogoutResult =
  | { revoked: true }
  | { revoked: false; reason: 'revocation_unavailable' };

export type AuthState =
  | { status: 'loading' }
  | { status: 'anonymous'; reason: AnonymousReason }
  | { status: 'mfa_challenge'; challenge: MfaChallengeInfo }
  | { status: 'authenticated'; user: CurrentUser };

export type LoginResult =
  | { kind: 'authenticated' }
  | { kind: 'mfa_challenge'; purpose: 'login' | 'enroll' };

export interface RegisterAccountInput {
  email: string;
  password: string;
  displayName?: string;
}

export interface LoginOptions {
  /** Same-origin path to resume after a successful authentication. */
  returnTo?: string;
}

export interface AuthContextValue {
  state: AuthState;
  login(email: string, password: string, options?: LoginOptions): Promise<LoginResult>;
  registerAccount(input: RegisterAccountInput): Promise<string>;
  verifyMfa(code: string): Promise<void>;
  verifyRecoveryCode(code: string): Promise<void>;
  /** Password is required when starting from an authenticated session; challenge-mode enrollment supplies it via login. */
  startEnrollment(password?: string): Promise<MfaEnrollment>;
  confirmEnrollment(code: string): Promise<string[]>;
  disableMfa(input: MfaReauthInput): Promise<void>;
  regenerateRecoveryCodes(input: MfaReauthInput): Promise<string[]>;
  logout(): Promise<LogoutResult>;
  cancelChallenge(): Promise<void>;
  refreshUser(): Promise<void>;
  dismissNotice(): void;
}

export const AuthContext = createContext<AuthContextValue | null>(null);

import { useState, type FormEvent } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { normalizeError } from '../api/errors';
import { useAuth } from '../auth/useAuth';
import { Alert } from '../components/Alert';
import { Button } from '../components/Button';
import { Card, CardBody, CardHeader } from '../components/Card';
import { FullPageLoader } from '../components/FullPageLoader';
import { TextField } from '../components/TextField';
import { formatRemaining } from '../lib/format';
import { useCountdown } from '../lib/useCountdown';
import { useDocumentTitle } from '../lib/useDocumentTitle';
import {
  safeReturnTo,
  validateRecoveryCode,
  validateTotpCode,
} from '../lib/validation';

type CodeMode = 'totp' | 'recovery';

export function MfaChallengePage() {
  useDocumentTitle('Two-factor verification');

  const { state, verifyMfa, verifyRecoveryCode, cancelChallenge } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const challenge = state.status === 'mfa_challenge' ? state.challenge : null;
  const countdown = useCountdown(challenge?.expiresAt);
  const supportsRecovery = challenge?.methods.includes('recovery') ?? true;

  const [mode, setMode] = useState<CodeMode>('totp');
  const [code, setCode] = useState('');
  const [fieldError, setFieldError] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [expired, setExpired] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [restarting, setRestarting] = useState(false);

  if (state.status === 'loading') {
    return <FullPageLoader label="Checking your verification session…" />;
  }
  if (state.status === 'authenticated') {
    return <Navigate to="/" replace />;
  }
  if (state.status === 'anonymous') {
    return <Navigate to="/login" replace />;
  }
  if (!challenge) {
    return <Navigate to="/login" replace />;
  }
  if (challenge.purpose === 'enroll') {
    return <Navigate to="/mfa/enroll" replace />;
  }

  const returnTo = safeReturnTo(
    challenge.returnTo ?? (location.state as { from?: unknown } | null)?.from,
  );
  const isExpired = expired || countdown.expired;

  function switchMode(next: CodeMode) {
    setMode(next);
    setCode('');
    setFieldError(null);
    setFormError(null);
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (isExpired) {
      return;
    }
    setFormError(null);

    const validationError =
      mode === 'totp' ? validateTotpCode(code) : validateRecoveryCode(code);
    setFieldError(validationError);
    if (validationError) {
      return;
    }

    setSubmitting(true);
    try {
      if (mode === 'totp') {
        await verifyMfa(code);
      } else {
        await verifyRecoveryCode(code);
      }
      navigate(returnTo, { replace: true });
    } catch (error) {
      const normalized = normalizeError(error);
      if (normalized.code === 'mfa_challenge_invalid') {
        setExpired(true);
      }
      if (normalized.code === 'mfa_invalid_code') {
        setFieldError(normalized.message);
      } else {
        setFormError(normalized.message);
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function handleRestart() {
    setRestarting(true);
    try {
      await cancelChallenge();
    } finally {
      setRestarting(false);
      navigate('/login', { replace: true });
    }
  }

  return (
    <div className="space-y-5">
      <div>
        <p className="text-xs font-semibold uppercase tracking-[0.18em] text-brand-700">
          Second factor
        </p>
        <h1 className="mt-2 text-2xl font-bold tracking-tight text-slate-900 sm:text-3xl">
          Verify it&apos;s you
        </h1>
        <p className="mt-2 text-sm leading-relaxed text-slate-600">
          Enter a code from your authenticator app, or use one of your saved recovery codes.
        </p>
      </div>

      <Card>
        <CardHeader
          title="Multi-factor authentication"
          description={
            isExpired
              ? 'This verification session has expired.'
              : `Challenge expires in ${formatRemaining(countdown.remainingMs)}.`
          }
          action={
            !isExpired ? (
              <span className="rounded-full border border-amber-200 bg-amber-50 px-2.5 py-0.5 text-xs font-semibold text-amber-800">
                {formatRemaining(countdown.remainingMs)}
              </span>
            ) : undefined
          }
        />
        <CardBody className="space-y-4">
          {isExpired && (
            <Alert variant="warning" title="Challenge expired">
              For your security, a new challenge is required. Start over to sign in again.
            </Alert>
          )}

          {formError && (
            <Alert variant="error" title="Verification failed">
              {formError}
            </Alert>
          )}

          {!isExpired && supportsRecovery && (
            <div
              role="group"
              aria-label="Verification method"
              className="grid grid-cols-2 gap-1 rounded-xl bg-slate-100 p-1"
            >
              <button
                type="button"
                aria-pressed={mode === 'totp'}
                onClick={() => switchMode('totp')}
                className={`rounded-lg px-3 py-2 text-sm font-semibold transition ${
                  mode === 'totp'
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Authenticator code
              </button>
              <button
                type="button"
                aria-pressed={mode === 'recovery'}
                onClick={() => switchMode('recovery')}
                className={`rounded-lg px-3 py-2 text-sm font-semibold transition ${
                  mode === 'recovery'
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Recovery code
              </button>
            </div>
          )}

          <form onSubmit={handleSubmit} noValidate className="space-y-4">
            {mode === 'totp' ? (
              <TextField
                label="6-digit code"
                name="code"
                inputMode="numeric"
                autoComplete="one-time-code"
                pattern="[0-9]*"
                maxLength={6}
                placeholder="123456"
                value={code}
                onChange={(event) =>
                  setCode(event.target.value.replace(/\D/g, '').slice(0, 6))
                }
                error={fieldError}
                hint="Open your authenticator app and enter the current code."
                disabled={isExpired || submitting}
                autoFocus
                required
              />
            ) : (
              <TextField
                label="Recovery code"
                name="code"
                autoComplete="off"
                autoCapitalize="characters"
                spellCheck={false}
                maxLength={64}
                placeholder="Enter one saved recovery code"
                value={code}
                onChange={(event) => setCode(event.target.value)}
                error={fieldError}
                hint="Each recovery code can be used once."
                disabled={isExpired || submitting}
                autoFocus
                required
              />
            )}

            <Button
              type="submit"
              size="lg"
              className="w-full"
              loading={submitting}
              loadingLabel="Verifying…"
              disabled={isExpired}
            >
              Verify and continue
            </Button>
          </form>
        </CardBody>
      </Card>

      <Button
        variant="ghost"
        className="w-full"
        onClick={handleRestart}
        loading={restarting}
        loadingLabel="Returning to sign in…"
      >
        Sign in with a different account
      </Button>
    </div>
  );
}

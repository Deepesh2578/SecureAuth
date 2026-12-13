import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom';
import { normalizeError, type NormalizedApiError } from '../api/errors';
import type { MfaEnrollment } from '../api/types';
import { useAuth } from '../auth/useAuth';
import { Alert } from '../components/Alert';
import { Button } from '../components/Button';
import { Card, CardBody, CardFooter, CardHeader } from '../components/Card';
import { FullPageLoader } from '../components/FullPageLoader';
import { PasswordField } from '../components/PasswordField';
import { RecoveryCodes } from '../components/RecoveryCodes';
import { TextField } from '../components/TextField';
import { copyText } from '../lib/clipboard';
import { formatRemaining } from '../lib/format';
import { useCountdown } from '../lib/useCountdown';
import { useDocumentTitle } from '../lib/useDocumentTitle';
import { safeReturnTo, validateLoginPassword, validateTotpCode } from '../lib/validation';

export function MfaEnrollPage() {
  useDocumentTitle('Set up authenticator');

  const { state, startEnrollment, confirmEnrollment, cancelChallenge } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const mode =
    state.status === 'mfa_challenge' && state.challenge.purpose === 'enroll'
      ? 'challenge'
      : state.status === 'authenticated'
        ? 'authenticated'
        : 'other';

  const locationReturnTo = safeReturnTo(
    (location.state as { from?: unknown } | null)?.from,
  );
  const returnTo =
    state.status === 'mfa_challenge' && state.challenge.returnTo
      ? safeReturnTo(state.challenge.returnTo)
      : locationReturnTo;

  const [enrollment, setEnrollment] = useState<MfaEnrollment | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<NormalizedApiError | null>(null);
  const [password, setPassword] = useState('');
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [code, setCode] = useState('');
  const [codeError, setCodeError] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [expiredOverride, setExpiredOverride] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [completionReturnTo, setCompletionReturnTo] = useState('/');
  const [copiedSecret, setCopiedSecret] = useState(false);
  const [restarting, setRestarting] = useState(false);

  const startedRef = useRef(false);
  const countdown = useCountdown(enrollment?.expiresAt);
  const isExpired = expiredOverride || (enrollment !== null && countdown.expired);

  const start = useCallback(async (password?: string) => {
    setLoading(true);
    setLoadError(null);
    setFormError(null);
    setCodeError(null);
    setPasswordError(null);
    setExpiredOverride(false);
    setCopiedSecret(false);
    setEnrollment(null);
    try {
      const next = await startEnrollment(password);
      setEnrollment(next);
      setCode('');
      setPassword('');
    } catch (error) {
      setLoadError(normalizeError(error));
    } finally {
      setLoading(false);
    }
  }, [startEnrollment]);

  useEffect(() => {
    if (mode === 'challenge' && !startedRef.current) {
      startedRef.current = true;
      void start();
    }
  }, [mode, start]);

  async function handleStartEnrollment(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError(null);
    const validationError = validateLoginPassword(password);
    setPasswordError(validationError);
    if (validationError) {
      return;
    }
    await start(password);
  }

  async function handleConfirm(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (isExpired) {
      return;
    }
    setFormError(null);
    const validationError = validateTotpCode(code);
    setCodeError(validationError);
    if (validationError) {
      return;
    }

    setSubmitting(true);
    try {
      const codes = await confirmEnrollment(code);
      setCompletionReturnTo(returnTo);
      setRecoveryCodes(codes);
    } catch (error) {
      const normalized = normalizeError(error);
      if (normalized.code === 'mfa_invalid_code') {
        setCodeError(normalized.message);
      } else if (normalized.code === 'mfa_challenge_invalid') {
        setExpiredOverride(true);
        setFormError(normalized.message);
      } else {
        setFormError(normalized.message);
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function handleCopySecret() {
    if (!enrollment) {
      return;
    }
    const success = await copyText(enrollment.secret);
    setCopiedSecret(success);
  }

  async function handleRestartChallenge() {
    setRestarting(true);
    try {
      await cancelChallenge();
    } finally {
      setRestarting(false);
      navigate('/login', { replace: true });
    }
  }

  /**
   * Restarting from an authenticated session must go through the password step-up
   * again, because a fresh ENROLL challenge is required to replace the pending secret.
   */
  function handleRestartEnrollment() {
    if (mode === 'authenticated') {
      setEnrollment(null);
      setLoadError(null);
      setFormError(null);
      setCodeError(null);
      setPasswordError(null);
      setExpiredOverride(false);
      setPassword('');
      return;
    }
    void start();
  }

  if (state.status === 'loading') {
    return <FullPageLoader label="Preparing your enrollment…" />;
  }
  if (mode === 'other') {
    if (state.status === 'mfa_challenge') {
      return <Navigate to="/mfa" replace />;
    }
    return <Navigate to="/login" replace />;
  }

  if (recoveryCodes) {
    return (
      <div className="space-y-5">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.18em] text-emerald-700">
            Enrollment complete
          </p>
          <h1 className="mt-2 text-2xl font-bold tracking-tight text-slate-900 sm:text-3xl">
            Authenticator enabled
          </h1>
          <p className="mt-2 text-sm leading-relaxed text-slate-600">
            Your account now requires a one-time code at sign-in. Store the recovery codes
            below before continuing.
          </p>
        </div>
        <RecoveryCodes
          codes={recoveryCodes}
          onDone={() => navigate(completionReturnTo, { replace: true })}
          doneLabel="Continue to dashboard"
        />
      </div>
    );
  }

  const alreadyEnabled = loadError?.code === 'mfa_already_enabled';
  const challengeInvalid = loadError?.code === 'mfa_challenge_invalid';

  return (
    <div className="space-y-5">
      <div>
        <p className="text-xs font-semibold uppercase tracking-[0.18em] text-brand-700">
          Multi-factor authentication
        </p>
        <h1 className="mt-2 text-2xl font-bold tracking-tight text-slate-900 sm:text-3xl">
          Set up your authenticator
        </h1>
        <p className="mt-2 text-sm leading-relaxed text-slate-600">
          Scan the QR code with an authenticator app, then enter the current six-digit code
          to finish. Confirming creates a new session and revokes older sessions.
        </p>
      </div>

      {loadError && (
        <Alert
          variant={alreadyEnabled ? 'info' : 'error'}
          title={alreadyEnabled ? 'Already enabled' : 'Enrollment could not start'}
        >
          {loadError.message}
          {alreadyEnabled && (
            <div className="pt-2">
              <Link
                to="/security"
                className="font-semibold text-brand-700 underline-offset-4 hover:underline"
              >
                View security settings
              </Link>
            </div>
          )}
          {challengeInvalid && mode === 'challenge' && (
            <div className="pt-3">
              <Button variant="secondary" size="sm" onClick={handleRestartChallenge} loading={restarting}>
                Return to sign in
              </Button>
            </div>
          )}
        </Alert>
      )}

      {mode === 'authenticated' && !enrollment && !loading && !alreadyEnabled && (
        <Card>
          <CardHeader
            title="Confirm your password"
            description="Re-enter your password to start authenticator setup. This step-up prevents a stolen session from changing your second factor."
          />
          <CardBody>
            <form onSubmit={handleStartEnrollment} noValidate className="space-y-4">
              <PasswordField
                label="Password"
                name="password"
                autoComplete="current-password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                error={passwordError}
                required
              />
              <Button type="submit" loading={loading} loadingLabel="Starting…">
                Start enrollment
              </Button>
            </form>
          </CardBody>
        </Card>
      )}

      {loading && (
        <Card>
          <CardBody>
            <div className="flex items-center gap-3 text-sm text-slate-600">
              <span className="size-4 animate-spin rounded-full border-2 border-slate-300 border-t-brand-600" />
              Generating a secure secret…
            </div>
          </CardBody>
        </Card>
      )}

      {enrollment && (
        <Card>
          <CardHeader
            title="Scan and verify"
            description={`Enrollment expires in ${formatRemaining(countdown.remainingMs)}.`}
            action={
              !isExpired ? (
                <span className="rounded-full border border-amber-200 bg-amber-50 px-2.5 py-0.5 text-xs font-semibold text-amber-800">
                  {formatRemaining(countdown.remainingMs)}
                </span>
              ) : undefined
            }
          />
          <CardBody className="space-y-5">
            {isExpired && (
              <Alert variant="warning" title="Enrollment expired">
                The pending secret has expired. Start enrollment again to generate a new QR
                code.
              </Alert>
            )}

            <div className="grid gap-6 sm:grid-cols-[minmax(0,12rem)_minmax(0,1fr)] sm:items-start">
              <div className="mx-auto w-full max-w-48 rounded-2xl border border-slate-200 bg-white p-3 shadow-sm">
                <img
                  src={`data:image/png;base64,${enrollment.qrCodePngBase64}`}
                  alt="QR code for SecureAuth authenticator enrollment"
                  className="h-auto w-full"
                  width={192}
                  height={192}
                />
              </div>

              <div className="space-y-4">
                <div>
                  <p className="text-sm font-semibold text-slate-800">Can&apos;t scan the code?</p>
                  <p className="mt-1 text-sm text-slate-600">
                    Enter this key manually in your authenticator app.
                  </p>
                  <div className="mt-2 flex flex-wrap items-center gap-2">
                    <code className="break-all rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm text-slate-900">
                      {enrollment.secret}
                    </code>
                    <Button variant="secondary" size="sm" onClick={handleCopySecret}>
                      {copiedSecret ? 'Copied' : 'Copy key'}
                    </Button>
                  </div>
                </div>

                <dl className="grid grid-cols-2 gap-3 text-sm">
                  <div>
                    <dt className="text-xs font-medium uppercase tracking-wide text-slate-500">
                      Issuer
                    </dt>
                    <dd className="mt-0.5 font-medium text-slate-800">{enrollment.issuer}</dd>
                  </div>
                  <div>
                    <dt className="text-xs font-medium uppercase tracking-wide text-slate-500">
                      Code format
                    </dt>
                    <dd className="mt-0.5 font-medium text-slate-800">
                      {enrollment.digits} digits · {enrollment.periodSeconds}s
                    </dd>
                  </div>
                </dl>
              </div>
            </div>

            {formError && (
              <Alert variant="error" title="Could not confirm enrollment">
                {formError}
              </Alert>
            )}

            <form onSubmit={handleConfirm} noValidate className="space-y-4">
              <TextField
                label="Verification code"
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
                error={codeError}
                hint="Enter the current code shown in your authenticator app."
                disabled={isExpired || submitting}
                autoFocus
                required
              />

              <div className="flex flex-wrap gap-3">
                <Button
                  type="submit"
                  loading={submitting}
                  loadingLabel="Confirming…"
                  disabled={isExpired}
                >
                  Confirm enrollment
                </Button>
                <Button
                  type="button"
                  variant="secondary"
                  onClick={handleRestartEnrollment}
                  loading={loading}
                  loadingLabel="Restarting…"
                >
                  {isExpired ? 'Start again' : 'Generate a new code'}
                </Button>
              </div>
            </form>
          </CardBody>
          {mode === 'authenticated' && (
            <CardFooter>
              <Link
                to="/security"
                className="text-sm font-semibold text-brand-700 underline-offset-4 hover:underline"
              >
                Back to security settings
              </Link>
            </CardFooter>
          )}
        </Card>
      )}

      {mode === 'challenge' && (
        <Button
          variant="ghost"
          className="w-full"
          onClick={handleRestartChallenge}
          loading={restarting}
          loadingLabel="Returning to sign in…"
        >
          Sign in with a different account
        </Button>
      )}
    </div>
  );
}

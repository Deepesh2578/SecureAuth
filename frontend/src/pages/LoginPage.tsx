import { useEffect, useState, type FormEvent } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { normalizeError } from '../api/errors';
import { useAuth } from '../auth/useAuth';
import type { AnonymousReason } from '../auth/context';
import { Alert } from '../components/Alert';
import { Button } from '../components/Button';
import { PasswordField } from '../components/PasswordField';
import { TextField } from '../components/TextField';
import { safeReturnTo, validateEmail, validateLoginPassword } from '../lib/validation';
import { useDocumentTitle } from '../lib/useDocumentTitle';

function noticeForReason(reason: AnonymousReason): {
  variant: 'info' | 'warning';
  title: string;
  message: string;
} | null {
  switch (reason) {
    case 'expired':
      return {
        variant: 'warning',
        title: 'Session expired',
        message: 'Your session is no longer valid. Sign in again to continue.',
      };
    case 'logout':
      return {
        variant: 'info',
        title: 'Signed out',
        message: 'You have been signed out of this browser.',
      };
    case 'logout_incomplete':
      return {
        variant: 'warning',
        title: 'Signed out locally',
        message:
          'Your browser session was cleared, but the server could not confirm that the access token was revoked. The token expires automatically; avoid shared devices until it does.',
      };
    case 'mfa_disabled':
      return {
        variant: 'warning',
        title: 'MFA disabled',
        message:
          'Multi-factor authentication was removed and all sessions were revoked. Sign in again.',
      };
    default:
      return null;
  }
}

export function LoginPage() {
  useDocumentTitle('Sign in');

  const { state, login, dismissNotice } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const returnTo = safeReturnTo((location.state as { from?: unknown } | null)?.from);

  const [notice, setNotice] = useState(() =>
    state.status === 'anonymous' ? noticeForReason(state.reason) : null,
  );
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (state.status === 'anonymous' && state.reason !== 'initial') {
      setNotice(noticeForReason(state.reason));
      dismissNotice();
    }
  }, [state, dismissNotice]);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError(null);

    const nextErrors: Record<string, string> = {};
    const emailError = validateEmail(email);
    const passwordError = validateLoginPassword(password);
    if (emailError) {
      nextErrors.email = emailError;
    }
    if (passwordError) {
      nextErrors.password = passwordError;
    }
    setErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) {
      return;
    }

    setSubmitting(true);
    try {
      const result = await login(email, password, { returnTo });
      if (result.kind === 'mfa_challenge') {
        navigate(result.purpose === 'enroll' ? '/mfa/enroll' : '/mfa', {
          replace: true,
          state: { from: returnTo },
        });
      } else {
        navigate(returnTo, { replace: true });
      }
    } catch (error) {
      const normalized = normalizeError(error);
      setFormError(normalized.message);
      setErrors(normalized.fieldErrors);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="text-center sm:text-left">
        <p className="text-xs font-semibold uppercase tracking-[0.18em] text-brand-700">
          Welcome back
        </p>
        <h1 className="mt-2 text-2xl font-bold tracking-tight text-slate-900 sm:text-3xl">
          Sign in to SecureAuth
        </h1>
        <p className="mt-2 text-sm leading-relaxed text-slate-600">
          Access is protected by short-lived tokens, an HttpOnly refresh cookie, and optional
          authenticator-based MFA.
        </p>
      </div>

      {notice && (
        <Alert variant={notice.variant} title={notice.title}>
          {notice.message}
        </Alert>
      )}

      {formError && (
        <Alert variant="error" title="Sign-in failed">
          {formError}
        </Alert>
      )}

      <form onSubmit={handleSubmit} noValidate className="space-y-4">
        <TextField
          label="Email"
          type="email"
          name="email"
          autoComplete="username"
          inputMode="email"
          placeholder="you@example.com"
          value={email}
          onChange={(event) => setEmail(event.target.value)}
          error={errors.email}
          required
        />
        <PasswordField
          label="Password"
          name="password"
          autoComplete="current-password"
          value={password}
          onChange={(event) => setPassword(event.target.value)}
          error={errors.password}
          required
        />

        <Button type="submit" size="lg" className="w-full" loading={submitting} loadingLabel="Signing in…">
          Sign in
        </Button>
      </form>

      <p className="text-center text-sm text-slate-600">
        New to SecureAuth?{' '}
        <Link
          to="/register"
          className="font-semibold text-brand-700 underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500"
        >
          Create an account
        </Link>
      </p>

      <p className="text-center text-xs leading-relaxed text-slate-500">
        Email verification and self-service password reset are not part of this build.
      </p>
    </div>
  );
}

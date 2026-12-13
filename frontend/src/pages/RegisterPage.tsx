import { useState, type FormEvent, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { normalizeError } from '../api/errors';
import { useAuth } from '../auth/useAuth';
import { Alert } from '../components/Alert';
import { Button } from '../components/Button';
import { PasswordField } from '../components/PasswordField';
import { TextField } from '../components/TextField';
import { useDocumentTitle } from '../lib/useDocumentTitle';
import {
  PASSWORD_MAX_LENGTH,
  PASSWORD_MIN_LENGTH,
  validateDisplayName,
  validateEmail,
  validateNewPassword,
} from '../lib/validation';

function PolicyItem({ met, children }: { met: boolean; children: ReactNode }) {
  return (
    <li className={`flex items-start gap-2 ${met ? 'text-emerald-700' : 'text-slate-500'}`}>
      <svg
        aria-hidden="true"
        viewBox="0 0 24 24"
        className="mt-0.5 size-4 shrink-0"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      >
        {met ? <path d="m5 12.5 4 4 10-10" /> : <circle cx="12" cy="12" r="8" />}
      </svg>
      <span>{children}</span>
    </li>
  );
}

export function RegisterPage() {
  useDocumentTitle('Create account');

  const { registerAccount } = useAuth();
  const [email, setEmail] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  const passwordPolicyError = validateNewPassword(password, email);
  const passwordLongEnough = Array.from(password).length >= PASSWORD_MIN_LENGTH;
  const passwordShortEnough = Array.from(password).length <= PASSWORD_MAX_LENGTH;
  const passwordHasLetter = /\p{L}/u.test(password);
  const passwordHasDigit = /\p{N}/u.test(password);
  const passwordsMatch = password.length > 0 && password === confirmPassword;

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError(null);

    const nextErrors: Record<string, string> = {};
    const emailError = validateEmail(email);
    if (emailError) {
      nextErrors.email = emailError;
    }

    const displayNameError = validateDisplayName(displayName);
    if (displayNameError) {
      nextErrors.displayName = displayNameError;
    }

    if (passwordPolicyError) {
      nextErrors.password = passwordPolicyError;
    }
    if (!confirmPassword) {
      nextErrors.confirmPassword = 'Confirm your password.';
    } else if (password !== confirmPassword) {
      nextErrors.confirmPassword = 'Passwords do not match.';
    }

    setErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) {
      return;
    }

    setSubmitting(true);
    try {
      const message = await registerAccount({
        email,
        password,
        displayName: displayName.trim() || undefined,
      });
      setSuccessMessage(message);
    } catch (error) {
      const normalized = normalizeError(error);
      setFormError(normalized.message);
      setErrors(normalized.fieldErrors);
    } finally {
      setSubmitting(false);
    }
  }

  if (successMessage) {
    return (
      <div className="space-y-5">
        <Alert variant="success" title="Registration accepted">
          {successMessage}
        </Alert>
        <p className="text-sm leading-relaxed text-slate-600">
          For privacy, the same response is returned whether or not the address can be
          registered. You can now sign in.
        </p>
        <Link
          to="/login"
          className="inline-flex min-h-11 w-full items-center justify-center rounded-xl bg-brand-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-brand-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 focus-visible:ring-offset-2 sm:w-auto"
        >
          Continue to sign in
        </Link>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-semibold uppercase tracking-[0.18em] text-brand-700">
          Get started
        </p>
        <h1 className="mt-2 text-2xl font-bold tracking-tight text-slate-900 sm:text-3xl">
          Create your account
        </h1>
        <p className="mt-2 text-sm leading-relaxed text-slate-600">
          Choose a strong password. You can add an authenticator app after your first sign-in.
        </p>
      </div>

      {formError && (
        <Alert variant="error" title="Registration failed">
          {formError}
        </Alert>
      )}

      <form onSubmit={handleSubmit} noValidate className="space-y-4">
        <TextField
          label="Email"
          type="email"
          name="email"
          autoComplete="email"
          inputMode="email"
          placeholder="you@example.com"
          value={email}
          onChange={(event) => setEmail(event.target.value)}
          error={errors.email}
          required
        />
        <TextField
          label="Display name (optional)"
          name="displayName"
          autoComplete="name"
          placeholder="How should we address you?"
          value={displayName}
          onChange={(event) => setDisplayName(event.target.value)}
          error={errors.displayName}
          hint="Up to 100 characters."
        />
        <PasswordField
          label="Password"
          name="password"
          autoComplete="new-password"
          value={password}
          onChange={(event) => setPassword(event.target.value)}
          error={errors.password}
          hint={`${PASSWORD_MIN_LENGTH}–${PASSWORD_MAX_LENGTH} characters with at least one letter and one digit.`}
          required
        />

        <div className="rounded-xl border border-slate-200 bg-slate-50 px-4 py-3">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">
            Password checklist
          </p>
          <ul className="mt-2 grid gap-1.5 text-xs sm:grid-cols-2">
            <PolicyItem met={passwordLongEnough}>
              At least {PASSWORD_MIN_LENGTH} characters
            </PolicyItem>
            <PolicyItem met={passwordShortEnough}>
              At most {PASSWORD_MAX_LENGTH} characters
            </PolicyItem>
            <PolicyItem met={passwordHasLetter}>Includes a letter</PolicyItem>
            <PolicyItem met={passwordHasDigit}>Includes a digit</PolicyItem>
            <PolicyItem met={passwordsMatch}>Passwords match</PolicyItem>
          </ul>
        </div>

        <PasswordField
          label="Confirm password"
          name="confirmPassword"
          autoComplete="new-password"
          value={confirmPassword}
          onChange={(event) => setConfirmPassword(event.target.value)}
          error={errors.confirmPassword}
          required
        />

        <Button type="submit" size="lg" className="w-full" loading={submitting} loadingLabel="Creating account…">
          Create account
        </Button>
      </form>

      <p className="text-center text-sm text-slate-600">
        Already have an account?{' '}
        <Link
          to="/login"
          className="font-semibold text-brand-700 underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500"
        >
          Sign in
        </Link>
      </p>
    </div>
  );
}

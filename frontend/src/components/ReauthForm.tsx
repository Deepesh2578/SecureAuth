import { useState, type FormEvent } from 'react';
import type { MfaFactor, MfaReauthInput } from '../api/types';
import { normalizeError } from '../api/errors';
import { Alert } from './Alert';
import { Button, type ButtonVariant } from './Button';
import { PasswordField } from './PasswordField';
import { TextField } from './TextField';
import {
  validateRecoveryCode,
  validateTotpCode,
} from '../lib/validation';

interface ReauthFormProps {
  title: string;
  description: string;
  submitLabel: string;
  variant?: ButtonVariant;
  requireConfirmation?: boolean;
  confirmationLabel?: string;
  onSubmit(input: MfaReauthInput): Promise<void>;
  onSuccess?: () => void;
}

export function ReauthForm({
  title,
  description,
  submitLabel,
  variant = 'primary',
  requireConfirmation = false,
  confirmationLabel = 'I understand this action affects my account security.',
  onSubmit,
  onSuccess,
}: ReauthFormProps) {
  const [password, setPassword] = useState('');
  const [factor, setFactor] = useState<MfaFactor>('totp');
  const [code, setCode] = useState('');
  const [confirmed, setConfirmed] = useState(!requireConfirmation);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError(null);

    const nextErrors: Record<string, string> = {};
    if (!password) {
      nextErrors.password = 'Password is required.';
    }
    const codeError = factor === 'totp' ? validateTotpCode(code) : validateRecoveryCode(code);
    if (codeError) {
      nextErrors.code = codeError;
    }
    if (!confirmed) {
      nextErrors.confirm = 'Confirm that you want to continue.';
    }
    setErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) {
      return;
    }

    setSubmitting(true);
    try {
      await onSubmit({ password, code: code.trim(), factor });
      setPassword('');
      setCode('');
      setConfirmed(!requireConfirmation);
      onSuccess?.();
    } catch (error) {
      const normalized = normalizeError(error);
      if (normalized.code === 'mfa_invalid_code' || normalized.field === 'code') {
        setErrors({ code: normalized.message });
      } else if (normalized.code === 'invalid_credentials') {
        setErrors({ password: normalized.message });
      } else {
        setFormError(normalized.message);
        if (Object.keys(normalized.fieldErrors).length > 0) {
          setErrors(normalized.fieldErrors);
        }
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="space-y-4">
      <div>
        <h3 className="text-base font-semibold text-slate-900">{title}</h3>
        <p className="mt-1 text-sm leading-relaxed text-slate-600">{description}</p>
      </div>

      {formError && (
        <Alert variant="error" title="Re-authentication failed">
          {formError}
        </Alert>
      )}

      <form onSubmit={handleSubmit} noValidate aria-label={title} className="space-y-4">
        <PasswordField
          label="Current password"
          name="password"
          autoComplete="current-password"
          value={password}
          onChange={(event) => setPassword(event.target.value)}
          error={errors.password}
          required
        />

        <div className="space-y-1.5">
          <span className="block text-sm font-medium text-slate-800">Second factor</span>
          <div
            role="group"
            aria-label="Second factor"
            className="grid grid-cols-2 gap-1 rounded-xl bg-slate-100 p-1"
          >
            <button
              type="button"
              aria-pressed={factor === 'totp'}
              onClick={() => {
                setFactor('totp');
                setCode('');
                setErrors({});
              }}
              className={`rounded-lg px-3 py-2 text-sm font-semibold transition ${
                factor === 'totp'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Authenticator code
            </button>
            <button
              type="button"
              aria-pressed={factor === 'recovery'}
              onClick={() => {
                setFactor('recovery');
                setCode('');
                setErrors({});
              }}
              className={`rounded-lg px-3 py-2 text-sm font-semibold transition ${
                factor === 'recovery'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Recovery code
            </button>
          </div>
        </div>

        {factor === 'totp' ? (
          <TextField
            label="Authenticator code"
            name="code"
            inputMode="numeric"
            autoComplete="one-time-code"
            pattern="[0-9]*"
            maxLength={6}
            placeholder="123456"
            value={code}
            onChange={(event) => setCode(event.target.value.replace(/\D/g, '').slice(0, 6))}
            error={errors.code}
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
            error={errors.code}
            required
          />
        )}

        {requireConfirmation && (
          <div className="space-y-1.5">
            <label className="flex items-start gap-3 rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-3 text-sm text-rose-900">
              <input
                type="checkbox"
                checked={confirmed}
                onChange={(event) => setConfirmed(event.target.checked)}
                className="mt-0.5 size-4 rounded border-rose-300 text-rose-600 focus:ring-rose-500"
              />
              <span>{confirmationLabel}</span>
            </label>
            {errors.confirm && (
              <p role="alert" className="text-xs font-medium text-rose-700">
                {errors.confirm}
              </p>
            )}
          </div>
        )}

        <Button type="submit" variant={variant} loading={submitting} loadingLabel="Verifying…">
          {submitLabel}
        </Button>
      </form>
    </div>
  );
}

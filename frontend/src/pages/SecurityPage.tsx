import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { authApi } from '../api/authApi';
import { normalizeError } from '../api/errors';
import type { MfaReauthInput, MfaStatus } from '../api/types';
import { useAuth } from '../auth/useAuth';
import { Alert } from '../components/Alert';
import { Badge } from '../components/Badge';
import { Button } from '../components/Button';
import { Card, CardBody, CardHeader } from '../components/Card';
import { RecoveryCodes } from '../components/RecoveryCodes';
import { ReauthForm } from '../components/ReauthForm';
import { formatDateTime } from '../lib/format';
import { useDocumentTitle } from '../lib/useDocumentTitle';

function StatusRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-xl border border-slate-200 bg-slate-50 px-4 py-3">
      <dt className="text-xs font-semibold uppercase tracking-wide text-slate-500">{label}</dt>
      <dd className="mt-1 text-sm font-semibold text-slate-900">{value}</dd>
    </div>
  );
}

export function SecurityPage() {
  useDocumentTitle('Security');

  const { state, disableMfa, regenerateRecoveryCodes } = useAuth();
  const navigate = useNavigate();
  const [status, setStatus] = useState<MfaStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [newCodes, setNewCodes] = useState<string[] | null>(null);

  const loadStatus = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setStatus(await authApi.getMfaStatus());
    } catch (loadError) {
      setError(normalizeError(loadError).message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  if (state.status !== 'authenticated') {
    return null;
  }

  async function handleRegenerate(input: MfaReauthInput) {
    const codes = await regenerateRecoveryCodes(input);
    setNewCodes(codes);
    await loadStatus();
  }

  async function handleDisable(input: MfaReauthInput) {
    await disableMfa(input);
    navigate('/login', { replace: true });
  }

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <p className="text-xs font-semibold uppercase tracking-[0.18em] text-brand-700">Account</p>
        <h1 className="mt-2 text-2xl font-bold tracking-tight text-slate-900 sm:text-3xl">
          Security settings
        </h1>
        <p className="mt-2 text-sm leading-relaxed text-slate-600">
          Review your authenticator configuration and run sensitive changes with a fresh
          password and second-factor check.
        </p>
      </div>

      {error && (
        <Alert variant="error" title="MFA status unavailable">
          {error}
          <div className="pt-3">
            <Button variant="secondary" size="sm" onClick={() => void loadStatus()}>
              Try again
            </Button>
          </div>
        </Alert>
      )}

      {loading && (
        <Card>
          <CardBody>
            <div className="space-y-2" aria-live="polite">
              <div className="h-4 w-1/3 animate-pulse rounded bg-slate-200" />
              <div className="h-4 w-2/3 animate-pulse rounded bg-slate-200" />
            </div>
          </CardBody>
        </Card>
      )}

      {status && !loading && (
        <>
          <Card>
            <CardHeader
              title="Authenticator app"
              description="TOTP enrollment, recovery codes, and lock state."
              action={
                <Badge
                  variant={
                    status.enabled ? 'success' : status.pendingEnrollment ? 'warning' : 'danger'
                  }
                >
                  {status.enabled
                    ? 'Enabled'
                    : status.pendingEnrollment
                      ? 'Enrollment pending'
                      : 'Not enabled'}
                </Badge>
              }
            />
            <CardBody className="space-y-4">
              {status.locked && (
                <Alert variant="warning" title="MFA temporarily locked">
                  Too many failed verification attempts. The lock is expected to clear at{' '}
                  {formatDateTime(status.lockedUntil)}.
                </Alert>
              )}

              {status.enabled ? (
                <dl className="grid gap-3 sm:grid-cols-3">
                  <StatusRow
                    label="Recovery codes"
                    value={`${status.remainingRecoveryCodes} remaining`}
                  />
                  <StatusRow label="Confirmed" value={formatDateTime(status.confirmedAt)} />
                  <StatusRow label="Last used" value={formatDateTime(status.lastUsedAt)} />
                </dl>
              ) : status.pendingEnrollment ? (
                <Alert variant="warning" title="Enrollment is not complete">
                  A pending authenticator secret exists until{' '}
                  {formatDateTime(status.pendingExpiresAt)}. Finish enrollment to activate MFA.
                  <div className="pt-3">
                    <Link
                      to="/mfa/enroll"
                      className="inline-flex min-h-9 items-center rounded-lg bg-amber-700 px-3 py-1.5 text-sm font-semibold text-white transition hover:bg-amber-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-600 focus-visible:ring-offset-2"
                    >
                      Finish enrollment
                    </Link>
                  </div>
                </Alert>
              ) : (
                <Alert variant="warning" title="MFA is not enabled">
                  Your account is protected by a password only. Add an authenticator app to
                  require a one-time code at sign-in.
                  <div className="pt-3">
                    <Link
                      to="/mfa/enroll"
                      className="inline-flex min-h-9 items-center rounded-lg bg-amber-700 px-3 py-1.5 text-sm font-semibold text-white transition hover:bg-amber-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-600 focus-visible:ring-offset-2"
                    >
                      Set up MFA
                    </Link>
                  </div>
                </Alert>
              )}
            </CardBody>
          </Card>

          {newCodes && (
            <Card>
              <CardHeader
                title="New recovery codes"
                description="The previous recovery codes have been replaced."
              />
              <CardBody>
                <RecoveryCodes codes={newCodes} onDone={() => setNewCodes(null)} doneLabel="Done" />
              </CardBody>
            </Card>
          )}

          {status.enabled && (
            <>
              <Card>
                <CardHeader
                  title="Regenerate recovery codes"
                  description="Creates a fresh set of one-time codes and invalidates the old set."
                />
                <CardBody>
                  <ReauthForm
                    title="Confirm with password and MFA"
                    description="Both factors are required. Regeneration does not end your session."
                    submitLabel="Regenerate recovery codes"
                    onSubmit={handleRegenerate}
                  />
                </CardBody>
              </Card>

              <Card className="border-rose-200">
                <CardHeader
                  title="Disable MFA"
                  description="Removes the authenticator requirement and deletes all recovery codes."
                />
                <CardBody className="space-y-4">
                  <Alert variant="warning" title="This weakens account protection">
                    Disabling MFA revokes every session, including this one, and signs you out.
                    You will only need your password to sign in afterwards.
                  </Alert>
                  <ReauthForm
                    title="Re-authenticate to disable MFA"
                    description="Enter your current password and a valid second factor."
                    submitLabel="Disable MFA and sign out"
                    variant="danger"
                    requireConfirmation
                    confirmationLabel="I understand that MFA will be removed and all sessions will be revoked."
                    onSubmit={handleDisable}
                  />
                </CardBody>
              </Card>
            </>
          )}
        </>
      )}
    </div>
  );
}

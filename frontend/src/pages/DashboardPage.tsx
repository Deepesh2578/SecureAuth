import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { authApi } from '../api/authApi';
import { normalizeError } from '../api/errors';
import type { MfaStatus } from '../api/types';
import { useAuth } from '../auth/useAuth';
import { Alert } from '../components/Alert';
import { Badge } from '../components/Badge';
import { Button } from '../components/Button';
import { Card, CardBody, CardHeader } from '../components/Card';
import { formatDateTime, formatRemaining, formatRole } from '../lib/format';
import { useCountdown } from '../lib/useCountdown';
import { useDocumentTitle } from '../lib/useDocumentTitle';

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-xl border border-slate-200 bg-slate-50 px-4 py-3">
      <dt className="text-xs font-semibold uppercase tracking-wide text-slate-500">{label}</dt>
      <dd className="mt-1 text-sm font-semibold text-slate-900">{value}</dd>
    </div>
  );
}

export function DashboardPage() {
  useDocumentTitle('Dashboard');

  const { state, refreshUser } = useAuth();
  const [mfaStatus, setMfaStatus] = useState<MfaStatus | null>(null);
  const [mfaError, setMfaError] = useState<string | null>(null);
  const [loadingMfa, setLoadingMfa] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [refreshError, setRefreshError] = useState<string | null>(null);

  const user = state.status === 'authenticated' ? state.user : null;
  const countdown = useCountdown(user?.expiresAt);

  const loadMfa = useCallback(async () => {
    setLoadingMfa(true);
    setMfaError(null);
    try {
      setMfaStatus(await authApi.getMfaStatus());
    } catch (error) {
      setMfaError(normalizeError(error).message);
    } finally {
      setLoadingMfa(false);
    }
  }, []);

  useEffect(() => {
    void loadMfa();
  }, [loadMfa]);

  if (!user) {
    return null;
  }

  const isAdmin = user.roles.includes('ROLE_ADMIN');

  async function handleRefresh() {
    setRefreshing(true);
    setRefreshError(null);
    try {
      await refreshUser();
    } catch (error) {
      setRefreshError(normalizeError(error).message);
    } finally {
      setRefreshing(false);
    }
  }

  return (
    <div className="space-y-6">
      <section className="overflow-hidden rounded-3xl border border-brand-200 bg-gradient-to-br from-brand-700 via-brand-800 to-slate-900 px-6 py-7 text-white shadow-lg shadow-brand-950/10 sm:px-8 sm:py-9">
        <div className="flex flex-col gap-5 lg:flex-row lg:items-end lg:justify-between">
          <div className="max-w-2xl">
            <p className="text-xs font-semibold uppercase tracking-[0.2em] text-brand-200">
              Secure session
            </p>
            <h1 className="mt-2 text-2xl font-bold tracking-tight sm:text-3xl">
              Welcome back to SecureAuth
            </h1>
            <p className="mt-2 text-sm leading-relaxed text-brand-100">
              Your access token is held in memory only, while the refresh token stays in an
              HttpOnly, SameSite cookie. Use this dashboard to review your session and
              strengthen account security.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant={user.mfaAuthenticated ? 'success' : 'warning'}>
              {user.mfaAuthenticated ? 'MFA verified' : 'MFA not verified'}
            </Badge>
            {user.roles.map((role) => (
              <span
                key={role}
                className="rounded-full border border-white/20 bg-white/10 px-2.5 py-0.5 text-xs font-semibold text-white"
              >
                {formatRole(role)}
              </span>
            ))}
          </div>
        </div>
      </section>

      <div className="grid gap-5 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader
            title="Multi-factor authentication"
            description="Authenticator-based MFA adds a one-time code to every sign-in."
            action={
              mfaStatus ? (
                <Badge variant={mfaStatus.enabled ? 'success' : mfaStatus.pendingEnrollment ? 'warning' : 'danger'}>
                  {mfaStatus.enabled
                    ? 'Enabled'
                    : mfaStatus.pendingEnrollment
                      ? 'Enrollment pending'
                      : 'Not enabled'}
                </Badge>
              ) : undefined
            }
          />
          <CardBody className="space-y-4">
            {loadingMfa && (
              <div className="space-y-2" aria-live="polite">
                <div className="h-4 w-2/3 animate-pulse rounded bg-slate-200" />
                <div className="h-4 w-1/2 animate-pulse rounded bg-slate-200" />
              </div>
            )}

            {mfaError && !loadingMfa && (
              <Alert variant="error" title="MFA status unavailable">
                {mfaError}
                <div className="pt-3">
                  <Button variant="secondary" size="sm" onClick={() => void loadMfa()}>
                    Try again
                  </Button>
                </div>
              </Alert>
            )}

            {mfaStatus && !loadingMfa && !mfaError && (
              <>
                {mfaStatus.enabled ? (
                  <Alert variant={mfaStatus.remainingRecoveryCodes <= 2 ? 'warning' : 'success'}>
                    {mfaStatus.remainingRecoveryCodes <= 2
                      ? `Only ${mfaStatus.remainingRecoveryCodes} recovery code(s) remain. Regenerate them soon.`
                      : `Authenticator enabled. ${mfaStatus.remainingRecoveryCodes} recovery codes remain.`}
                  </Alert>
                ) : (
                  <Alert variant="warning" title="Your account is protected by a password only">
                    Add an authenticator app to require a one-time code at every sign-in.
                    <div className="pt-3">
                      <Link
                        to="/mfa/enroll"
                        className="inline-flex min-h-9 items-center rounded-lg bg-amber-700 px-3 py-1.5 text-sm font-semibold text-white transition hover:bg-amber-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-600 focus-visible:ring-offset-2"
                      >
                        {mfaStatus.pendingEnrollment ? 'Finish enrollment' : 'Set up MFA'}
                      </Link>
                    </div>
                  </Alert>
                )}

                {mfaStatus.locked && (
                  <Alert variant="warning" title="MFA temporarily locked">
                    Too many failed verification attempts. The lock is expected to clear at{' '}
                    {formatDateTime(mfaStatus.lockedUntil)}.
                  </Alert>
                )}

                <dl className="grid gap-3 sm:grid-cols-3">
                  <Stat
                    label="Recovery codes"
                    value={`${mfaStatus.remainingRecoveryCodes} remaining`}
                  />
                  <Stat label="Confirmed" value={formatDateTime(mfaStatus.confirmedAt)} />
                  <Stat label="Last used" value={formatDateTime(mfaStatus.lastUsedAt)} />
                </dl>
              </>
            )}
          </CardBody>
        </Card>

        <Card>
          <CardHeader title="Current session" description="Short-lived access token details." />
          <CardBody className="space-y-4">
            {refreshError && (
              <Alert variant="error" title="Profile refresh failed">
                {refreshError}
              </Alert>
            )}
            <dl className="space-y-3">
              <Stat
                label="Access token expires in"
                value={countdown.expired ? 'Refreshing…' : formatRemaining(countdown.remainingMs)}
              />
              <Stat
                label="MFA authentication"
                value={user.mfaAuthenticated ? 'Verified this session' : 'Not verified'}
              />
              <Stat label="Session ID" value={user.sessionId.slice(0, 8) + '…'} />
            </dl>
            <Button
              variant="secondary"
              className="w-full"
              onClick={handleRefresh}
              loading={refreshing}
              loadingLabel="Refreshing…"
            >
              Refresh session details
            </Button>
          </CardBody>
        </Card>
      </div>

      <div className="grid gap-5 md:grid-cols-2 lg:grid-cols-3">
        <Card>
          <CardHeader title="Profile" description="Review identifiers, roles, and MFA state." />
          <CardBody>
            <Link
              to="/profile"
              className="inline-flex min-h-10 items-center rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-semibold text-slate-800 shadow-sm transition hover:bg-slate-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 focus-visible:ring-offset-2"
            >
              Open profile
            </Link>
          </CardBody>
        </Card>

        <Card>
          <CardHeader
            title="Security settings"
            description="Regenerate recovery codes or disable MFA with re-authentication."
          />
          <CardBody>
            <Link
              to="/security"
              className="inline-flex min-h-10 items-center rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-semibold text-slate-800 shadow-sm transition hover:bg-slate-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 focus-visible:ring-offset-2"
            >
              Manage security
            </Link>
          </CardBody>
        </Card>

        <Card>
          <CardHeader
            title={isAdmin ? 'Administration' : 'Administration locked'}
            description={
              isAdmin
                ? 'Your role can reach the reserved admin area.'
                : 'Admin routes require ROLE_ADMIN and an MFA-verified session.'
            }
          />
          <CardBody>
            <Link
              to="/admin"
              className="inline-flex min-h-10 items-center rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-semibold text-slate-800 shadow-sm transition hover:bg-slate-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 focus-visible:ring-offset-2"
            >
              {isAdmin ? 'Open admin area' : 'View access requirements'}
            </Link>
          </CardBody>
        </Card>
      </div>
    </div>
  );
}

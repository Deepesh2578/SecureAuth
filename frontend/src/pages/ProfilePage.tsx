import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { normalizeError } from '../api/errors';
import { useAuth } from '../auth/useAuth';
import { Alert } from '../components/Alert';
import { Badge } from '../components/Badge';
import { Button } from '../components/Button';
import { Card, CardBody, CardHeader } from '../components/Card';
import { copyText } from '../lib/clipboard';
import { formatDateTime, formatRemaining, formatRole } from '../lib/format';
import { useCountdown } from '../lib/useCountdown';
import { useDocumentTitle } from '../lib/useDocumentTitle';

function CopyableValue({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    const success = await copyText(value);
    setCopied(success);
  }

  return (
    <div>
      <dt className="text-xs font-semibold uppercase tracking-wide text-slate-500">{label}</dt>
      <dd className="mt-1 flex flex-wrap items-center gap-2">
        <code className="break-all rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-xs text-slate-800">
          {value}
        </code>
        <Button variant="ghost" size="sm" onClick={handleCopy}>
          {copied ? 'Copied' : 'Copy'}
        </Button>
      </dd>
    </div>
  );
}

export function ProfilePage() {
  useDocumentTitle('Profile');

  const { state, refreshUser, logout } = useAuth();
  const navigate = useNavigate();
  const [refreshing, setRefreshing] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const user = state.status === 'authenticated' ? state.user : null;
  const countdown = useCountdown(user?.expiresAt);

  if (!user) {
    return null;
  }

  async function handleRefresh() {
    setRefreshing(true);
    setError(null);
    try {
      await refreshUser();
    } catch (refreshError) {
      setError(normalizeError(refreshError).message);
    } finally {
      setRefreshing(false);
    }
  }

  async function handleSignOut() {
    setSigningOut(true);
    setError(null);
    try {
      await logout();
      navigate('/login', { replace: true });
    } catch (logoutError) {
      setError(normalizeError(logoutError).message);
    } finally {
      setSigningOut(false);
    }
  }

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <p className="text-xs font-semibold uppercase tracking-[0.18em] text-brand-700">Account</p>
        <h1 className="mt-2 text-2xl font-bold tracking-tight text-slate-900 sm:text-3xl">
          Your profile
        </h1>
        <p className="mt-2 text-sm leading-relaxed text-slate-600">
          Identifiers and authorization state come from the authenticated{' '}
          <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs">
            /api/v1/auth/me
          </code>{' '}
          endpoint.
        </p>
      </div>

      {error && (
        <Alert variant="error" title="Action failed">
          {error}
        </Alert>
      )}

      <Card>
        <CardHeader
          title="Session identity"
          description="The server derives these values from the validated access token."
          action={<Badge variant="brand">Authenticated</Badge>}
        />
        <CardBody className="space-y-5">
          <dl className="grid gap-5 sm:grid-cols-2">
            <CopyableValue label="User ID" value={user.userId} />
            <CopyableValue label="Session ID" value={user.sessionId} />
          </dl>

          <div>
            <dt className="text-xs font-semibold uppercase tracking-wide text-slate-500">Roles</dt>
            <dd className="mt-1.5 flex flex-wrap gap-2">
              {user.roles.length > 0 ? (
                user.roles.map((role) => (
                  <Badge key={role} variant={role === 'ROLE_ADMIN' ? 'warning' : 'neutral'}>
                    {formatRole(role)}
                  </Badge>
                ))
              ) : (
                <span className="text-sm text-slate-500">No roles assigned</span>
              )}
            </dd>
          </div>

          <dl className="grid gap-3 sm:grid-cols-3">
            <div className="rounded-xl border border-slate-200 bg-slate-50 px-4 py-3">
              <dt className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                MFA this session
              </dt>
              <dd className="mt-1 text-sm font-semibold text-slate-900">
                {user.mfaAuthenticated ? 'Verified' : 'Not verified'}
              </dd>
            </div>
            <div className="rounded-xl border border-slate-200 bg-slate-50 px-4 py-3">
              <dt className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                Token expires
              </dt>
              <dd className="mt-1 text-sm font-semibold text-slate-900">
                {formatDateTime(user.expiresAt)}
              </dd>
            </div>
            <div className="rounded-xl border border-slate-200 bg-slate-50 px-4 py-3">
              <dt className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                Time remaining
              </dt>
              <dd className="mt-1 text-sm font-semibold text-slate-900">
                {countdown.expired ? 'Refreshing automatically…' : formatRemaining(countdown.remainingMs)}
              </dd>
            </div>
          </dl>

          <p className="text-xs leading-relaxed text-slate-500">
            The current backend contract deliberately exposes identifiers, roles, MFA state,
            and expiry. Email address and display name are not returned by{' '}
            <code className="font-mono">/me</code>.
          </p>
        </CardBody>
      </Card>

      <div className="flex flex-wrap gap-3">
        <Button
          variant="secondary"
          onClick={handleRefresh}
          loading={refreshing}
          loadingLabel="Refreshing…"
        >
          Refresh profile
        </Button>
        <Button
          variant="danger"
          onClick={handleSignOut}
          loading={signingOut}
          loadingLabel="Signing out…"
        >
          Sign out
        </Button>
      </div>
    </div>
  );
}

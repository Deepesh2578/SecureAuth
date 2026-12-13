import { useAuth } from '../auth/useAuth';
import { Badge } from '../components/Badge';
import { Card, CardBody, CardHeader } from '../components/Card';
import { formatRole } from '../lib/format';
import { useDocumentTitle } from '../lib/useDocumentTitle';

export function AdminPage() {
  useDocumentTitle('Administration');

  const { state } = useAuth();
  if (state.status !== 'authenticated') {
    return null;
  }

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <p className="text-xs font-semibold uppercase tracking-[0.18em] text-brand-700">
          Administration
        </p>
        <h1 className="mt-2 text-2xl font-bold tracking-tight text-slate-900 sm:text-3xl">
          Reserved admin area
        </h1>
        <p className="mt-2 text-sm leading-relaxed text-slate-600">
          The Phase 1–7 backend reserves{' '}
          <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs">
            /api/v1/admin/**
          </code>{' '}
          for administrators but does not yet expose admin business endpoints.
        </p>
      </div>

      <Card>
        <CardHeader
          title="Authorization boundary"
          description="This page does not grant permissions; it only reflects the server's decision."
          action={<Badge variant="success">ROLE_ADMIN + MFA</Badge>}
        />
        <CardBody className="space-y-4">
          <div className="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900">
            Your session satisfies the UI guard: the <code className="font-mono">ROLE_ADMIN</code>{' '}
            role is present and this access token is MFA-authenticated.
          </div>

          <dl className="grid gap-3 sm:grid-cols-2">
            <div className="rounded-xl border border-slate-200 bg-slate-50 px-4 py-3">
              <dt className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                Roles
              </dt>
              <dd className="mt-1 flex flex-wrap gap-1.5">
                {state.user.roles.map((role) => (
                  <Badge key={role} variant="neutral">
                    {formatRole(role)}
                  </Badge>
                ))}
              </dd>
            </div>
            <div className="rounded-xl border border-slate-200 bg-slate-50 px-4 py-3">
              <dt className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                MFA-authenticated token
              </dt>
              <dd className="mt-1 text-sm font-semibold text-slate-900">
                {state.user.mfaAuthenticated ? 'Yes' : 'No'}
              </dd>
            </div>
          </dl>

          <div className="rounded-xl border border-slate-200 bg-white px-4 py-3 text-sm leading-relaxed text-slate-600">
            <p className="font-semibold text-slate-800">Why this page is intentionally sparse</p>
            <p className="mt-1">
              Inventing client-side admin data would misrepresent the API. When admin endpoints
              are added in a later phase, this UI can call them directly; the server-side
              expression{' '}
              <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs">
                hasRole(&apos;ADMIN&apos;) and hasAuthority(&apos;MFA_AUTHENTICATED&apos;)
              </code>{' '}
              remains authoritative.
            </p>
          </div>
        </CardBody>
      </Card>
    </div>
  );
}

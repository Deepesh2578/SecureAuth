import { Link } from 'react-router-dom';
import { Card, CardBody, CardHeader } from '../components/Card';

export function AccessDenied() {
  return (
    <div className="mx-auto max-w-2xl">
      <Card>
        <CardHeader
          title="Administrator access required"
          description="This area is guarded in the interface, but the server remains the authoritative authorization boundary."
        />
        <CardBody className="space-y-4">
          <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-900">
            Your account does not have the <code className="font-mono">ROLE_ADMIN</code> role with
            an MFA-verified session. If you believe this is wrong, contact the deployment owner.
          </div>
          <p className="text-sm text-slate-600">
            Hiding this page is only a convenience. Requests to{' '}
            <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs">/api/v1/admin/**</code>{' '}
            are rejected by the backend unless both the role and MFA requirements are met.
          </p>
          <Link
            to="/"
            className="inline-flex items-center gap-2 rounded-xl bg-brand-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-brand-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 focus-visible:ring-offset-2"
          >
            Return to dashboard
          </Link>
        </CardBody>
      </Card>
    </div>
  );
}

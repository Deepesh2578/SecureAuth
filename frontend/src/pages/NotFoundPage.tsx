import { Link } from 'react-router-dom';
import { useAuth } from '../auth/useAuth';
import { useDocumentTitle } from '../lib/useDocumentTitle';

export function NotFoundPage() {
  useDocumentTitle('Page not found');
  const { state } = useAuth();
  const destination = state.status === 'authenticated' ? '/' : '/login';

  return (
    <div className="flex min-h-[60vh] items-center justify-center px-4">
      <div className="max-w-md text-center">
        <p className="text-6xl font-black tracking-tight text-brand-200">404</p>
        <h1 className="mt-2 text-2xl font-bold tracking-tight text-slate-900">Page not found</h1>
        <p className="mt-2 text-sm leading-relaxed text-slate-600">
          The page you requested does not exist in this application.
        </p>
        <Link
          to={destination}
          className="mt-6 inline-flex min-h-11 items-center rounded-xl bg-brand-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-brand-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 focus-visible:ring-offset-2"
        >
          {state.status === 'authenticated' ? 'Return to dashboard' : 'Go to sign in'}
        </Link>
      </div>
    </div>
  );
}

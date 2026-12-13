import { Navigate, Outlet, useLocation } from 'react-router-dom';
import { AccessDenied } from '../components/AccessDenied';
import { FullPageLoader } from '../components/FullPageLoader';
import { safeReturnTo } from '../lib/validation';
import { useAuth } from './useAuth';

function challengePath(purpose: 'login' | 'enroll'): string {
  return purpose === 'enroll' ? '/mfa/enroll' : '/mfa';
}

export function ProtectedRoute() {
  const { state } = useAuth();
  const location = useLocation();

  if (state.status === 'loading') {
    return <FullPageLoader />;
  }

  if (state.status === 'mfa_challenge') {
    return <Navigate to={challengePath(state.challenge.purpose)} replace />;
  }

  if (state.status !== 'authenticated') {
    return (
      <Navigate
        to="/login"
        replace
        state={{ from: `${location.pathname}${location.search}` }}
      />
    );
  }

  return <Outlet />;
}

export function PublicOnlyRoute() {
  const { state } = useAuth();
  const location = useLocation();

  if (state.status === 'loading') {
    return <FullPageLoader />;
  }

  if (state.status === 'mfa_challenge') {
    return <Navigate to={challengePath(state.challenge.purpose)} replace />;
  }

  if (state.status === 'authenticated') {
    const from = (location.state as { from?: unknown } | null)?.from;
    return <Navigate to={safeReturnTo(from)} replace />;
  }

  return <Outlet />;
}

export function AdminRoute() {
  const { state } = useAuth();

  if (state.status !== 'authenticated') {
    return <Navigate to="/login" replace />;
  }

  const allowed =
    state.user.roles.includes('ROLE_ADMIN') && state.user.mfaAuthenticated;

  if (!allowed) {
    return <AccessDenied />;
  }

  return <Outlet />;
}

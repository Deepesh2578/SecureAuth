import { render, screen } from '@testing-library/react';
import type { ReactNode } from 'react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import type { AuthContextValue, AuthState } from './context';
import { AuthContext } from './context';
import { AdminRoute, ProtectedRoute, PublicOnlyRoute } from './guards';
import {
  adminUser,
  anonymousState,
  authenticatedState,
  createAuthValue,
  testUser,
} from '../test/testUtils';

function renderWithState(
  entry: string,
  state: AuthState,
  routes: ReactNode,
  overrides: Partial<AuthContextValue> = {},
) {
  const value = createAuthValue(overrides, state);
  return render(
    <MemoryRouter initialEntries={[entry]}>
      <AuthContext.Provider value={value}>{routes}</AuthContext.Provider>
    </MemoryRouter>,
  );
}

const protectedRoutes = (
  <Routes>
    <Route element={<ProtectedRoute />}>
      <Route path="/private" element={<div>private content</div>} />
    </Route>
    <Route path="/login" element={<div>login page</div>} />
    <Route path="/mfa" element={<div>mfa page</div>} />
    <Route path="/mfa/enroll" element={<div>enrollment page</div>} />
  </Routes>
);

const publicOnlyRoutes = (
  <Routes>
    <Route element={<PublicOnlyRoute />}>
      <Route path="/login" element={<div>login form</div>} />
    </Route>
    <Route path="/" element={<div>dashboard</div>} />
    <Route path="/mfa" element={<div>mfa page</div>} />
  </Routes>
);

const adminRoutes = (
  <Routes>
    <Route element={<AdminRoute />}>
      <Route path="/admin" element={<div>admin content</div>} />
    </Route>
    <Route path="/login" element={<div>login page</div>} />
  </Routes>
);

describe('route guards', () => {
  it('shows a loader while the session is bootstrapping', () => {
    renderWithState('/private', { status: 'loading' }, protectedRoutes);
    expect(screen.getByText('Securing your session…')).toBeInTheDocument();
  });

  it('redirects anonymous users to sign in', () => {
    renderWithState('/private', anonymousState('initial'), protectedRoutes);
    expect(screen.getByText('login page')).toBeInTheDocument();
  });

  it('renders protected content for authenticated users', () => {
    renderWithState('/private', authenticatedState(), protectedRoutes);
    expect(screen.getByText('private content')).toBeInTheDocument();
  });

  it('routes a login challenge to the challenge page', () => {
    renderWithState(
      '/private',
      {
        status: 'mfa_challenge',
        challenge: {
          purpose: 'login',
          methods: ['totp'],
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
        },
      },
      protectedRoutes,
    );
    expect(screen.getByText('mfa page')).toBeInTheDocument();
  });

  it('routes an enrollment challenge to the enrollment page', () => {
    renderWithState(
      '/private',
      {
        status: 'mfa_challenge',
        challenge: {
          purpose: 'enroll',
          methods: ['totp'],
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
        },
      },
      protectedRoutes,
    );
    expect(screen.getByText('enrollment page')).toBeInTheDocument();
  });

  it('keeps authenticated users away from the login form', () => {
    renderWithState('/login', authenticatedState(), publicOnlyRoutes);
    expect(screen.getByText('dashboard')).toBeInTheDocument();
  });

  it('denies the admin area to non-admin users', () => {
    renderWithState('/admin', authenticatedState(testUser), adminRoutes);
    expect(screen.getByText('Administrator access required')).toBeInTheDocument();
  });

  it('denies the admin area when the session is not MFA-authenticated', () => {
    renderWithState(
      '/admin',
      authenticatedState({ ...adminUser, mfaAuthenticated: false }),
      adminRoutes,
    );
    expect(screen.getByText('Administrator access required')).toBeInTheDocument();
  });

  it('allows an MFA-authenticated administrator through the UI guard', () => {
    renderWithState('/admin', authenticatedState(adminUser), adminRoutes);
    expect(screen.getByText('admin content')).toBeInTheDocument();
  });
});

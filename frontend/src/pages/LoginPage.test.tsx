import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { LoginPage } from './LoginPage';
import { anonymousState, apiError, createAuthValue } from '../test/testUtils';
import { AuthContext } from '../auth/context';

function renderLogin(value = createAuthValue()) {
  return render(
    <MemoryRouter initialEntries={['/login']}>
      <AuthContext.Provider value={value}>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/" element={<div>dashboard home</div>} />
          <Route path="/mfa" element={<div>mfa challenge</div>} />
          <Route path="/mfa/enroll" element={<div>enrollment page</div>} />
        </Routes>
      </AuthContext.Provider>
    </MemoryRouter>,
  );
}

describe('LoginPage', () => {
  it('validates required fields before calling the API', async () => {
    const user = userEvent.setup();
    const login = vi.fn();
    renderLogin(createAuthValue({ login }, anonymousState()));

    await user.click(screen.getByRole('button', { name: 'Sign in' }));

    expect(await screen.findByText('Email is required.')).toBeInTheDocument();
    expect(screen.getByText('Password is required.')).toBeInTheDocument();
    expect(login).not.toHaveBeenCalled();
  });

  it('shows a generic credential failure without leaking account state', async () => {
    const user = userEvent.setup();
    const login = vi.fn().mockRejectedValue(
      apiError(401, { code: 'invalid_credentials', detail: 'Invalid email or password' }),
    );
    renderLogin(createAuthValue({ login }, anonymousState()));

    await user.type(screen.getByLabelText('Email'), 'user@example.com');
    await user.type(screen.getByLabelText('Password'), 'password12345');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));

    expect(
      await screen.findByText(/Email or password is incorrect/i),
    ).toBeInTheDocument();
    expect(screen.queryByText(/Invalid email or password/i)).not.toBeInTheDocument();
  });

  it('routes a login challenge to the MFA page', async () => {
    const user = userEvent.setup();
    const login = vi.fn().mockResolvedValue({
      kind: 'mfa_challenge' as const,
      purpose: 'login' as const,
    });
    renderLogin(createAuthValue({ login }, anonymousState()));

    await user.type(screen.getByLabelText('Email'), 'user@example.com');
    await user.type(screen.getByLabelText('Password'), 'password12345');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));

    expect(await screen.findByText('mfa challenge')).toBeInTheDocument();
  });

  it('routes an enrollment challenge to the enrollment page', async () => {
    const user = userEvent.setup();
    const login = vi.fn().mockResolvedValue({
      kind: 'mfa_challenge' as const,
      purpose: 'enroll' as const,
    });
    renderLogin(createAuthValue({ login }, anonymousState()));

    await user.type(screen.getByLabelText('Email'), 'admin@example.com');
    await user.type(screen.getByLabelText('Password'), 'password12345');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));

    expect(await screen.findByText('enrollment page')).toBeInTheDocument();
  });

  it('explains an expired session and acknowledges the notice', async () => {
    const dismissNotice = vi.fn();
    renderLogin(createAuthValue({ dismissNotice }, anonymousState('expired')));

    expect(await screen.findByText('Session expired')).toBeInTheDocument();
    expect(dismissNotice).toHaveBeenCalled();
  });

  it('does not claim a full sign-out when revocation was not confirmed', async () => {
    const dismissNotice = vi.fn();
    renderLogin(
      createAuthValue({ dismissNotice }, anonymousState('logout_incomplete')),
    );

    expect(await screen.findByText('Signed out locally')).toBeInTheDocument();
    expect(
      screen.getByText(/could not confirm that the access token was revoked/i),
    ).toBeInTheDocument();
    expect(screen.queryByText('Signed out')).not.toBeInTheDocument();
    expect(dismissNotice).toHaveBeenCalled();
  });
});

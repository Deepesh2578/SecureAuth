import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { AuthState } from '../auth/context';
import { AuthContext } from '../auth/context';
import { MfaEnrollPage } from './MfaEnrollPage';
import {
  apiError,
  authenticatedState,
  createAuthValue,
  testEnrollment,
} from '../test/testUtils';

const enrollChallenge: AuthState = {
  status: 'mfa_challenge',
  challenge: {
    purpose: 'enroll',
    methods: ['totp'],
    expiresAt: new Date(Date.now() + 5 * 60_000).toISOString(),
  },
};

function renderEnroll(value = createAuthValue({}, enrollChallenge)) {
  return render(
    <MemoryRouter initialEntries={['/mfa/enroll']}>
      <AuthContext.Provider value={value}>
        <Routes>
          <Route path="/mfa/enroll" element={<MfaEnrollPage />} />
          <Route path="/" element={<div>dashboard home</div>} />
          <Route path="/mfa" element={<div>mfa challenge</div>} />
          <Route path="/login" element={<div>login page</div>} />
        </Routes>
      </AuthContext.Provider>
    </MemoryRouter>,
  );
}

describe('MfaEnrollPage', () => {
  it('renders the QR code, manual secret, and one-time recovery codes', async () => {
    const user = userEvent.setup();
    const startEnrollment = vi.fn().mockResolvedValue(testEnrollment);
    const confirmEnrollment = vi.fn().mockResolvedValue(['AAAA-BBBB-CCCC-DDDD']);
    renderEnroll(createAuthValue({ startEnrollment, confirmEnrollment }, enrollChallenge));

    expect(
      await screen.findByAltText('QR code for SecureAuth authenticator enrollment'),
    ).toBeInTheDocument();
    expect(screen.getByText(testEnrollment.secret)).toBeInTheDocument();

    await user.type(screen.getByLabelText('Verification code'), '123456');
    await user.click(screen.getByRole('button', { name: 'Confirm enrollment' }));

    expect(await screen.findByText('AAAA-BBBB-CCCC-DDDD')).toBeInTheDocument();
    expect(confirmEnrollment).toHaveBeenCalledWith('123456');
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.getItem('accessToken')).toBeNull();
  });

  it('requires confirmation before continuing past recovery codes', async () => {
    const user = userEvent.setup();
    const confirmEnrollment = vi.fn().mockResolvedValue(['AAAA-BBBB-CCCC-DDDD']);
    renderEnroll(
      createAuthValue(
        { startEnrollment: vi.fn().mockResolvedValue(testEnrollment), confirmEnrollment },
        enrollChallenge,
      ),
    );

    await screen.findByAltText('QR code for SecureAuth authenticator enrollment');
    await user.type(screen.getByLabelText('Verification code'), '123456');
    await user.click(screen.getByRole('button', { name: 'Confirm enrollment' }));
    await screen.findByText('AAAA-BBBB-CCCC-DDDD');

    const continueButton = screen.getByRole('button', { name: 'Continue to dashboard' });
    expect(continueButton).toBeDisabled();

    await user.click(
      screen.getByLabelText('I have saved these recovery codes in a safe place.'),
    );
    expect(continueButton).toBeEnabled();
    await user.click(continueButton);

    expect(await screen.findByText('dashboard home')).toBeInTheDocument();
  });

  it('shows a clear message when MFA is already enabled', async () => {
    const user = userEvent.setup();
    const startEnrollment = vi
      .fn()
      .mockRejectedValue(apiError(409, { code: 'mfa_already_enabled' }));
    renderEnroll(
      createAuthValue({ startEnrollment }, authenticatedState()),
    );

    await user.type(screen.getByLabelText('Password'), 'Correct-Horse-Battery-9');
    await user.click(screen.getByRole('button', { name: 'Start enrollment' }));

    await waitFor(() =>
      expect(screen.getByText('Multi-factor authentication is already enabled for this account.')).toBeInTheDocument(),
    );
    expect(startEnrollment).toHaveBeenCalledWith('Correct-Horse-Battery-9');
  });

  it('requires the account password before starting enrollment from an authenticated session', async () => {
    const user = userEvent.setup();
    const startEnrollment = vi.fn().mockResolvedValue(testEnrollment);
    renderEnroll(createAuthValue({ startEnrollment }, authenticatedState()));

    expect(
      screen.queryByAltText('QR code for SecureAuth authenticator enrollment'),
    ).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Start enrollment' }));
    expect(await screen.findByText('Password is required.')).toBeInTheDocument();
    expect(startEnrollment).not.toHaveBeenCalled();

    await user.type(screen.getByLabelText('Password'), 'Correct-Horse-Battery-9');
    await user.click(screen.getByRole('button', { name: 'Start enrollment' }));

    expect(
      await screen.findByAltText('QR code for SecureAuth authenticator enrollment'),
    ).toBeInTheDocument();
    expect(startEnrollment).toHaveBeenCalledWith('Correct-Horse-Battery-9');
  });
});

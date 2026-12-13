import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { AuthState } from '../auth/context';
import { AuthContext } from '../auth/context';
import { MfaChallengePage } from './MfaChallengePage';
import { apiError, createAuthValue } from '../test/testUtils';

function challengeState(expiresInMs = 60_000): AuthState {
  return {
    status: 'mfa_challenge',
    challenge: {
      purpose: 'login',
      methods: ['totp', 'recovery'],
      expiresAt: new Date(Date.now() + expiresInMs).toISOString(),
    },
  };
}

function renderChallenge(
  value = createAuthValue({}, challengeState()),
) {
  return render(
    <MemoryRouter initialEntries={['/mfa']}>
      <AuthContext.Provider value={value}>
        <Routes>
          <Route path="/mfa" element={<MfaChallengePage />} />
          <Route path="/" element={<div>dashboard home</div>} />
        </Routes>
      </AuthContext.Provider>
    </MemoryRouter>,
  );
}

describe('MfaChallengePage', () => {
  it('keeps an invalid code inline without discarding the challenge', async () => {
    const user = userEvent.setup();
    const verifyMfa = vi
      .fn()
      .mockRejectedValue(apiError(401, { code: 'mfa_invalid_code' }));
    renderChallenge(createAuthValue({ verifyMfa }, challengeState()));

    await user.type(screen.getByLabelText('6-digit code'), '123456');
    await user.click(screen.getByRole('button', { name: 'Verify and continue' }));

    expect(
      await screen.findByText(/That code wasn't accepted/i),
    ).toBeInTheDocument();
    expect(screen.getByLabelText('6-digit code')).toBeInTheDocument();
  });

  it('disables verification when the challenge has expired', () => {
    renderChallenge(createAuthValue({}, challengeState(-1_000)));

    expect(screen.getByText('Challenge expired')).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: 'Verify and continue' }),
    ).toBeDisabled();
  });

  it('marks the challenge expired when the server rejects the ticket', async () => {
    const user = userEvent.setup();
    const verifyMfa = vi
      .fn()
      .mockRejectedValue(apiError(401, { code: 'mfa_challenge_invalid' }));
    renderChallenge(createAuthValue({ verifyMfa }, challengeState()));

    await user.type(screen.getByLabelText('6-digit code'), '123456');
    await user.click(screen.getByRole('button', { name: 'Verify and continue' }));

    expect(await screen.findByText('Challenge expired')).toBeInTheDocument();
  });

  it('redeems a recovery code through the recovery endpoint', async () => {
    const user = userEvent.setup();
    const verifyRecoveryCode = vi.fn().mockResolvedValue(undefined);
    renderChallenge(createAuthValue({ verifyRecoveryCode }, challengeState()));

    await user.click(screen.getByRole('button', { name: 'Recovery code' }));
    await user.type(screen.getByLabelText('Recovery code'), 'ABCD-EFGH');
    await user.click(screen.getByRole('button', { name: 'Verify and continue' }));

    expect(verifyRecoveryCode).toHaveBeenCalledWith('ABCD-EFGH');
    expect(await screen.findByText('dashboard home')).toBeInTheDocument();
  });

  it('continues to the dashboard after successful verification', async () => {
    const user = userEvent.setup();
    const verifyMfa = vi.fn().mockResolvedValue(undefined);
    renderChallenge(createAuthValue({ verifyMfa }, challengeState()));

    await user.type(screen.getByLabelText('6-digit code'), '123456');
    await user.click(screen.getByRole('button', { name: 'Verify and continue' }));

    expect(verifyMfa).toHaveBeenCalledWith('123456');
    expect(await screen.findByText('dashboard home')).toBeInTheDocument();
  });
});

import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { authApi } from '../api/authApi';
import type { MfaStatus } from '../api/types';
import { AuthContext } from '../auth/context';
import { SecurityPage } from './SecurityPage';
import { authenticatedState, createAuthValue } from '../test/testUtils';

vi.mock('../api/authApi', () => ({
  authApi: {
    getMfaStatus: vi.fn(),
  },
}));

const getMfaStatus = vi.mocked(authApi.getMfaStatus);

const enabledStatus: MfaStatus = {
  enabled: true,
  pendingEnrollment: false,
  remainingRecoveryCodes: 8,
  locked: false,
  confirmedAt: new Date(Date.now() - 86_400_000).toISOString(),
  lastUsedAt: new Date(Date.now() - 3_600_000).toISOString(),
};

function renderSecurity(overrides = {}) {
  const value = createAuthValue(overrides, authenticatedState());
  return render(
    <MemoryRouter initialEntries={['/security']}>
      <AuthContext.Provider value={value}>
        <Routes>
          <Route path="/security" element={<SecurityPage />} />
          <Route path="/login" element={<div>login page</div>} />
        </Routes>
      </AuthContext.Provider>
    </MemoryRouter>,
  );
}

describe('SecurityPage', () => {
  beforeEach(() => {
    getMfaStatus.mockReset();
  });

  it('shows the authenticated MFA status and remaining recovery codes', async () => {
    getMfaStatus.mockResolvedValue(enabledStatus);
    renderSecurity();

    expect(await screen.findByText('8 remaining')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Regenerate recovery codes' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Disable MFA' })).toBeInTheDocument();
    expect(screen.getByText('Enabled')).toBeInTheDocument();
  });

  it('regenerates recovery codes after password and authenticator re-authentication', async () => {
    const user = userEvent.setup();
    const regenerateRecoveryCodes = vi.fn().mockResolvedValue(['NEW1-NEW2-NEW3-NEW4']);
    getMfaStatus.mockResolvedValue(enabledStatus);
    renderSecurity({ regenerateRecoveryCodes });

    const form = await screen.findByRole('form', {
      name: 'Confirm with password and MFA',
    });
    await user.type(within(form).getByLabelText('Current password'), 'CorrectHorse9');
    await user.type(within(form).getByLabelText('Authenticator code'), '123456');
    await user.click(within(form).getByRole('button', { name: 'Regenerate recovery codes' }));

    expect(regenerateRecoveryCodes).toHaveBeenCalledWith({
      password: 'CorrectHorse9',
      code: '123456',
      factor: 'totp',
    });
    expect(await screen.findByText('NEW1-NEW2-NEW3-NEW4')).toBeInTheDocument();
  });

  it('requires explicit confirmation before disabling MFA', async () => {
    const user = userEvent.setup();
    const disableMfa = vi.fn().mockResolvedValue(undefined);
    getMfaStatus.mockResolvedValue(enabledStatus);
    renderSecurity({ disableMfa });

    const form = await screen.findByRole('form', {
      name: 'Re-authenticate to disable MFA',
    });
    await user.type(within(form).getByLabelText('Current password'), 'CorrectHorse9');
    await user.type(within(form).getByLabelText('Authenticator code'), '123456');
    await user.click(within(form).getByRole('button', { name: 'Disable MFA and sign out' }));

    expect(disableMfa).not.toHaveBeenCalled();
    expect(
      await within(form).findByText('Confirm that you want to continue.'),
    ).toBeInTheDocument();

    await user.click(
      within(form).getByLabelText(
        'I understand that MFA will be removed and all sessions will be revoked.',
      ),
    );
    await user.click(within(form).getByRole('button', { name: 'Disable MFA and sign out' }));

    expect(disableMfa).toHaveBeenCalledWith({
      password: 'CorrectHorse9',
      code: '123456',
      factor: 'totp',
    });
    expect(await screen.findByText('login page')).toBeInTheDocument();
  });
});

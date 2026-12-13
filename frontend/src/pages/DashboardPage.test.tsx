import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { authApi } from '../api/authApi';
import type { MfaStatus } from '../api/types';
import { AuthContext } from '../auth/context';
import { DashboardPage } from './DashboardPage';
import {
  adminUser,
  authenticatedState,
  createAuthValue,
  testUser,
} from '../test/testUtils';

vi.mock('../api/authApi', () => ({
  authApi: {
    getMfaStatus: vi.fn(),
  },
}));

const getMfaStatus = vi.mocked(authApi.getMfaStatus);

const status: MfaStatus = {
  enabled: true,
  pendingEnrollment: false,
  remainingRecoveryCodes: 6,
  locked: false,
  confirmedAt: new Date().toISOString(),
};

function renderDashboard(user = testUser) {
  return render(
    <MemoryRouter initialEntries={['/']}>
      <AuthContext.Provider value={createAuthValue({}, authenticatedState(user))}>
        <DashboardPage />
      </AuthContext.Provider>
    </MemoryRouter>,
  );
}

describe('DashboardPage', () => {
  beforeEach(() => {
    getMfaStatus.mockReset();
    getMfaStatus.mockResolvedValue(status);
  });

  it('summarizes the session and MFA posture', async () => {
    renderDashboard();

    expect(screen.getByRole('heading', { name: 'Welcome back to SecureAuth' })).toBeInTheDocument();
    expect(await screen.findByText('Authenticator enabled. 6 recovery codes remain.')).toBeInTheDocument();
    expect(screen.getByText('Verified this session')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Administration locked' })).toBeInTheDocument();
  });

  it('links administrators to the reserved admin area', async () => {
    renderDashboard(adminUser);

    expect(await screen.findByRole('link', { name: 'Open admin area' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Administration' })).toBeInTheDocument();
  });
});

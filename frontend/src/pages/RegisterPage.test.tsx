import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { RegisterPage } from './RegisterPage';
import { anonymousState, createAuthValue } from '../test/testUtils';
import { AuthContext } from '../auth/context';

function renderRegister(value = createAuthValue({}, anonymousState())) {
  return render(
    <MemoryRouter initialEntries={['/register']}>
      <AuthContext.Provider value={value}>
        <Routes>
          <Route path="/register" element={<RegisterPage />} />
          <Route path="/login" element={<div>login page</div>} />
        </Routes>
      </AuthContext.Provider>
    </MemoryRouter>,
  );
}

describe('RegisterPage', () => {
  it('reports a confirmation mismatch', async () => {
    const user = userEvent.setup();
    renderRegister();

    await user.type(screen.getByLabelText('Email'), 'user@example.com');
    await user.type(screen.getByLabelText('Password'), 'CorrectHorse9');
    await user.type(screen.getByLabelText('Confirm password'), 'CorrectHorse8');
    await user.click(screen.getByRole('button', { name: 'Create account' }));

    expect(await screen.findByText('Passwords do not match.')).toBeInTheDocument();
  });

  it('enforces the password policy before submitting', async () => {
    const user = userEvent.setup();
    const registerAccount = vi.fn();
    renderRegister(createAuthValue({ registerAccount }, anonymousState()));

    await user.type(screen.getByLabelText('Email'), 'user@example.com');
    await user.type(screen.getByLabelText('Password'), 'short');
    await user.type(screen.getByLabelText('Confirm password'), 'short');
    await user.click(screen.getByRole('button', { name: 'Create account' }));

    expect(
      await screen.findByText('Password must be at least 12 characters.'),
    ).toBeInTheDocument();
    expect(registerAccount).not.toHaveBeenCalled();
  });

  it('shows the uniform registration acknowledgement', async () => {
    const user = userEvent.setup();
    const registerAccount = vi
      .fn()
      .mockResolvedValue('If the email address can be registered, the account has been created.');
    renderRegister(createAuthValue({ registerAccount }, anonymousState()));

    await user.type(screen.getByLabelText('Email'), 'user@example.com');
    await user.type(screen.getByLabelText('Display name (optional)'), 'Test User');
    await user.type(screen.getByLabelText('Password'), 'CorrectHorse9');
    await user.type(screen.getByLabelText('Confirm password'), 'CorrectHorse9');
    await user.click(screen.getByRole('button', { name: 'Create account' }));

    expect(await screen.findByText('Registration accepted')).toBeInTheDocument();
    expect(
      screen.getByText(/If the email address can be registered/i),
    ).toBeInTheDocument();
    expect(registerAccount).toHaveBeenCalledWith({
      email: 'user@example.com',
      password: 'CorrectHorse9',
      displayName: 'Test User',
    });
  });
});

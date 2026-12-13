import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { RecoveryCodes } from './RecoveryCodes';

describe('RecoveryCodes', () => {
  it('renders the one-time codes and copies them without persistence', async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    render(
      <RecoveryCodes
        codes={['AAAA-BBBB', 'CCCC-DDDD']}
        onDone={vi.fn()}
      />,
    );

    expect(screen.getByText('AAAA-BBBB')).toBeInTheDocument();
    expect(screen.getByText('CCCC-DDDD')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Copy all codes' }));
    expect(writeText).toHaveBeenCalledWith('AAAA-BBBB\nCCCC-DDDD');
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it('requires an acknowledgement before continuing', async () => {
    const user = userEvent.setup();
    const onDone = vi.fn();
    render(<RecoveryCodes codes={['AAAA-BBBB']} onDone={onDone} />);

    const button = screen.getByRole('button', { name: 'Continue' });
    expect(button).toBeDisabled();

    await user.click(
      screen.getByLabelText('I have saved these recovery codes in a safe place.'),
    );
    await user.click(button);

    expect(onDone).toHaveBeenCalledTimes(1);
  });
});

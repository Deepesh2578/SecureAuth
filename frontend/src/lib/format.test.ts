import { describe, expect, it } from 'vitest';
import {
  formatDate,
  formatDateTime,
  formatRemaining,
  formatRole,
  truncateMiddle,
} from './format';

describe('format helpers', () => {
  it('formats remaining time as minutes and zero-padded seconds', () => {
    expect(formatRemaining(0)).toBe('0:00');
    expect(formatRemaining(59_000)).toBe('0:59');
    expect(formatRemaining(61_000)).toBe('1:01');
    expect(formatRemaining(-500)).toBe('0:00');
  });

  it('turns ROLE_ constants into readable labels', () => {
    expect(formatRole('ROLE_ADMIN')).toBe('Admin');
    expect(formatRole('ROLE_USER')).toBe('User');
    expect(formatRole('custom')).toBe('custom');
  });

  it('renders a dash for missing or invalid timestamps', () => {
    expect(formatDateTime(undefined)).toBe('—');
    expect(formatDateTime('not-a-date')).toBe('—');
    expect(formatDate(null)).toBe('—');
    expect(formatDateTime('2026-01-02T03:04:05Z')).not.toBe('—');
  });

  it('truncates long identifiers in the middle', () => {
    expect(truncateMiddle('short')).toBe('short');
    expect(truncateMiddle('0123456789abcdefghij', 10)).toBe('0123…ghij');
  });
});

import { describe, expect, it, vi } from 'vitest';
import { singleFlight } from './singleFlight';

describe('singleFlight', () => {
  it('shares one in-flight promise and calls the operation once', async () => {
    let resolve!: (value: string) => void;
    const operation = vi.fn(
      () =>
        new Promise<string>((done) => {
          resolve = done;
        }),
    );
    const run = singleFlight(operation);

    const first = run();
    const second = run();
    expect(first).toBe(second);
    expect(operation).toHaveBeenCalledTimes(1);

    resolve('value');
    await expect(first).resolves.toBe('value');
  });

  it('starts a new operation after the previous one settles', async () => {
    const operation = vi.fn(async () => 'value');
    const run = singleFlight(operation);

    await run();
    await run();

    expect(operation).toHaveBeenCalledTimes(2);
  });

  it('clears the in-flight promise after a rejection', async () => {
    const operation = vi
      .fn<() => Promise<string>>()
      .mockRejectedValueOnce(new Error('failed'))
      .mockResolvedValueOnce('recovered');
    const run = singleFlight(operation);

    await expect(run()).rejects.toThrow('failed');
    await expect(run()).resolves.toBe('recovered');
    expect(operation).toHaveBeenCalledTimes(2);
  });
});

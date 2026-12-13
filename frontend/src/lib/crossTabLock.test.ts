import { afterEach, describe, expect, it } from 'vitest';
import { withCrossTabLock } from './crossTabLock';

const originalLocks = Object.getOwnPropertyDescriptor(navigator, 'locks');

function installLocks(value: unknown): void {
  Object.defineProperty(navigator, 'locks', {
    configurable: true,
    value,
  });
}

afterEach(() => {
  if (originalLocks) {
    Object.defineProperty(navigator, 'locks', originalLocks);
  } else {
    Reflect.deleteProperty(navigator, 'locks');
  }
});

describe('withCrossTabLock', () => {
  it('serialises tasks sharing the same lock name', async () => {
    const events: string[] = [];
    let tail: Promise<unknown> = Promise.resolve();

    installLocks({
      request: (
        _name: string,
        _options: LockOptions,
        callback: () => Promise<unknown>,
      ) => {
        const run = tail.then(async () => {
          events.push('lock-start');
          try {
            return await callback();
          } finally {
            events.push('lock-end');
          }
        });
        tail = run.then(
          () => undefined,
          () => undefined,
        );
        return run;
      },
    } as unknown as LockManager);

    const first = withCrossTabLock('secureauth.refresh', async () => {
      events.push('first-start');
      await Promise.resolve();
      events.push('first-end');
    });
    const second = withCrossTabLock('secureauth.refresh', async () => {
      events.push('second-start');
      events.push('second-end');
    });

    await Promise.all([first, second]);

    expect(events).toEqual([
      'lock-start',
      'first-start',
      'first-end',
      'lock-end',
      'lock-start',
      'second-start',
      'second-end',
      'lock-end',
    ]);
  });

  it('runs the task directly when the Web Locks API is unavailable', async () => {
    Reflect.deleteProperty(navigator, 'locks');

    await expect(
      withCrossTabLock('secureauth.refresh', async () => 'ran'),
    ).resolves.toBe('ran');
  });

  it('falls back if the lock manager rejects before invoking the task', async () => {
    installLocks({
      request: () => Promise.reject(new Error('lock manager unavailable')),
    } as unknown as LockManager);

    await expect(
      withCrossTabLock('secureauth.refresh', async () => 'ran'),
    ).resolves.toBe('ran');
  });

  it('propagates a task error instead of retrying it outside the lock', async () => {
    installLocks({
      request: (
        _name: string,
        _options: LockOptions,
        callback: () => Promise<unknown>,
      ) => callback(),
    } as unknown as LockManager);

    await expect(
      withCrossTabLock('secureauth.refresh', async () => {
        throw new Error('task failed');
      }),
    ).rejects.toThrow('task failed');
  });
});

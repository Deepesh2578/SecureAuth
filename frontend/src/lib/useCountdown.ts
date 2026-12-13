import { useEffect, useState } from 'react';

export interface Countdown {
  remainingMs: number;
  expired: boolean;
}

/** Ticks once per second while mounted. */
export function useCountdown(target: string | null | undefined): Countdown {
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    if (!target) {
      return;
    }
    const timer = window.setInterval(() => setNow(Date.now()), 1_000);
    return () => window.clearInterval(timer);
  }, [target]);

  if (!target) {
    return { remainingMs: 0, expired: false };
  }

  const targetMs = new Date(target).getTime();
  if (Number.isNaN(targetMs)) {
    return { remainingMs: 0, expired: true };
  }

  const remainingMs = Math.max(0, targetMs - now);
  return { remainingMs, expired: remainingMs <= 0 };
}

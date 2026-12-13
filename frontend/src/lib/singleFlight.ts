/**
 * Runs an async operation at most once at a time. Concurrent callers share the same
 * promise, which prevents refresh-token rotation races inside one tab.
 */
export function singleFlight<T>(operation: () => Promise<T>): () => Promise<T> {
  let inFlight: Promise<T> | null = null;

  return () => {
    if (!inFlight) {
      inFlight = operation().finally(() => {
        inFlight = null;
      });
    }
    return inFlight;
  };
}

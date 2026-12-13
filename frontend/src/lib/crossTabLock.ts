/**
 * Serialises an operation across same-origin tabs when the Web Locks API is available.
 *
 * Refresh-token rotation is one-time-use. Without coordination, two tabs can present the
 * same cookie at the same time; one wins and the other is rejected. Holding a shared lock
 * lets the second tab wait for the first response (and its new cookie) before refreshing.
 *
 * Browsers without Web Locks, or non-secure contexts where the API is unavailable, fall
 * back to the previous per-tab behaviour. That is safe because the server also tolerates
 * concurrent rotation without clearing the winner's cookie.
 */
export async function withCrossTabLock<T>(
  name: string,
  task: () => Promise<T>,
): Promise<T> {
  if (typeof navigator === 'undefined' || !navigator.locks) {
    return task();
  }

  let taskStarted = false;
  try {
    return await navigator.locks.request(name, { mode: 'exclusive' }, () => {
      taskStarted = true;
      return task();
    });
  } catch (error) {
    // A failure before the callback runs means the lock manager itself was unavailable;
    // run the task without coordination. Once the task has started, propagate its error.
    if (!taskStarted) {
      return task();
    }
    throw error;
  }
}

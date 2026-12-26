import { useEffect, useRef, useState } from "react";

/**
 * Inactivity Auto-Lock Hook
 * -------------------------
 * Tracks user interaction events while the vault is unlocked.
 * When `timeoutMinutes` elapses with no activity, invokes `onLock()` to clear
 * decrypted passwords from Redux state and drop the in-memory encryption key.
 */
export function useAutoLock(
  enabled: boolean,
  timeoutMinutes: number,
  onLock: () => void
): { remainingSeconds: number; resetTimer: () => void } {
  const timeoutMs = Math.max(15_000, timeoutMinutes * 60_000);
  const deadlineRef = useRef<number>(Date.now() + timeoutMs);
  const onLockRef = useRef(onLock);
  const [remainingSeconds, setRemainingSeconds] = useState<number>(Math.ceil(timeoutMs / 1000));

  useEffect(() => {
    onLockRef.current = onLock;
  }, [onLock]);

  const resetTimer = () => {
    deadlineRef.current = Date.now() + timeoutMs;
    setRemainingSeconds(Math.ceil(timeoutMs / 1000));
  };

  useEffect(() => {
    if (!enabled) return;

    deadlineRef.current = Date.now() + timeoutMs;
    setRemainingSeconds(Math.ceil(timeoutMs / 1000));

    const activityEvents = ["mousemove", "keydown", "mousedown", "scroll", "touchstart"];
    const handleActivity = () => {
      deadlineRef.current = Date.now() + timeoutMs;
    };

    for (const evt of activityEvents) {
      window.addEventListener(evt, handleActivity, { passive: true });
    }

    const interval = window.setInterval(() => {
      const remainingMs = deadlineRef.current - Date.now();
      if (remainingMs <= 0) {
        setRemainingSeconds(0);
        onLockRef.current();
      } else {
        setRemainingSeconds(Math.ceil(remainingMs / 1000));
      }
    }, 1000);

    return () => {
      window.clearInterval(interval);
      for (const evt of activityEvents) {
        window.removeEventListener(evt, handleActivity);
      }
    };
  }, [enabled, timeoutMs]);

  return { remainingSeconds, resetTimer };
}

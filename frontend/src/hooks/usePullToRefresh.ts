import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import type { RefObject } from 'react';

export type PullPhase = 'idle' | 'pull' | 'release' | 'refreshing';

export const PULL_THRESHOLD = 76;
/** Height the spinner stays at while the refresh request is in flight. */
export const PULL_HOLD = 88;
/** Keep the spinner visibly rotating even when the API responds instantly. */
export const MIN_REFRESH_MS = 1100;
const MAX_PULL = 112;
const TOUCH_RESISTANCE = 0.5;
const WHEEL_RESISTANCE = 0.5;
const WHEEL_IDLE_MS = 180;

function pageAtTop(): boolean {
  const scrollTop = window.scrollY || document.documentElement.scrollTop || 0;
  return scrollTop <= 0;
}

interface UsePullToRefreshOptions {
  containerRef: RefObject<HTMLElement | null>;
  onRefresh: () => void;
  refreshing: boolean;
  disabled?: boolean;
}

interface PullToRefreshState {
  pullDistance: number;
  phase: PullPhase;
}

/**
 * Gmail-style pull-to-refresh for touch screens and desktop trackpads/mice.
 *
 * - Touch: single-finger drag down while the page is at the top.
 * - Desktop: negative wheel/overscroll deltaY while the page is at the top
 *   (two-finger trackpad swipe down). The native listener is non-passive so
 *   browser overscroll bounce/back navigation can be suppressed while pulling.
 * - The refreshing spinner is held for at least MIN_REFRESH_MS so fast API
 *   responses still give clear, smooth feedback.
 */
export function usePullToRefresh({
  containerRef,
  onRefresh,
  refreshing,
  disabled = false,
}: UsePullToRefreshOptions): PullToRefreshState {
  const [pullDistance, setPullDistance] = useState(0);
  const [phase, setPhase] = useState<PullPhase>('idle');
  const phaseRef = useRef<PullPhase>('idle');
  const distanceRef = useRef(0);
  const onRefreshRef = useRef(onRefresh);
  const disabledRef = useRef(disabled);
  const refreshingRef = useRef(refreshing);
  const refreshStartedAtRef = useRef(0);
  const touchStartRef = useRef<{ x: number; y: number } | null>(null);
  const idleTimerRef = useRef<number | null>(null);
  const finishTimerRef = useRef<number | null>(null);

  // Layout effects keep refs fresh synchronously after commit so native
  // wheel/touch listeners never see stale flags between paint and effect flush.
  useLayoutEffect(() => {
    onRefreshRef.current = onRefresh;
  }, [onRefresh]);

  useLayoutEffect(() => {
    disabledRef.current = disabled;
  }, [disabled]);

  useLayoutEffect(() => {
    refreshingRef.current = refreshing;
  }, [refreshing]);

  const clearIdleTimer = useCallback(() => {
    if (idleTimerRef.current !== null) {
      window.clearTimeout(idleTimerRef.current);
      idleTimerRef.current = null;
    }
  }, []);

  const clearFinishTimer = useCallback(() => {
    if (finishTimerRef.current !== null) {
      window.clearTimeout(finishTimerRef.current);
      finishTimerRef.current = null;
    }
  }, []);

  const setPull = useCallback((nextPhase: PullPhase, nextDistance: number) => {
    phaseRef.current = nextPhase;
    distanceRef.current = nextDistance;
    setPhase(nextPhase);
    setPullDistance(nextDistance);
  }, []);

  const collapse = useCallback(() => {
    clearIdleTimer();
    clearFinishTimer();
    if (phaseRef.current !== 'refreshing') {
      setPull('idle', 0);
    }
  }, [clearFinishTimer, clearIdleTimer, setPull]);

  const finishPullRefresh = useCallback(() => {
    if (phaseRef.current !== 'refreshing' || refreshingRef.current) {
      return;
    }
    const elapsed = Date.now() - refreshStartedAtRef.current;
    if (elapsed < MIN_REFRESH_MS) {
      clearFinishTimer();
      finishTimerRef.current = window.setTimeout(
        () => {
          finishTimerRef.current = null;
          if (phaseRef.current === 'refreshing' && !refreshingRef.current) {
            setPull('idle', 0);
          }
        },
        MIN_REFRESH_MS - elapsed,
      );
      return;
    }
    setPull('idle', 0);
  }, [clearFinishTimer, setPull]);

  const beginRefresh = useCallback(() => {
    clearIdleTimer();
    if (phaseRef.current === 'refreshing' || disabledRef.current) {
      return;
    }
    refreshStartedAtRef.current = Date.now();
    clearFinishTimer();
    setPull('refreshing', PULL_HOLD);
    onRefreshRef.current();
  }, [clearFinishTimer, clearIdleTimer, setPull]);

  // When the parent finishes the request, snap the spinner back up — but only
  // after the minimum spin time so the motion is never a one-frame flash.
  useEffect(() => {
    refreshingRef.current = refreshing;
    if (!refreshing) {
      finishPullRefresh();
    }
  }, [refreshing, finishPullRefresh]);

  useEffect(() => {
    const element = containerRef.current;
    if (!element) {
      return undefined;
    }

    const scheduleWheelCollapse = () => {
      clearIdleTimer();
      idleTimerRef.current = window.setTimeout(() => {
        idleTimerRef.current = null;
        if (phaseRef.current === 'pull' || phaseRef.current === 'release') {
          setPull('idle', 0);
        }
      }, WHEEL_IDLE_MS);
    };

    const handleWheel = (event: WheelEvent) => {
      if (disabledRef.current || phaseRef.current === 'refreshing' || event.ctrlKey) {
        return;
      }
      if (!pageAtTop() || event.deltaY >= 0) {
        if (phaseRef.current === 'pull' || phaseRef.current === 'release') {
          collapse();
        }
        return;
      }
      if (Math.abs(event.deltaY) < 0.5) {
        return;
      }
      // At the top of the mailbox: a downward two-finger swipe is an upward
      // wheel delta. Intercept it instead of letting the browser bounce.
      event.preventDefault();
      const next = Math.min(
        MAX_PULL,
        distanceRef.current + -event.deltaY * WHEEL_RESISTANCE,
      );
      if (next >= PULL_THRESHOLD) {
        // Show the full "release" state for a beat before starting refresh.
        setPull('release', Math.min(MAX_PULL, next));
        clearIdleTimer();
        idleTimerRef.current = window.setTimeout(() => {
          idleTimerRef.current = null;
          if (phaseRef.current === 'release') {
            beginRefresh();
          }
        }, 120);
        return;
      }
      setPull('pull', next);
      scheduleWheelCollapse();
    };

    const handleTouchStart = (event: TouchEvent) => {
      if (
        disabledRef.current ||
        phaseRef.current === 'refreshing' ||
        event.touches.length !== 1 ||
        !pageAtTop()
      ) {
        touchStartRef.current = null;
        return;
      }
      const touch = event.touches[0];
      touchStartRef.current = { x: touch.clientX, y: touch.clientY };
      clearIdleTimer();
    };

    const handleTouchMove = (event: TouchEvent) => {
      const start = touchStartRef.current;
      if (!start || disabledRef.current || phaseRef.current === 'refreshing') {
        return;
      }
      const touch = event.touches[0];
      if (!touch) {
        return;
      }
      const deltaY = touch.clientY - start.y;
      const deltaX = touch.clientX - start.x;
      if (!pageAtTop() || deltaY <= 0 || Math.abs(deltaX) > Math.abs(deltaY)) {
        touchStartRef.current = null;
        collapse();
        return;
      }
      event.preventDefault();
      const next = Math.min(MAX_PULL, deltaY * TOUCH_RESISTANCE);
      setPull(next >= PULL_THRESHOLD ? 'release' : 'pull', next);
    };

    const handleTouchEnd = () => {
      if (!touchStartRef.current) {
        return;
      }
      touchStartRef.current = null;
      if (distanceRef.current >= PULL_THRESHOLD) {
        beginRefresh();
      } else {
        collapse();
      }
    };

    element.addEventListener('wheel', handleWheel, { passive: false });
    element.addEventListener('touchstart', handleTouchStart, { passive: true });
    element.addEventListener('touchmove', handleTouchMove, { passive: false });
    element.addEventListener('touchend', handleTouchEnd);
    element.addEventListener('touchcancel', handleTouchEnd);
    return () => {
      element.removeEventListener('wheel', handleWheel);
      element.removeEventListener('touchstart', handleTouchStart);
      element.removeEventListener('touchmove', handleTouchMove);
      element.removeEventListener('touchend', handleTouchEnd);
      element.removeEventListener('touchcancel', handleTouchEnd);
      clearIdleTimer();
      clearFinishTimer();
    };
  }, [
    beginRefresh,
    clearFinishTimer,
    clearIdleTimer,
    collapse,
    containerRef,
    setPull,
  ]);

  return { pullDistance, phase };
}

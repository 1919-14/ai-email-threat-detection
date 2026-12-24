import { RefreshCw } from 'lucide-react';
import type { PullPhase } from '../hooks/usePullToRefresh';
import { PULL_THRESHOLD } from '../hooks/usePullToRefresh';

interface PullRefreshIndicatorProps {
  distance: number;
  phase: PullPhase;
}

/** Circular sketch-styled spinner that slides out from the top of the inbox. */
export function PullRefreshIndicator({ distance, phase }: PullRefreshIndicatorProps) {
  const visible = phase !== 'idle' && distance > 0;
  const progress = Math.min(1, distance / PULL_THRESHOLD);
  const label =
    phase === 'refreshing'
      ? 'Refreshing mail…'
      : phase === 'release'
        ? 'Release to refresh'
        : 'Pull to refresh';
  const showLabel = phase === 'release' || phase === 'refreshing';

  // Smooth spring-like expansion; while dragging/pulling we ease every step so
  // wheel ticks and touch moves never jump.
  const transition =
    phase === 'pull' || phase === 'release'
      ? 'height 90ms linear'
      : 'height 260ms cubic-bezier(0.22, 1, 0.36, 1)';

  return (
    <div
      data-testid="pull-refresh-indicator"
      data-phase={phase}
      aria-hidden={!visible}
      style={{
        height: visible ? distance : 0,
        transition,
      }}
      className="flex items-start justify-center overflow-hidden"
    >
      {visible && (
        <div
          role="status"
          aria-live="polite"
          aria-label={label}
          className="flex flex-col items-center gap-0.5 pb-1"
        >
          <span
            data-testid="pull-refresh-spinner"
            className="inline-flex h-11 w-11 items-center justify-center border-[3px] border-pencil bg-white text-ballpoint shadow-sketch-sm"
            style={{
              borderRadius: '60% 40% 55% 45% / 45% 55% 40% 60%',
              transform: phase === 'refreshing' ? undefined : `scale(${0.55 + progress * 0.45})`,
              opacity: phase === 'refreshing' ? 1 : 0.55 + progress * 0.45,
              transition: 'transform 120ms ease-out, opacity 120ms ease-out',
            }}
          >
            <RefreshCw
              size={22}
              strokeWidth={3}
              aria-hidden="true"
              className={phase === 'refreshing' ? 'aetd-pull-spin' : undefined}
              style={
                phase === 'refreshing'
                  ? undefined
                  : { transform: `rotate(${Math.round(progress * 180)}deg)` }
              }
            />
          </span>
          {showLabel && (
            <span className="font-body text-sm leading-5 text-pencil/70">{label}</span>
          )}
        </div>
      )}
    </div>
  );
}

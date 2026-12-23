import type { RiskLevel } from '../types';
import { wobblySm } from '../theme/tokens';

const RISK_STYLES: Record<RiskLevel, string> = {
  low: 'border-ballpoint bg-white text-ballpoint',
  medium: 'border-pencil bg-postit text-pencil',
  high: 'border-marker bg-white text-marker',
  critical: 'border-pencil bg-marker text-white',
};

const RISK_LABELS: Record<RiskLevel, string> = {
  low: 'Low risk',
  medium: 'Medium risk',
  high: 'High risk',
  critical: 'Critical risk',
};

interface RiskBadgeProps {
  level: RiskLevel;
  score?: number;
  className?: string;
}

/** Sticky-note risk badge using only the hand-drawn palette (blue/yellow/red). */
export function RiskBadge({ level, score, className = '' }: RiskBadgeProps) {
  const critical = level === 'critical';
  return (
    <span
      data-risk-level={level}
      className={`inline-flex -rotate-1 items-center gap-2 border-2 px-3 py-1 shadow-sketch-sm ${
        critical ? 'border-dashed' : ''
      } ${RISK_STYLES[level]} ${className}`}
      style={{ borderRadius: wobblySm }}
    >
      <span className="font-heading text-lg leading-none">{RISK_LABELS[level]}</span>
      {typeof score === 'number' && (
        <span className="font-body text-base leading-none">score {score.toFixed(1)}</span>
      )}
    </span>
  );
}

import type { ReactNode } from 'react';
import { wobblySm } from '../theme/tokens';

interface StickyTagProps {
  children: ReactNode;
  className?: string;
}

/** Post-it yellow sticky-note label. */
export function StickyTag({ children, className = '' }: StickyTagProps) {
  return (
    <span
      className={`inline-block -rotate-1 border-2 border-pencil bg-postit px-3 py-1 font-body text-base text-pencil shadow-sketch-sm ${className}`}
      style={{ borderRadius: wobblySm }}
    >
      {children}
    </span>
  );
}

import type { HTMLAttributes, ReactNode } from 'react';
import { wobblyMd, wobblySm } from '../theme/tokens';

interface WobblyCardProps extends HTMLAttributes<HTMLDivElement> {
  children: ReactNode;
  decoration?: 'none' | 'tape' | 'tack';
  tone?: 'white' | 'postit';
}

/** Paper card with wobbly border, hard offset shadow and optional tape/tack decoration. */
export function WobblyCard({
  children,
  decoration = 'none',
  tone = 'white',
  className = '',
  style,
  ...rest
}: WobblyCardProps) {
  const toneClass = tone === 'postit' ? 'bg-postit' : 'bg-white';
  return (
    <div
      className={`relative border-2 border-pencil shadow-sketch-card transition-transform duration-100 ${toneClass} ${className}`}
      style={{ borderRadius: decoration === 'tape' ? wobblySm : wobblyMd, ...style }}
      {...rest}
    >
      {decoration === 'tape' && (
        <span
          aria-hidden="true"
          className="absolute -top-3 left-1/2 h-6 w-24 -translate-x-1/2 rotate-2 border border-pencil/20 bg-pencil/20"
        />
      )}
      {decoration === 'tack' && (
        <span
          aria-hidden="true"
          className="absolute -top-3 left-1/2 h-6 w-6 -translate-x-1/2 border-2 border-pencil bg-marker shadow-sketch-sm"
          style={{ borderRadius: '60% 40% 55% 45% / 45% 55% 40% 60%' }}
        />
      )}
      {children}
    </div>
  );
}

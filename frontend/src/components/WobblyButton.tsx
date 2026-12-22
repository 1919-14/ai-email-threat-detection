import type { ButtonHTMLAttributes } from 'react';
import { wobbly } from '../theme/tokens';

interface WobblyButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary';
}

/** Hand-drawn pill button: white/muted, red/blue on hover, presses flat on active. */
export function WobblyButton({
  variant = 'primary',
  className = '',
  style,
  type = 'button',
  ...rest
}: WobblyButtonProps) {
  const base =
    'inline-flex h-12 items-center justify-center gap-2 border-[3px] border-pencil px-6 font-body text-lg transition-transform duration-100 hover:rotate-1 hover:translate-x-[2px] hover:translate-y-[2px] active:translate-x-[4px] active:translate-y-[4px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ballpoint/40 disabled:cursor-not-allowed disabled:opacity-50';
  const variantClass =
    variant === 'primary'
      ? 'bg-white text-pencil shadow-sketch hover:bg-marker hover:text-white hover:shadow-sketch-sm active:shadow-none'
      : 'bg-muted text-pencil shadow-sketch hover:bg-ballpoint hover:text-white hover:shadow-sketch-sm active:shadow-none';

  return (
    <button
      type={type}
      className={`${base} ${variantClass} ${className}`}
      style={{ borderRadius: wobbly, ...style }}
      {...rest}
    />
  );
}

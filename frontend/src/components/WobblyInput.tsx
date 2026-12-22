import { useId } from 'react';
import type { InputHTMLAttributes } from 'react';
import { wobblySm } from '../theme/tokens';

interface WobblyInputProps extends InputHTMLAttributes<HTMLInputElement> {
  label: string;
  hint?: string;
}

/** Hand-drawn input: full white box, wobbly border, blue ballpoint focus ring. */
export function WobblyInput({ label, hint, className = '', style, ...rest }: WobblyInputProps) {
  const inputId = useId();
  const hintId = hint ? `${inputId}-hint` : undefined;
  return (
    <div className="flex flex-col gap-1">
      <label htmlFor={inputId} className="font-heading text-lg text-pencil">
        {label}
      </label>
      <input
        id={inputId}
        aria-describedby={hintId}
        className={`h-12 w-full border-2 border-pencil bg-white px-4 font-body text-lg text-pencil placeholder:text-pencil/40 focus:border-ballpoint focus:outline-none focus:ring-2 focus:ring-ballpoint/20 ${className}`}
        style={{ borderRadius: wobblySm, ...style }}
        {...rest}
      />
      {hint && (
        <span id={hintId} className="font-body text-sm text-pencil/60">
          {hint}
        </span>
      )}
    </div>
  );
}

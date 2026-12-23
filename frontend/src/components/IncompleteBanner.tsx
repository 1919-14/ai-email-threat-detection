import { AlertTriangle } from 'lucide-react';
import { wobblySm } from '../theme/tokens';

interface IncompleteBannerProps {
  className?: string;
}

/** Red correction-marker stamp shown whenever any analyzer failed or is missing. */
export function IncompleteBanner({ className = '' }: IncompleteBannerProps) {
  return (
    <div
      role="alert"
      className={`-rotate-1 border-[3px] border-dashed border-marker bg-white px-5 py-4 text-marker shadow-sketch ${className}`}
      style={{ borderRadius: wobblySm }}
    >
      <p className="flex items-center gap-2 font-heading text-2xl">
        <AlertTriangle size={26} strokeWidth={3} aria-hidden="true" />
        INCOMPLETE ANALYSIS
      </p>
      <p className="mt-1 font-body text-lg text-pencil/85">
        One or more analyzers failed or returned no result. This email is not cleared as safe.
      </p>
    </div>
  );
}

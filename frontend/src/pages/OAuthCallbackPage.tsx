import { useEffect, useRef, useState } from 'react';
import { AlertTriangle, ArrowLeft, Mail } from 'lucide-react';
import { ApiError, exchangeGoogleCode } from '../api';
import { WobblyButton } from '../components/WobblyButton';
import { WobblyCard } from '../components/WobblyCard';
import { parseHashRoute, safeNextPath } from '../routing';
import { wobblySm } from '../theme/tokens';
import type { Session } from './LoginPage';

interface OAuthCallbackPageProps {
  route: string;
  onLogin: (session: Session, next: string) => void;
  onCancel: () => void;
}

/** Handles the short-lived single-use exchange code returned by Google OAuth. */
export function OAuthCallbackPage({ route, onLogin, onCancel }: OAuthCallbackPageProps) {
  const parsed = parseHashRoute(route);
  const code = parsed.params.get('code');
  const errorParam = parsed.params.get('error');
  const next = safeNextPath(parsed.params.get('next'), '/inbox');
  const [error, setError] = useState<string | null>(() => {
    if (errorParam) {
      return 'Google sign-in was cancelled or denied. Please try again.';
    }
    if (!code) {
      return 'Google sign-in did not return a code. Please try again.';
    }
    return null;
  });
  const startedFor = useRef<string | null>(null);

  useEffect(() => {
    if (!code || errorParam || error) {
      return;
    }
    if (startedFor.current === code) {
      return;
    }
    startedFor.current = code;
    let active = true;
    exchangeGoogleCode(code)
      .then((payload) => {
        if (!active) {
          return;
        }
        onLogin({ token: payload.access_token, user: payload.user }, next);
      })
      .catch((caught: unknown) => {
        if (!active) {
          return;
        }
        if (caught instanceof ApiError) {
          setError(caught.message || 'Could not complete Google sign-in.');
        } else {
          setError('Could not complete Google sign-in. Please try again.');
        }
      });
    return () => {
      active = false;
    };
  }, [code, errorParam, error, next, onLogin]);

  return (
    <div className="flex min-h-screen items-center justify-center px-6 py-10 text-pencil">
      <WobblyCard decoration="tape" tone="postit" className="w-full max-w-lg p-6 md:p-8">
        <div className="flex items-center gap-3">
          <span
            className="flex h-12 w-12 -rotate-3 items-center justify-center border-[3px] border-pencil bg-white shadow-sketch"
            style={{ borderRadius: '60% 40% 55% 45% / 45% 55% 40% 60%' }}
          >
            <Mail strokeWidth={2.5} aria-hidden="true" />
          </span>
          <div>
            <p className="font-body text-sm uppercase tracking-wide text-ballpoint">MailSketch</p>
            <h1 className="font-heading text-3xl leading-tight">Signing you in</h1>
          </div>
        </div>

        {error ? (
          <div className="mt-5" aria-live="polite">
            <p
              role="alert"
              className="flex items-start gap-2 border-2 border-dashed border-marker bg-white px-3 py-2 font-body text-base text-marker"
              style={{ borderRadius: wobblySm }}
            >
              <AlertTriangle size={20} strokeWidth={2.5} aria-hidden="true" className="mt-0.5 shrink-0" />
              {error}
            </p>
            <WobblyButton type="button" variant="secondary" className="mt-4" onClick={onCancel}>
              <ArrowLeft size={20} strokeWidth={3} aria-hidden="true" />
              Back to sign in
            </WobblyButton>
          </div>
        ) : (
          <p role="status" className="mt-5 font-body text-lg text-pencil/80">
            Checking your Google sign-in and connecting your Gmail mailbox...
          </p>
        )}
      </WobblyCard>
    </div>
  );
}

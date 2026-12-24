import { useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { ArrowRight, Globe2, LogIn, Mail, ShieldCheck } from 'lucide-react';
import { ApiError, fetchGoogleLoginStatus, googleSignInUrl, loginRequest } from '../api';
import { StickyTag } from '../components/StickyTag';
import { WobblyButton } from '../components/WobblyButton';
import { WobblyCard } from '../components/WobblyCard';
import { WobblyInput } from '../components/WobblyInput';
import { wobblySm } from '../theme/tokens';
import type { User } from '../types';

export interface Session {
  token: string;
  user: User;
}

interface LoginPageProps {
  onLogin: (session: Session) => void;
  onGoogleSignIn?: () => void;
}

const analyzerNotes = [
  { name: 'Text', note: 'Wording, urgency and credential bait.' },
  { name: 'Link', note: 'Domains, look-alikes and anchor mismatches.' },
  { name: 'Image', note: 'Bytes, hidden payloads and fake extensions.' },
  { name: 'Document', note: 'Scripts, macros, executables and EICAR.' },
];

/** Sketchbook-cover login card with Google OAuth and owner/SOC password fallback. */
export function LoginPage({ onLogin, onGoogleSignIn }: LoginPageProps) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [googleConfigured, setGoogleConfigured] = useState<boolean | null>(null);

  useEffect(() => {
    let active = true;
    fetchGoogleLoginStatus()
      .then((payload) => {
        if (active) {
          setGoogleConfigured(payload.configured !== false);
        }
      })
      .catch(() => {
        // If the status probe is unreachable, keep the button usable and let /start explain.
        if (active) {
          setGoogleConfigured(true);
        }
      });
    return () => {
      active = false;
    };
  }, []);

  function handleGoogleSignIn() {
    if (onGoogleSignIn) {
      onGoogleSignIn();
      return;
    }
    window.location.assign(googleSignInUrl('/inbox'));
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const payload = await loginRequest(email.trim(), password);
      onLogin({ token: payload.access_token, user: payload.user });
    } catch (caught) {
      if (caught instanceof ApiError) {
        setError(
          caught.status === 401
            ? 'Invalid email or password'
            : caught.message,
        );
      } else {
        setError('Could not reach the API');
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen px-6 py-10 text-pencil">
      <header className="mx-auto flex max-w-5xl items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <span
            className="flex h-12 w-12 -rotate-3 items-center justify-center border-[3px] border-pencil bg-postit shadow-sketch"
            style={{ borderRadius: '60% 40% 55% 45% / 45% 55% 40% 60%' }}
          >
            <Mail strokeWidth={2.5} aria-hidden="true" />
          </span>
          <div>
            <p className="font-heading text-2xl leading-none">Email Threat Sketchbook</p>
            <p className="font-body text-sm text-pencil/70">
              AI-powered email forensics &middot; IIST Indore
            </p>
          </div>
        </div>
        <span className="hidden -rotate-2 border-2 border-dashed border-pencil px-3 py-1 font-body text-base md:inline-block">
          Secure mail inbox
        </span>
      </header>

      <main className="mx-auto mt-12 grid max-w-5xl items-center gap-12 pb-10 md:mt-16 md:grid-cols-2">
        <section>
          <StickyTag>Four analyzers, one score</StickyTag>
          <h1 className="mt-6 font-heading text-5xl leading-[1.05] md:text-6xl">
            Open the{' '}
            <br />
            casebook
            <span className="ml-2 inline-block -rotate-12 text-marker">!</span>
          </h1>
          <p className="mt-6 max-w-md font-body text-xl leading-relaxed text-pencil/85">
            Sign in to review every scored email, open the evidence behind the risk score, and
            catch the reports that came back incomplete.
          </p>

          <div className="mt-10 grid grid-cols-2 gap-4">
            {analyzerNotes.map((module, index) => (
              <div
                key={module.name}
                className={`border-2 border-dashed border-pencil/60 bg-white/70 px-4 py-3 ${
                  index % 2 === 0 ? 'rotate-1' : '-rotate-1'
                }`}
                style={{ borderRadius: '15px 225px 15px 255px / 255px 15px 225px 15px' }}
              >
                <p className="font-heading text-xl">{module.name}</p>
                <p className="font-body text-base leading-snug text-pencil/75">{module.note}</p>
              </div>
            ))}
          </div>
        </section>

        <section className="relative">
          <span
            aria-hidden="true"
            className="absolute -right-4 -top-8 hidden h-14 w-14 animate-bounce-gentle border-[3px] border-pencil bg-marker/80 md:block"
            style={{ borderRadius: '60% 40% 55% 45% / 45% 55% 40% 60%' }}
          />
          <WobblyCard decoration="tape" tone="postit" className="rotate-1 p-6 md:p-8">
            <div className="flex items-center gap-3">
              <ShieldCheck size={30} strokeWidth={2.5} aria-hidden="true" />
              <h2 className="font-heading text-3xl">Sign in to MailSketch</h2>
            </div>
            <p className="mt-2 font-body text-lg text-pencil/80">
              Use your Google account to open your inbox. Gmail is connected with Google OAuth
              &mdash; we never ask for your Gmail password or an app token.
            </p>

            <WobblyButton
              type="button"
              className="mt-5 w-full"
              disabled={googleConfigured === false}
              onClick={handleGoogleSignIn}
              data-testid="google-sign-in"
            >
              <Globe2 size={22} strokeWidth={2.5} aria-hidden="true" />
              Sign in with Google
            </WobblyButton>
            {googleConfigured === false && (
              <p
                role="status"
                className="mt-2 border-2 border-dashed border-pencil/50 bg-white/70 px-3 py-2 font-body text-sm text-pencil/75"
                style={{ borderRadius: wobblySm }}
              >
                Google sign-in is not configured on this server yet. The owner can use the
                password sign-in below.
              </p>
            )}

            <div className="my-5 flex items-center gap-3 font-body text-sm text-pencil/60">
              <span className="h-0.5 flex-1 bg-pencil/20" aria-hidden="true" />
              <span>or owner / SOC password</span>
              <span className="h-0.5 flex-1 bg-pencil/20" aria-hidden="true" />
            </div>

            <form className="flex flex-col gap-4" onSubmit={handleSubmit} aria-label="Owner sign in">
              <WobblyInput
                label="Email"
                type="email"
                name="email"
                autoComplete="username"
                placeholder="analyst@example.org"
                required
                value={email}
                onChange={(event) => setEmail(event.target.value)}
              />
              <WobblyInput
                label="Password"
                type="password"
                name="password"
                autoComplete="current-password"
                placeholder="Your password"
                required
                value={password}
                onChange={(event) => setPassword(event.target.value)}
              />
              <div aria-live="polite">
                {error && (
                  <p
                    role="alert"
                    className="border-2 border-dashed border-marker bg-white px-3 py-2 font-body text-lg text-marker"
                    style={{ borderRadius: '125px 10px 115px 10px / 10px 115px 10px 125px' }}
                  >
                    {error}
                  </p>
                )}
              </div>
              <WobblyButton type="submit" disabled={busy} className="mt-1 w-full">
                {busy ? 'Checking your badge...' : 'Sign in with password'}
                {busy ? (
                  <ArrowRight size={20} strokeWidth={3} aria-hidden="true" />
                ) : (
                  <LogIn size={20} strokeWidth={3} aria-hidden="true" />
                )}
              </WobblyButton>
            </form>
          </WobblyCard>
        </section>
      </main>

      <footer className="mx-auto mt-10 max-w-5xl border-t-2 border-dashed border-pencil/50 pt-6 font-body text-base text-pencil/70">
        Built by V S S K Sai Narayana, Sujeet Sahni and Sujeet Jaiswal &middot; Guide: Ms. Payal
        Sachdeva
      </footer>
    </div>
  );
}

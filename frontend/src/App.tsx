import { useCallback, useEffect, useState } from 'react';
import { Activity, ArrowRight, Mail, RefreshCw, ShieldCheck } from 'lucide-react';
import { StickyTag } from './components/StickyTag';
import { WobblyButton } from './components/WobblyButton';
import { WobblyCard } from './components/WobblyCard';

interface HealthResponse {
  status: 'ok' | 'degraded';
  service: string;
  version: string;
  dependencies: Record<string, 'ok' | 'unavailable' | 'not_configured'>;
}

type HealthState =
  | { kind: 'loading' }
  | { kind: 'ready'; data: HealthResponse }
  | { kind: 'error'; message: string };

const modules = [
  { name: 'Text', note: 'Laya picks apart wording, urgency and credential bait.' },
  { name: 'Link', note: 'DNS, page source and a screenshot check against the real login.' },
  { name: 'Image', note: 'Bytes, metadata and anything hidden after the picture ends.' },
  { name: 'Document', note: 'PDF scripts, macros, hash lookups and a no-network sandbox.' },
];

async function loadHealth(): Promise<HealthState> {
  try {
    const response = await fetch('/api/v1/health');
    if (!response.ok) {
      throw new Error(`API answered ${response.status}`);
    }
    const data = (await response.json()) as HealthResponse;
    return { kind: 'ready', data };
  } catch (error) {
    return {
      kind: 'error',
      message: error instanceof Error ? error.message : 'Could not reach the API',
    };
  }
}

export default function App() {
  const [health, setHealth] = useState<HealthState>({ kind: 'loading' });

  useEffect(() => {
    let active = true;
    void loadHealth().then((next) => {
      if (active) {
        setHealth(next);
      }
    });
    return () => {
      active = false;
    };
  }, []);

  const checkHealth = useCallback(() => {
    setHealth({ kind: 'loading' });
    void loadHealth().then(setHealth);
  }, []);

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
            <p className="font-body text-sm text-pencil/70">minor project · IIST Indore</p>
          </div>
        </div>
        <span className="hidden -rotate-2 border-2 border-dashed border-pencil px-3 py-1 font-body text-base md:inline-block">
          Phase 0 · wiring up
        </span>
      </header>

      <main className="mx-auto mt-16 grid max-w-5xl items-center gap-16 pb-10 md:mt-20 md:grid-cols-2">
        <section>
          <StickyTag>AI-powered email forensics</StickyTag>
          <h1 className="mt-6 font-heading text-5xl leading-[1.05] md:text-6xl">
            Every shady email
            <br />
            leaves a sketch
            <span className="ml-2 inline-block -rotate-12 text-marker">!</span>
          </h1>
          <p className="mt-6 max-w-md font-body text-xl leading-relaxed text-pencil/85">
            Connect a mailbox, pull every email apart, and let four dedicated analyzers check the
            text, links, images and documents. You get one risk score, the evidence behind it, and
            where it really came from.
          </p>
          <div className="mt-8 flex flex-wrap items-center gap-6">
            <WobblyButton onClick={checkHealth}>
              <RefreshCw size={20} strokeWidth={3} aria-hidden="true" />
              Check the wiring
              <ArrowRight size={20} strokeWidth={3} aria-hidden="true" />
            </WobblyButton>
            <svg
              aria-hidden="true"
              viewBox="0 0 120 60"
              className="hidden h-14 w-28 -rotate-6 text-pencil md:block"
            >
              <path
                d="M4 12 C 34 44, 66 48, 108 30"
                fill="none"
                stroke="currentColor"
                strokeWidth="3"
                strokeDasharray="8 7"
                strokeLinecap="round"
              />
              <path
                d="M96 20 L 110 30 L 94 40"
                fill="none"
                stroke="currentColor"
                strokeWidth="3"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </div>

          <div className="mt-12 grid grid-cols-2 gap-4">
            {modules.map((module, index) => (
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
              <h2 className="font-heading text-3xl">System check</h2>
            </div>
            <p className="mt-3 font-body text-lg text-pencil/80">
              Live status straight from the FastAPI service.
            </p>

            <div className="mt-6 border-t-2 border-dashed border-pencil/50 pt-5" aria-live="polite">
              {health.kind === 'loading' && (
                <p className="font-body text-xl">Knocking on the API door…</p>
              )}
              {health.kind === 'error' && (
                <div>
                  <p className="font-heading text-2xl text-marker">API is not answering</p>
                  <p className="mt-1 break-words font-body text-lg text-pencil/80">
                    {health.message}
                  </p>
                </div>
              )}
              {health.kind === 'ready' && (
                <div>
                  <p className="flex items-center gap-2 font-heading text-2xl">
                    <Activity size={24} strokeWidth={3} aria-hidden="true" />
                    API is {health.data.status === 'ok' ? 'healthy' : 'degraded'}
                  </p>
                  <p className="mt-1 font-body text-base text-pencil/70">
                    service {health.data.service} · v{health.data.version}
                  </p>
                  <ul className="mt-4 space-y-2">
                    {Object.entries(health.data.dependencies).map(([name, state]) => (
                      <li
                        key={name}
                        className="flex items-center justify-between border-b-2 border-dashed border-pencil/40 pb-1 font-body text-lg"
                      >
                        <span>{name}</span>
                        <span
                          className={
                            state === 'ok' || state === 'not_configured'
                              ? 'font-heading text-ballpoint'
                              : 'font-heading text-marker'
                          }
                        >
                          {state === 'not_configured' ? 'not set up yet' : state}
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          </WobblyCard>
        </section>
      </main>

      <footer className="mx-auto mt-10 max-w-5xl border-t-2 border-dashed border-pencil/50 pt-6 font-body text-base text-pencil/70">
        Built by V S S K Sai Narayana, Sujeet Sahni and Sujeet Jaiswal · Guide: Ms. Payal Sachdeva
      </footer>
    </div>
  );
}

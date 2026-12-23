import { useCallback, useEffect, useState } from 'react';
import { LogOut, Mail, User as UserIcon } from 'lucide-react';
import { WobblyButton } from './components/WobblyButton';
import { AdminPage } from './pages/AdminPage';
import { LoginPage } from './pages/LoginPage';
import type { Session } from './pages/LoginPage';
import { ReportDetailPage } from './pages/ReportDetailPage';
import { ReportListPage } from './pages/ReportListPage';
import { wobblyMd, wobblySm } from './theme/tokens';

const TOKEN_KEY = 'aetd.token';
const USER_KEY = 'aetd.user';

function loadSession(): Session | null {
  try {
    const token = window.localStorage.getItem(TOKEN_KEY);
    const rawUser = window.localStorage.getItem(USER_KEY);
    if (!token || !rawUser) {
      return null;
    }
    const parsed = JSON.parse(rawUser) as Session['user'];
    if (!parsed || typeof parsed.email !== 'string' || typeof parsed.name !== 'string') {
      return null;
    }
    return { token, user: parsed };
  } catch {
    return null;
  }
}

function saveSession(session: Session): void {
  try {
    window.localStorage.setItem(TOKEN_KEY, session.token);
    window.localStorage.setItem(USER_KEY, JSON.stringify(session.user));
  } catch {
    // Storage can be unavailable (private mode); the in-memory session still works.
  }
}

function clearStoredSession(): void {
  try {
    window.localStorage.removeItem(TOKEN_KEY);
    window.localStorage.removeItem(USER_KEY);
  } catch {
    // ignore storage errors on logout
  }
}

function currentRoute(): string {
  const raw = window.location.hash.replace(/^#/, '');
  return raw === '' ? '/reports' : raw;
}

function reportIdFromRoute(route: string): number | null {
  const match = /^\/reports\/(\d+)$/.exec(route);
  if (!match) {
    return null;
  }
  const parsed = Number(match[1]);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : null;
}

export default function App() {
  const [session, setSession] = useState<Session | null>(() => loadSession());
  const [route, setRoute] = useState<string>(() => currentRoute());

  useEffect(() => {
    const handleHashChange = () => setRoute(currentRoute());
    window.addEventListener('hashchange', handleHashChange);
    return () => window.removeEventListener('hashchange', handleHashChange);
  }, []);

  const navigate = useCallback((next: string) => {
    if (window.location.hash !== `#${next}`) {
      window.location.hash = next;
    }
    setRoute(next);
  }, []);

  const handleLogin = useCallback(
    (nextSession: Session) => {
      saveSession(nextSession);
      setSession(nextSession);
      navigate('/reports');
    },
    [navigate],
  );

  const handleSignOut = useCallback(() => {
    clearStoredSession();
    setSession(null);
    navigate('/login');
  }, [navigate]);

  const handleUnauthorized = useCallback(() => {
    clearStoredSession();
    setSession(null);
    setRoute('/login');
  }, []);

  if (!session) {
    return <LoginPage onLogin={handleLogin} />;
  }

  const reportId = reportIdFromRoute(route);
  const isAdminRoute = route === '/admin' || route.startsWith('/admin/');

  return (
    <div className="min-h-screen text-pencil">
      <div className="mx-auto max-w-5xl px-6 py-8">
        <header className="flex flex-wrap items-center justify-between gap-4">
          <button
            type="button"
            onClick={() => navigate('/reports')}
            className="flex items-center gap-3 text-left focus-visible:ring-2 focus-visible:ring-ballpoint/40"
            aria-label="Email Threat Sketchbook home"
          >
            <span
              className="flex h-12 w-12 -rotate-3 items-center justify-center border-[3px] border-pencil bg-postit shadow-sketch"
              style={{ borderRadius: '60% 40% 55% 45% / 45% 55% 40% 60%' }}
            >
              <Mail strokeWidth={2.5} aria-hidden="true" />
            </span>
            <span>
              <span className="block font-heading text-2xl leading-none">
                Email Threat Sketchbook
              </span>
              <span className="block font-body text-sm text-pencil/70">
                AI-powered email forensics &middot; IIST Indore
              </span>
            </span>
          </button>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={() => navigate('/reports')}
              aria-current={!isAdminRoute && reportId === null ? 'page' : undefined}
              className={`border-b-2 px-1 py-0.5 font-heading text-lg focus-visible:ring-2 focus-visible:ring-ballpoint/40 ${
                !isAdminRoute && reportId === null
                  ? 'border-ballpoint text-ballpoint'
                  : 'border-transparent hover:border-pencil'
              }`}
            >
              Reports
            </button>
            {session.user.role === 'admin' && (
              <button
                type="button"
                onClick={() => navigate('/admin')}
                aria-current={isAdminRoute ? 'page' : undefined}
                className={`border-b-2 px-1 py-0.5 font-heading text-lg focus-visible:ring-2 focus-visible:ring-ballpoint/40 ${
                  isAdminRoute
                    ? 'border-ballpoint text-ballpoint'
                    : 'border-transparent hover:border-pencil'
                }`}
              >
                Admin
              </button>
            )}
            <span
              className="inline-flex items-center gap-2 border-2 border-pencil bg-white px-3 py-1 font-body text-base shadow-sketch-sm"
              style={{ borderRadius: wobblySm }}
            >
              <UserIcon size={18} strokeWidth={2.5} aria-hidden="true" />
              <span className="hidden sm:inline">{session.user.name}</span>
              <span className="text-pencil/60">({session.user.role})</span>
            </span>
            <WobblyButton variant="secondary" className="h-11 px-4 text-base" onClick={handleSignOut}>
              <LogOut size={18} strokeWidth={3} aria-hidden="true" />
              Sign out
            </WobblyButton>
          </div>
        </header>

        <div className="mt-4 border-t-2 border-dashed border-pencil/40 pt-3">
          <span className="inline-block -rotate-1 font-body text-base text-pencil/65">
            Casebook open &middot; every failure shows INCOMPLETE, never safe
          </span>
        </div>

        <main className="mt-8 pb-12">
          {isAdminRoute ? (
            session.user.role === 'admin' ? (
              <AdminPage token={session.token} onUnauthorized={handleUnauthorized} />
            ) : (
              <div
                role="alert"
                className="border-2 border-dashed border-marker bg-white p-5 font-body text-lg text-marker shadow-sketch-card"
                style={{ borderRadius: wobblyMd }}
              >
                <p className="font-heading text-2xl">Admin access required</p>
                <p className="mt-1">
                  Your role ({session.user.role}) cannot open the admin desk.
                </p>
              </div>
            )
          ) : reportId !== null ? (
            <ReportDetailPage
              token={session.token}
              reportId={reportId}
              onBack={() => navigate('/reports')}
              onUnauthorized={handleUnauthorized}
            />
          ) : (
            <ReportListPage
              token={session.token}
              onSelect={(id) => navigate(`/reports/${id}`)}
              onUnauthorized={handleUnauthorized}
            />
          )}
        </main>

        <footer className="border-t-2 border-dashed border-pencil/50 pt-6 font-body text-base text-pencil/70">
          Built by V S S K Sai Narayana, Sujeet Sahni and Sujeet Jaiswal &middot; Guide: Ms. Payal
          Sachdeva
        </footer>
      </div>
    </div>
  );
}

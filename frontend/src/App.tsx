import { useCallback, useEffect, useState } from 'react';
import { Mail } from 'lucide-react';
import { MailLayout } from './components/MailLayout';
import { AdminPage } from './pages/AdminPage';
import { LoginPage } from './pages/LoginPage';
import type { Session } from './pages/LoginPage';
import { MailInboxPage } from './pages/MailInboxPage';
import { MailReaderPage } from './pages/MailReaderPage';
import { OAuthCallbackPage } from './pages/OAuthCallbackPage';
import { SettingsPage } from './pages/SettingsPage';
import { SocDashboardPage } from './pages/SocDashboardPage';
import {
  loadPreferences,
  savePreferences,
} from './theme/preferences';
import type { AppPreferences } from './theme/preferences';
import { ReportDetailPage } from './pages/ReportDetailPage';
import { ReportListPage } from './pages/ReportListPage';
import { TrustedSendersPage } from './pages/TrustedSendersPage';
import {
  emailIdFromRoute,
  isGoogleCallbackRoute,
  legacyReportIdFromRoute,
  parseHashRoute,
  safeNextPath,
} from './routing';
import { wobblyMd } from './theme/tokens';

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
  return raw === '' ? '/inbox' : raw;
}

export default function App() {
  const [session, setSession] = useState<Session | null>(() => loadSession());
  const [route, setRoute] = useState<string>(() => currentRoute());
  const [mailboxVersion, setMailboxVersion] = useState(0);
  const [preferences, setPreferences] = useState<AppPreferences>(() => loadPreferences());
  const handleMailboxChanged = useCallback(() => setMailboxVersion((value) => value + 1), []);
  const handlePreferencesChange = useCallback((next: AppPreferences) => {
    setPreferences(next);
    savePreferences(next);
  }, []);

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
    (nextSession: Session, next = '/inbox') => {
      saveSession(nextSession);
      setSession(nextSession);
      navigate(safeNextPath(next, '/inbox'));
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
    if (isGoogleCallbackRoute(route)) {
      return (
        <OAuthCallbackPage
          route={route}
          onLogin={(nextSession, next) => handleLogin(nextSession, next)}
          onCancel={() => navigate('/login')}
        />
      );
    }
    return <LoginPage onLogin={(nextSession) => handleLogin(nextSession, '/inbox')} />;
  }

  const routeParts = parseHashRoute(route);
  const path = routeParts.path;
  const emailId = emailIdFromRoute(route);
  const legacyReportId = legacyReportIdFromRoute(route);
  const isAdminRoute = path === '/admin' || path.startsWith('/admin/');
  const isSocRoute = path === '/soc' || path.startsWith('/soc/');
  const isLegacyReportsRoute = path === '/reports';

  return (
    <MailLayout
      token={session.token}
      user={session.user}
      route={route}
      navigate={navigate}
      onUnauthorized={handleUnauthorized}
      onSignOut={handleSignOut}
      refreshSignal={mailboxVersion}
      onMailboxChanged={handleMailboxChanged}
      theme={preferences.theme}
    >
      {isSocRoute ? (
        session.user.role === 'admin' ? (
          <SocDashboardPage
            token={session.token}
            navigate={navigate}
            onUnauthorized={handleUnauthorized}
          />
        ) : (
          <div
            role="alert"
            className="border-2 border-dashed border-marker bg-white p-5 font-body text-lg text-marker shadow-sketch-card"
            style={{ borderRadius: wobblyMd }}
          >
            <p className="font-heading text-2xl">SOC access required</p>
            <p className="mt-1">
              Your role ({session.user.role}) cannot open the SOC control room.
            </p>
          </div>
        )
      ) : isAdminRoute ? (
        session.user.role === 'admin' ? (
          <AdminPage
            token={session.token}
            onUnauthorized={handleUnauthorized}
            onNavigateExternal={(url) => window.location.assign(url)}
          />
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
      ) : emailId !== null ? (
        <MailReaderPage
          token={session.token}
          emailId={emailId}
          navigate={navigate}
          onUnauthorized={handleUnauthorized}
          onMailboxChanged={handleMailboxChanged}
          markReadOnOpen={preferences.markReadOnOpen}
        />
      ) : path === '/allowlist' ? (
        <TrustedSendersPage
          token={session.token}
          userEmail={session.user.email}
          onUnauthorized={handleUnauthorized}
        />
      ) : path === '/settings' ? (
        <SettingsPage
          user={session.user}
          preferences={preferences}
          onChange={handlePreferencesChange}
          navigate={navigate}
        />
      ) : legacyReportId !== null ? (
        <ReportDetailPage
          token={session.token}
          reportId={legacyReportId}
          onBack={() => navigate('/inbox')}
          onUnauthorized={handleUnauthorized}
        />
      ) : isLegacyReportsRoute ? (
        <ReportListPage
          token={session.token}
          onSelect={(id) => navigate(`/reports/${id}`)}
          onUnauthorized={handleUnauthorized}
        />
      ) : (
        <MailInboxPage
          token={session.token}
          route={route}
          navigate={navigate}
          onUnauthorized={handleUnauthorized}
          onMailboxChanged={handleMailboxChanged}
        />
      )}
      <footer className="mt-10 border-t-2 border-dashed border-pencil/50 pt-4 font-body text-base text-pencil/70">
        <span className="inline-flex items-center gap-2">
          <Mail size={16} strokeWidth={2.5} aria-hidden="true" />
          MailSketch &middot; Built by V S S K Sai Narayana, Sujeet Sahni and Sujeet Jaiswal &middot;
          Guide: Ms. Payal Sachdeva
        </span>
      </footer>
    </MailLayout>
  );
}

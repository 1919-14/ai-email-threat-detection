import { useCallback, useEffect, useRef, useState } from 'react';
import type { CSSProperties, FormEvent, ReactNode } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  Ban,
  BadgeCheck,
  Clock,
  FilePlus2,
  Folder,
  Inbox,
  LogOut,
  PenLine,
  RefreshCw,
  Search,
  Send,
  Settings as SettingsIcon,
  ShieldCheck,
  Star,
} from 'lucide-react';
import {
  ApiError,
  connectGmail,
  fetchFolders,
  fetchGmailStatus,
  syncGmailAccount,
} from '../api';
import { AnalyseMailModal } from './AnalyseMailModal';
import { ComposeModal } from './ComposeModal';
import { WobblyButton } from './WobblyButton';
import { WobblyCard } from './WobblyCard';
import { parseHashRoute } from '../routing';
import { themeCssVars } from '../theme/preferences';
import type { ShellTheme } from '../theme/preferences';
import { wobblyMd, wobblySm } from '../theme/tokens';
import type { FolderOut, GmailStatusOut, User } from '../types';

interface MailLayoutProps {
  token: string;
  user: User;
  route: string;
  navigate: (next: string) => void;
  onUnauthorized: () => void;
  onSignOut: () => void;
  children: ReactNode;
  onNavigateExternal?: (url: string) => void;
  refreshSignal?: number;
  onMailboxChanged?: () => void;
  theme?: ShellTheme;
}

const DEFAULT_FOLDERS: FolderOut[] = [
  { key: 'inbox', name: 'Inbox', label_name: null, count: 0, unread_count: 0 },
  { key: 'unverified', name: 'Unverified', label_name: null, count: 0, unread_count: 0 },
  { key: 'sent', name: 'Sent', label_name: 'SENT', count: 0, unread_count: 0 },
  { key: 'special_queue', name: 'Special Queue', label_name: 'Special-Queue', count: 0, unread_count: 0 },
  { key: 'verified', name: 'AI-Verified', label_name: 'AI-Verified', count: 0, unread_count: 0 },
  { key: 'quarantine', name: 'AI-Quarantine', label_name: 'AI-Quarantine', count: 0, unread_count: 0 },
  { key: 'spam', name: 'Spam', label_name: 'Spam', count: 0, unread_count: 0 },
];

const FOLDER_ICONS: Record<string, typeof Inbox> = {
  inbox: Inbox,
  unverified: Clock,
  sent: Send,
  special_queue: BadgeCheck,
  verified: ShieldCheck,
  quarantine: AlertOctagon,
  spam: Ban,
};

function folderIcon(key: string) {
  if (key.startsWith('custom:')) {
    return Folder;
  }
  return FOLDER_ICONS[key] ?? Folder;
}

/** Gmail-like consumer shell with the existing hand-drawn sketch theme. */
export function MailLayout({
  token,
  user,
  route,
  navigate,
  onUnauthorized,
  onSignOut,
  children,
  onNavigateExternal,
  refreshSignal = 0,
  onMailboxChanged,
  theme = 'contrast',
}: MailLayoutProps) {
  const parsed = parseHashRoute(route);
  const currentFolder = parsed.params.get('folder') || 'inbox';
  const currentSearch = parsed.params.get('q') || '';
  const gmailJustConnected = parsed.params.get('gmail') === 'connected';
  const onAllowlistPage = parsed.path === '/allowlist';
  const onAdminPage = parsed.path === '/admin';
  const onSocPage = parsed.path === '/soc' || parsed.path.startsWith('/soc/');
  const onSettingsPage = parsed.path === '/settings';
  const themeVars = themeCssVars(theme) as CSSProperties;
  const searchRef = useRef<HTMLInputElement>(null);
  const [folders, setFolders] = useState<FolderOut[] | null>(null);
  const [foldersError, setFoldersError] = useState<string | null>(null);
  const [gmail, setGmail] = useState<GmailStatusOut | null>(null);
  const [gmailError, setGmailError] = useState<string | null>(null);
  const [connectBusy, setConnectBusy] = useState(false);
  const [syncBusy, setSyncBusy] = useState(false);
  const [syncNotice, setSyncNotice] = useState<string | null>(null);
  const [composeOpen, setComposeOpen] = useState(false);
  const [analyseOpen, setAnalyseOpen] = useState(false);
  const [foldersReloadKey, setFoldersReloadKey] = useState(0);
  const autoSyncAttemptedFor = useRef<number | null>(null);
  const lastAutoQueueRef = useRef(0);
  const previousSyncingRef = useRef(false);

  useEffect(() => {
    let active = true;
    fetchFolders(token)
      .then((payload) => {
        if (active) {
          setFolders(payload);
          setFoldersError(null);
        }
      })
      .catch((caught: unknown) => {
        if (!active) {
          return;
        }
        if (caught instanceof ApiError && caught.status === 401) {
          onUnauthorized();
          return;
        }
        setFoldersError(caught instanceof Error ? caught.message : 'Could not load folders');
      });
    fetchGmailStatus(token)
      .then((payload) => {
        if (!active) {
          return;
        }
        setGmail(payload);
        setGmailError(null);
        const account = payload.accounts[0];
        if (
          payload.connected &&
          account &&
          autoSyncAttemptedFor.current !== account.account_id
        ) {
          autoSyncAttemptedFor.current = account.account_id;
          const lastSyncTime = account.last_sync ? new Date(account.last_sync).getTime() : 0;
          const stale = !lastSyncTime || Date.now() - lastSyncTime > 60_000;
          if (stale && account.sync_status !== 'syncing') {
            lastAutoQueueRef.current = Date.now();
            setSyncBusy(true);
            syncGmailAccount(token, account.account_id)
              .then((result) => {
                if (active) {
                  setSyncNotice(`Auto-syncing Gmail... (${result.status})`);
                }
              })
              .catch(() => {
                // Manual Sync now remains available if the queue is temporarily down.
              })
              .finally(() => {
                if (active) {
                  setSyncBusy(false);
                }
              });
          }
        }
      })
      .catch((caught: unknown) => {
        if (!active) {
          return;
        }
        if (caught instanceof ApiError && caught.status === 401) {
          onUnauthorized();
          return;
        }
        setGmailError(caught instanceof Error ? caught.message : 'Could not check Gmail status');
      });
    return () => {
      active = false;
    };
  }, [token, foldersReloadKey, refreshSignal, onUnauthorized]);

  const syncingAccount =
    gmail?.accounts.find(
      (account) => account.sync_status === 'syncing' || Boolean(account.sync_phase),
    ) ?? null;
  const syncing = syncingAccount !== null;
  const pendingAnalysis = gmail?.pending_analysis ?? 0;
  const analysingPhase = syncingAccount?.sync_phase === 'analysing';
  const syncTotal = syncingAccount?.sync_total ?? null;
  const syncProcessed = syncingAccount?.sync_processed ?? 0;
  const analysisTotal = syncingAccount?.analysis_total ?? null;
  const analysisProcessed = syncingAccount?.analysis_processed ?? 0;
  const progressDone = analysingPhase ? analysisProcessed : syncProcessed;
  const progressTotal = analysingPhase ? analysisTotal : syncTotal;
  const progressPercent =
    progressTotal && progressTotal > 0
      ? Math.min(100, Math.round((progressDone / progressTotal) * 100))
      : null;

  // While Gmail is connected: poll progress while syncing; otherwise check for new
  // replies every ~10 s and queue an incremental sync when the last sync is stale.
  useEffect(() => {
    if (!gmail?.connected) {
      previousSyncingRef.current = false;
      return;
    }
    let active = true;
    const poll = async () => {
      if (!active || document.visibilityState === 'hidden') {
        return;
      }
      try {
        const status = await fetchGmailStatus(token);
        if (!active) {
          return;
        }
        setGmail(status);
        setGmailError(null);
        const nowSyncing = status.accounts.some((account) => account.sync_status === 'syncing');
        if (previousSyncingRef.current && !nowSyncing) {
          setFoldersReloadKey((value) => value + 1);
          onMailboxChanged?.();
        }
        previousSyncingRef.current = nowSyncing;
        const account = status.accounts[0];
        if (account && account.sync_status !== 'syncing' && account.last_sync) {
          const lastSyncTime = new Date(account.last_sync).getTime();
          const now = Date.now();
          const stale = now - lastSyncTime > 20_000;
          if (stale && now - lastAutoQueueRef.current > 20_000) {
            lastAutoQueueRef.current = now;
            try {
              await syncGmailAccount(token, account.account_id);
            } catch {
              // Keep polling; manual Sync now remains available.
            }
          }
        }
      } catch (caught) {
        if (!active) {
          return;
        }
        if (caught instanceof ApiError && caught.status === 401) {
          onUnauthorized();
        }
      }
    };
    const interval = window.setInterval(() => void poll(), syncing ? 2000 : 10000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, [gmail?.connected, syncing, token, onUnauthorized, onMailboxChanged]);

  const visibleFolders = folders ?? DEFAULT_FOLDERS;

  const chooseFolder = useCallback(
    (folder: string) => {
      const params = new URLSearchParams();
      if (folder !== 'inbox') {
        params.set('folder', folder);
      }
      if (currentSearch) {
        params.set('q', currentSearch);
      }
      const qs = params.toString();
      navigate(qs ? `/inbox?${qs}` : '/inbox');
    },
    [navigate, currentSearch],
  );

  const submitSearch = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      const value = searchRef.current?.value.trim() ?? '';
      const params = new URLSearchParams();
      if (currentFolder !== 'inbox') {
        params.set('folder', currentFolder);
      }
      if (value) {
        params.set('q', value);
      }
      const qs = params.toString();
      navigate(qs ? `/inbox?${qs}` : '/inbox');
    },
    [navigate, currentFolder],
  );

  const handleMailboxChanged = useCallback(() => {
    setFoldersReloadKey((value) => value + 1);
    onMailboxChanged?.();
  }, [onMailboxChanged]);

  const handleConnectGmail = useCallback(async () => {
    setConnectBusy(true);
    setGmailError(null);
    setSyncNotice(null);
    try {
      const result = await connectGmail(token, '/inbox');
      if (onNavigateExternal) {
        onNavigateExternal(result.authorize_url);
      } else if (result.authorize_url) {
        window.location.assign(result.authorize_url);
      }
    } catch (caught) {
      if (caught instanceof ApiError && caught.status === 401) {
        onUnauthorized();
        return;
      }
      setGmailError(
        caught instanceof Error
          ? caught.message
          : 'Could not start Gmail connection. Check Google OAuth configuration.',
      );
    } finally {
      setConnectBusy(false);
    }
  }, [token, onNavigateExternal, onUnauthorized]);

  const handleSync = useCallback(async () => {
    const account = gmail?.accounts[0];
    if (!account) {
      return;
    }
    setSyncBusy(true);
    setSyncNotice(null);
    setGmailError(null);
    lastAutoQueueRef.current = Date.now();
    try {
      const result = await syncGmailAccount(token, account.account_id);
      setSyncNotice(`Sync ${result.status}. Refresh in a moment for new mail.`);
      setFoldersReloadKey((value) => value + 1);
    } catch (caught) {
      if (caught instanceof ApiError && caught.status === 401) {
        onUnauthorized();
        return;
      }
      setGmailError(caught instanceof Error ? caught.message : 'Could not queue Gmail sync');
    } finally {
      setSyncBusy(false);
    }
  }, [gmail, token, onUnauthorized]);

  return (
    <div
      data-testid="mail-layout"
      data-theme={theme}
      className="min-h-screen bg-[var(--shell-bg)] text-[var(--chrome-text)]"
      style={themeVars}
    >
      <header className="flex flex-wrap items-center gap-3 border-b-2 border-[var(--chrome-border)] bg-[var(--chrome-bg)] px-4 py-3 text-[var(--chrome-text)] shadow-sketch-card">
        <button
          type="button"
          onClick={() => navigate('/inbox')}
          className="flex items-center gap-2 focus-visible:ring-2 focus-visible:ring-ballpoint/40"
          aria-label="MailSketch home"
        >
          <img
            src="/favicon.svg"
            alt=""
            className="h-11 w-11 -rotate-3 rounded-xl shadow-sketch-sm"
          />
          <span className="font-heading text-2xl leading-none text-[var(--chrome-text)]">
            MailSketch
          </span>
        </button>

        <form
          className="order-3 flex min-w-[240px] flex-1 items-center gap-2 md:order-2"
          role="search"
          onSubmit={submitSearch}
        >
          <label htmlFor="mail-search" className="sr-only">
            Search mail
          </label>
          <div className="relative flex-1">
            <Search
              size={18}
              strokeWidth={2.5}
              aria-hidden="true"
              className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-[var(--chrome-muted)]"
            />
            <input
              key={currentSearch}
              ref={searchRef}
              id="mail-search"
              type="search"
              defaultValue={currentSearch}
              placeholder="Search mail by sender, subject or text"
              className="h-11 w-full border-2 border-[var(--chrome-border)] bg-[var(--chrome-input-bg)] pl-10 pr-3 font-body text-base text-[var(--chrome-text)] placeholder:text-[var(--chrome-muted)] focus:border-postit focus:outline-none focus:ring-2 focus:ring-postit/25"
              style={{ borderRadius: wobblySm }}
            />
          </div>
          <WobblyButton type="submit" variant="secondary" className="h-11 px-4 text-base">
            Search
          </WobblyButton>
        </form>

        <div className="order-2 ml-auto flex flex-wrap items-center gap-2 md:order-3">
          <span
            className="inline-flex items-center gap-2 border-2 border-[var(--chrome-border)] bg-[var(--chrome-input-bg)] px-3 py-1 font-body text-sm text-[var(--chrome-text)] shadow-sketch-sm"
            style={{ borderRadius: wobblySm }}
          >
            <span className="font-heading">{user.name || user.email}</span>
            <span className="text-[var(--chrome-muted)]">({user.role})</span>
          </span>
          {user.role === 'admin' && (
            <WobblyButton
              type="button"
              variant={onSocPage ? 'primary' : 'secondary'}
              className="h-10 px-3 text-sm"
              onClick={() => navigate(onSocPage ? '/inbox' : '/soc')}
              data-testid="soc-toggle"
            >
              {onSocPage ? (
                <Inbox size={16} strokeWidth={2.5} aria-hidden="true" />
              ) : (
                <ShieldCheck size={16} strokeWidth={2.5} aria-hidden="true" />
              )}
              {onSocPage ? 'Back to inbox' : 'SOC view'}
            </WobblyButton>
          )}
          {user.role === 'admin' && (
            <WobblyButton
              type="button"
              variant="secondary"
              className="h-10 px-3 text-sm"
              onClick={() => navigate('/admin')}
              aria-current={onAdminPage ? 'page' : undefined}
            >
              <ShieldCheck size={16} strokeWidth={2.5} aria-hidden="true" />
              Admin
            </WobblyButton>
          )}
          <WobblyButton
            type="button"
            variant="secondary"
            className="h-10 px-3 text-sm"
            onClick={onSignOut}
          >
            <LogOut size={16} strokeWidth={3} aria-hidden="true" />
            Sign out
          </WobblyButton>
        </div>
      </header>

      {(syncingAccount || pendingAnalysis > 0) && (
        <div
          role="status"
          aria-live="polite"
          data-testid="sync-progress-bar"
          data-phase={analysingPhase ? 'analysing' : 'syncing'}
          className="sticky top-0 z-30 border-b-2 border-[var(--chrome-border)] bg-[var(--chrome-bg)] px-4 py-2 text-[var(--chrome-text)] shadow-sketch-card"
        >
          <div className="mx-auto flex max-w-[1600px] flex-wrap items-center gap-2 font-body text-sm">
            <RefreshCw
              size={16}
              strokeWidth={2.5}
              aria-hidden="true"
              className="animate-spin"
            />
            <span>
              {syncingAccount
                ? analysingPhase && analysisTotal !== null
                  ? `Analysing mail from ${syncingAccount.address} ? ${analysisProcessed} of ${analysisTotal} analysed`
                  : syncTotal !== null && syncTotal > 0
                    ? `Syncing Gmail from ${syncingAccount.address} ? ${syncProcessed} of ${syncTotal} emails synced`
                    : `Syncing Gmail from ${syncingAccount.address} ? checking mailbox?`
                : `Analysing ${pendingAnalysis} email${pendingAnalysis === 1 ? '' : 's'}?`}
            </span>
            {progressPercent !== null && (
              <span className="ml-auto font-heading" data-testid="sync-progress-count">
                {progressPercent}%
              </span>
            )}
          </div>
          <div
            className="mt-1 h-2 w-full overflow-hidden rounded-full border border-[var(--chrome-border)] bg-[var(--chrome-input-bg)]"
            aria-hidden="true"
          >
            <div
              data-testid="sync-progress-fill"
              className={`h-full bg-postit transition-[width] duration-500 ${
                progressPercent !== null ? '' : 'animate-pulse'
              }`}
              style={{ width: progressPercent !== null ? `${progressPercent}%` : '35%' }}
            />
          </div>
        </div>
      )}

      <div className="flex min-h-[calc(100vh-72px)] flex-col md:flex-row">
        <aside className="w-full shrink-0 border-b-2 border-[var(--chrome-border)] bg-[var(--chrome-bg)] p-3 text-[var(--chrome-text)] md:w-64 md:border-b-0 md:border-r-2">
          <WobblyButton
            type="button"
            className="mb-4 w-full justify-start !border-white !bg-white !text-pencil"
            onClick={() => setComposeOpen(true)}
            data-testid="compose-button"
          >
            <PenLine size={20} strokeWidth={3} aria-hidden="true" />
            Compose
          </WobblyButton>

          <nav aria-label="Mail folders" className="grid gap-1.5">
            <button
              type="button"
              data-testid="folder-all"
              onClick={() => chooseFolder('all')}
              aria-current={currentFolder === 'all' ? 'page' : undefined}
              className={`flex h-11 items-center justify-between gap-2 border-2 px-3 text-left font-body text-base transition-transform duration-100 hover:-rotate-[0.4deg] focus-visible:ring-2 focus-visible:ring-postit/50 ${
                currentFolder === 'all'
                  ? 'border-pencil bg-postit text-pencil shadow-sketch-sm'
                  : 'border-transparent text-[var(--chrome-text)] hover:border-[var(--chrome-border)] hover:bg-[var(--chrome-hover)]'
              }`}
              style={{ borderRadius: wobblySm }}
            >
              <span className="flex min-w-0 items-center gap-2">
                <Search size={18} strokeWidth={2.5} aria-hidden="true" />
                <span className="truncate font-heading">All mail</span>
              </span>
              <span
                data-testid="unread-all"
                className="inline-flex min-w-6 justify-center border border-[var(--chrome-border)] px-1.5 text-sm"
                style={{ borderRadius: wobblySm }}
                title="Unread messages"
              >
                {visibleFolders.reduce(
                  (sum, item) =>
                    sum +
                    (item.key === 'sent'
                      ? 0
                      : (item.unread_count ?? item.count)),
                  0,
                )}
              </span>
            </button>
            {visibleFolders.map((folder) => {
              const Icon = folderIcon(folder.key);
              const active = currentFolder === folder.key;
              const unreadCount = folder.unread_count ?? folder.count;
              const badgeCount = folder.key === 'sent' ? folder.count : unreadCount;
              return (
                <button
                  key={folder.key}
                  type="button"
                  data-testid={`folder-${folder.key}`}
                  data-unread={unreadCount}
                  onClick={() => chooseFolder(folder.key)}
                  aria-current={active ? 'page' : undefined}
                  className={`flex h-11 items-center justify-between gap-2 border-2 px-3 text-left font-body text-base transition-transform duration-100 hover:-rotate-[0.4deg] focus-visible:ring-2 focus-visible:ring-postit/50 ${
                    active
                      ? 'border-pencil bg-postit text-pencil shadow-sketch-sm'
                      : 'border-transparent text-[var(--chrome-text)] hover:border-[var(--chrome-border)] hover:bg-[var(--chrome-hover)]'
                  }`}
                  style={{ borderRadius: wobblySm }}
                >
                  <span className="flex min-w-0 items-center gap-2">
                    <Icon size={18} strokeWidth={2.5} aria-hidden="true" />
                    <span className="truncate font-heading">{folder.name}</span>
                  </span>
                  <span
                    data-testid={`unread-${folder.key}`}
                    title={
                      folder.key === 'sent'
                        ? `${badgeCount} sent message(s)`
                        : `${unreadCount} unread of ${folder.count}`
                    }
                    className={`inline-flex min-w-6 justify-center border px-1.5 text-sm ${
                      badgeCount > 0
                        ? 'border-ballpoint bg-[#dbe7ff] font-heading text-[#17335f]'
                        : active
                          ? 'border-pencil/30 text-pencil/50'
                          : 'border-[var(--chrome-border)] text-[var(--chrome-muted)]'
                    }`}
                    style={{ borderRadius: wobblySm }}
                  >
                    {badgeCount}
                  </span>
                </button>
              );
            })}
          </nav>
          {foldersError && (
            <p role="alert" className="mt-3 font-body text-sm text-marker">
              {foldersError}
            </p>
          )}

          <nav
            aria-label="Mail tools"
            className="mt-4 grid gap-1.5 border-t-2 border-dashed border-[var(--chrome-border)] pt-3"
          >
            <button
              type="button"
              data-testid="analyse-custom-mail"
              onClick={() => setAnalyseOpen(true)}
              className="flex h-11 items-center gap-2 border-2 border-transparent px-3 text-left font-body text-base text-[var(--chrome-text)] transition-transform duration-100 hover:-rotate-[0.4deg] hover:border-[var(--chrome-border)] hover:bg-[var(--chrome-hover)] focus-visible:ring-2 focus-visible:ring-postit/50"
              style={{ borderRadius: wobblySm }}
            >
              <FilePlus2 size={18} strokeWidth={2.5} aria-hidden="true" />
              <span className="font-heading">Analyse custom mail</span>
            </button>
            <button
              type="button"
              data-testid="trusted-senders-link"
              onClick={() => navigate('/allowlist')}
              aria-current={onAllowlistPage ? 'page' : undefined}
              className={`flex h-11 items-center gap-2 border-2 px-3 text-left font-body text-base transition-transform duration-100 hover:-rotate-[0.4deg] focus-visible:ring-2 focus-visible:ring-postit/50 ${
                onAllowlistPage
                  ? 'border-pencil bg-postit text-pencil shadow-sketch-sm'
                  : 'border-transparent text-[var(--chrome-text)] hover:border-[var(--chrome-border)] hover:bg-[var(--chrome-hover)]'
              }`}
              style={{ borderRadius: wobblySm }}
            >
              <Star size={18} strokeWidth={2.5} aria-hidden="true" />
              <span className="font-heading">Trusted senders</span>
            </button>
            <button
              type="button"
              data-testid="settings-link"
              onClick={() => navigate('/settings')}
              aria-current={onSettingsPage ? 'page' : undefined}
              className={`flex h-11 items-center gap-2 border-2 px-3 text-left font-body text-base transition-transform duration-100 hover:-rotate-[0.4deg] focus-visible:ring-2 focus-visible:ring-postit/50 ${
                onSettingsPage
                  ? 'border-pencil bg-postit text-pencil shadow-sketch-sm'
                  : 'border-transparent text-[var(--chrome-text)] hover:border-[var(--chrome-border)] hover:bg-[var(--chrome-hover)]'
              }`}
              style={{ borderRadius: wobblySm }}
            >
              <SettingsIcon size={18} strokeWidth={2.5} aria-hidden="true" />
              <span className="font-heading">Settings</span>
            </button>
          </nav>

          <div className="mt-6 border-t-2 border-dashed border-[var(--chrome-border)] pt-3">
            {gmail === null && !gmailError && (
              <p role="status" className="font-body text-sm text-[var(--chrome-muted)]">
                Checking Gmail...
              </p>
            )}
            {gmailError && (
              <p role="alert" className="font-body text-sm text-[#ff8a8a]">
                {gmailError}
              </p>
            )}
            {gmail && !gmail.connected && (
              <WobblyCard tone="postit" className="p-3 !text-pencil">
                <p className="font-heading text-lg text-pencil">Connect Gmail</p>
                <p className="mt-1 font-body text-sm text-pencil/80">
                  Sync your inbox and keep Gmail labels in step with quarantine and Special Queue.
                </p>
                <WobblyButton
                  type="button"
                  className="mt-3 h-10 w-full px-3 text-base !text-pencil"
                  disabled={connectBusy}
                  onClick={() => void handleConnectGmail()}
                  data-testid="gmail-connect-button"
                >
                  {connectBusy ? 'Opening Google...' : 'Connect Gmail with Google'}
                </WobblyButton>
              </WobblyCard>
            )}
            {gmail && gmail.connected && (
              <div data-testid="gmail-connected" className="grid gap-2 font-body text-sm">
                <p className="flex items-center gap-2 font-heading text-base text-[var(--chrome-accent)]">
                  <BadgeCheck size={18} strokeWidth={2.5} aria-hidden="true" />
                  Gmail connected
                </p>
                <p className="break-all text-[var(--chrome-text)]">
                  {gmail.accounts[0]?.address}
                </p>
                {gmail.accounts[0]?.sync_status === 'error' && (
                  <p role="alert" className="text-[#ff8a8a]">
                    Last sync had trouble: {gmail.accounts[0]?.last_error || 'unknown error'}
                  </p>
                )}
                <WobblyButton
                  type="button"
                  variant="secondary"
                  className="h-10 px-3 text-sm"
                  disabled={syncBusy}
                  onClick={() => void handleSync()}
                >
                  <RefreshCw size={16} strokeWidth={2.5} aria-hidden="true" />
                  {syncBusy ? 'Queuing sync...' : 'Sync now'}
                </WobblyButton>
                {syncNotice && (
                  <p role="status" className="text-[var(--chrome-accent)]">
                    {syncNotice}
                  </p>
                )}
              </div>
            )}
          </div>

          <p className="mt-5 flex items-start gap-2 font-body text-xs text-[var(--chrome-muted)]">
            <AlertTriangle size={14} strokeWidth={2.5} aria-hidden="true" className="mt-0.5 shrink-0" />
            Sketchbook layout — links stay non-clickable and emails show as plain text.
          </p>
        </aside>

        <main
          data-testid="mail-content-pane"
          className="m-2 min-w-0 flex-1 border-2 border-pencil bg-paper p-3 text-pencil shadow-sketch-lg md:m-4 md:p-6"
          style={{ borderRadius: wobblyMd }}
        >
          {gmailJustConnected && (
            <p
              role="status"
              data-testid="gmail-connected-notice"
              className="mb-4 border-2 border-dashed border-ballpoint bg-white px-3 py-2 font-body text-base text-ballpoint"
              style={{ borderRadius: wobblySm }}
            >
              Gmail connected. New mail will sync automatically and keep Gmail labels in step.
            </p>
          )}
          {children}
        </main>
      </div>

      {composeOpen && (
        <ComposeModal
          token={token}
          mode="compose"
          onClose={() => setComposeOpen(false)}
          onUnauthorized={onUnauthorized}
          onSent={handleMailboxChanged}
        />
      )}
      {analyseOpen && (
        <AnalyseMailModal
          token={token}
          onClose={() => setAnalyseOpen(false)}
          onUnauthorized={onUnauthorized}
          onUploaded={handleMailboxChanged}
        />
      )}
    </div>
  );
}

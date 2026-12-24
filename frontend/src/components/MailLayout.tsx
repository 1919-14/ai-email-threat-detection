import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  Ban,
  BadgeCheck,
  Folder,
  Inbox,
  LogOut,
  Mail,
  PenLine,
  RefreshCw,
  Search,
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
import { ComposeModal } from './ComposeModal';
import { WobblyButton } from './WobblyButton';
import { WobblyCard } from './WobblyCard';
import { parseHashRoute } from '../routing';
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
}

const DEFAULT_FOLDERS: FolderOut[] = [
  { key: 'inbox', name: 'Inbox', label_name: null, count: 0 },
  { key: 'special_queue', name: 'Special Queue', label_name: 'Special-Queue', count: 0 },
  { key: 'verified', name: 'AI-Verified', label_name: 'AI-Verified', count: 0 },
  { key: 'quarantine', name: 'AI-Quarantine', label_name: 'AI-Quarantine', count: 0 },
  { key: 'spam', name: 'Spam', label_name: 'Spam', count: 0 },
];

const FOLDER_ICONS: Record<string, typeof Inbox> = {
  inbox: Inbox,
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
}: MailLayoutProps) {
  const parsed = parseHashRoute(route);
  const currentFolder = parsed.params.get('folder') || 'inbox';
  const currentSearch = parsed.params.get('q') || '';
  const gmailJustConnected = parsed.params.get('gmail') === 'connected';
  const onAllowlistPage = parsed.path === '/allowlist';
  const onAdminPage = parsed.path === '/admin';
  const onSocPage = parsed.path === '/soc' || parsed.path.startsWith('/soc/');
  const searchRef = useRef<HTMLInputElement>(null);
  const [folders, setFolders] = useState<FolderOut[] | null>(null);
  const [foldersError, setFoldersError] = useState<string | null>(null);
  const [gmail, setGmail] = useState<GmailStatusOut | null>(null);
  const [gmailError, setGmailError] = useState<string | null>(null);
  const [connectBusy, setConnectBusy] = useState(false);
  const [syncBusy, setSyncBusy] = useState(false);
  const [syncNotice, setSyncNotice] = useState<string | null>(null);
  const [composeOpen, setComposeOpen] = useState(false);
  const [foldersReloadKey, setFoldersReloadKey] = useState(0);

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
        if (active) {
          setGmail(payload);
          setGmailError(null);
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
  }, [token, foldersReloadKey, onUnauthorized]);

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
    <div data-testid="mail-layout" className="min-h-screen bg-paper text-pencil">
      <header className="flex flex-wrap items-center gap-3 border-b-2 border-pencil bg-white px-4 py-3 shadow-sketch-card">
        <button
          type="button"
          onClick={() => navigate('/inbox')}
          className="flex items-center gap-2 focus-visible:ring-2 focus-visible:ring-ballpoint/40"
          aria-label="MailSketch home"
        >
          <span
            className="flex h-10 w-10 -rotate-3 items-center justify-center border-[3px] border-pencil bg-postit shadow-sketch-sm"
            style={{ borderRadius: '60% 40% 55% 45% / 45% 55% 40% 60%' }}
          >
            <Mail strokeWidth={2.5} aria-hidden="true" />
          </span>
          <span className="font-heading text-2xl leading-none">MailSketch</span>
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
              className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-pencil/50"
            />
            <input
              key={currentSearch}
              ref={searchRef}
              id="mail-search"
              type="search"
              defaultValue={currentSearch}
              placeholder="Search mail by sender, subject or text"
              className="h-11 w-full border-2 border-pencil bg-paper pl-10 pr-3 font-body text-base text-pencil placeholder:text-pencil/45 focus:border-ballpoint focus:outline-none focus:ring-2 focus:ring-ballpoint/20"
              style={{ borderRadius: wobblySm }}
            />
          </div>
          <WobblyButton type="submit" variant="secondary" className="h-11 px-4 text-base">
            Search
          </WobblyButton>
        </form>

        <div className="order-2 ml-auto flex flex-wrap items-center gap-2 md:order-3">
          <span
            className="inline-flex items-center gap-2 border-2 border-pencil bg-white px-3 py-1 font-body text-sm shadow-sketch-sm"
            style={{ borderRadius: wobblySm }}
          >
            <span className="font-heading">{user.name || user.email}</span>
            <span className="text-pencil/55">({user.role})</span>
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

      <div className="flex min-h-[calc(100vh-72px)] flex-col md:flex-row">
        <aside className="w-full shrink-0 border-b-2 border-pencil bg-white/70 p-3 md:w-64 md:border-b-0 md:border-r-2">
          <WobblyButton
            type="button"
            className="mb-4 w-full justify-start"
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
              className={`flex h-11 items-center justify-between gap-2 border-2 px-3 text-left font-body text-base transition-transform duration-100 hover:-rotate-[0.4deg] focus-visible:ring-2 focus-visible:ring-ballpoint/40 ${
                currentFolder === 'all'
                  ? 'border-pencil bg-postit shadow-sketch-sm'
                  : 'border-transparent hover:border-pencil hover:bg-paper'
              }`}
              style={{ borderRadius: wobblySm }}
            >
              <span className="flex min-w-0 items-center gap-2">
                <Search size={18} strokeWidth={2.5} aria-hidden="true" />
                <span className="truncate font-heading">All mail</span>
              </span>
              <span className="text-sm text-pencil/65">
                {visibleFolders.reduce((sum, item) => sum + item.count, 0)}
              </span>
            </button>
            {visibleFolders.map((folder) => {
              const Icon = folderIcon(folder.key);
              const active = currentFolder === folder.key;
              return (
                <button
                  key={folder.key}
                  type="button"
                  data-testid={`folder-${folder.key}`}
                  onClick={() => chooseFolder(folder.key)}
                  aria-current={active ? 'page' : undefined}
                  className={`flex h-11 items-center justify-between gap-2 border-2 px-3 text-left font-body text-base transition-transform duration-100 hover:-rotate-[0.4deg] focus-visible:ring-2 focus-visible:ring-ballpoint/40 ${
                    active
                      ? 'border-pencil bg-postit shadow-sketch-sm'
                      : 'border-transparent hover:border-pencil hover:bg-paper'
                  }`}
                  style={{ borderRadius: wobblySm }}
                >
                  <span className="flex min-w-0 items-center gap-2">
                    <Icon size={18} strokeWidth={2.5} aria-hidden="true" />
                    <span className="truncate font-heading">{folder.name}</span>
                  </span>
                  <span className="text-sm text-pencil/65">{folder.count}</span>
                </button>
              );
            })}
          </nav>
          {foldersError && (
            <p role="alert" className="mt-3 font-body text-sm text-marker">
              {foldersError}
            </p>
          )}

          <nav aria-label="Mail tools" className="mt-4 grid gap-1.5 border-t-2 border-dashed border-pencil/30 pt-3">
            <button
              type="button"
              data-testid="trusted-senders-link"
              onClick={() => navigate('/allowlist')}
              aria-current={onAllowlistPage ? 'page' : undefined}
              className={`flex h-11 items-center gap-2 border-2 px-3 text-left font-body text-base transition-transform duration-100 hover:-rotate-[0.4deg] focus-visible:ring-2 focus-visible:ring-ballpoint/40 ${
                onAllowlistPage
                  ? 'border-pencil bg-postit shadow-sketch-sm'
                  : 'border-transparent hover:border-pencil hover:bg-paper'
              }`}
              style={{ borderRadius: wobblySm }}
            >
              <Star size={18} strokeWidth={2.5} aria-hidden="true" />
              <span className="font-heading">Trusted senders</span>
            </button>
          </nav>

          <div className="mt-6 border-t-2 border-dashed border-pencil/30 pt-3">
            {gmail === null && !gmailError && (
              <p role="status" className="font-body text-sm text-pencil/65">
                Checking Gmail...
              </p>
            )}
            {gmailError && (
              <p role="alert" className="font-body text-sm text-marker">
                {gmailError}
              </p>
            )}
            {gmail && !gmail.connected && (
              <WobblyCard tone="postit" className="p-3">
                <p className="font-heading text-lg">Connect Gmail</p>
                <p className="mt-1 font-body text-sm text-pencil/75">
                  Sync your inbox and keep Gmail labels in step with quarantine and Special Queue.
                </p>
                <WobblyButton
                  type="button"
                  className="mt-3 h-10 w-full px-3 text-base"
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
                <p className="flex items-center gap-2 font-heading text-base text-ballpoint">
                  <BadgeCheck size={18} strokeWidth={2.5} aria-hidden="true" />
                  Gmail connected
                </p>
                <p className="break-all text-pencil/70">{gmail.accounts[0]?.address}</p>
                {gmail.accounts[0]?.sync_status === 'error' && (
                  <p role="alert" className="text-marker">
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
                  <p role="status" className="text-ballpoint">
                    {syncNotice}
                  </p>
                )}
              </div>
            )}
          </div>

          <p className="mt-5 flex items-start gap-2 font-body text-xs text-pencil/55">
            <AlertTriangle size={14} strokeWidth={2.5} aria-hidden="true" className="mt-0.5 shrink-0" />
            Sketchbook layout — links stay non-clickable and emails show as plain text.
          </p>
        </aside>

        <main className="min-w-0 flex-1 p-3 md:p-6" style={{ borderRadius: wobblyMd }}>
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
          onSent={() => setFoldersReloadKey((value) => value + 1)}
        />
      )}
    </div>
  );
}

import { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import {
  BookOpen,
  Globe2,
  RefreshCw,
  Server,
  ShieldCheck,
  UserPlus,
  Users,
} from 'lucide-react';
import {
  ApiError,
  connectGmail,
  createAccount,
  createReferencePage,
  fetchAccounts,
  fetchReferencePages,
  fetchStatus,
  syncAccount,
} from '../api';
import { WobblyButton } from '../components/WobblyButton';
import { WobblyCard } from '../components/WobblyCard';
import { WobblyInput } from '../components/WobblyInput';
import { formatDate } from '../format';
import { wobblyMd, wobblySm } from '../theme/tokens';
import type {
  AccountCreatePayload,
  AccountOut,
  ReferencePageOut,
  StatusOut,
} from '../types';

type AdminTab = 'accounts' | 'reference' | 'status';

interface AdminPageProps {
  token: string;
  onUnauthorized: () => void;
  onNavigateExternal?: (url: string) => void;
}

const TABS: Array<{ id: AdminTab; label: string; icon: typeof Users }> = [
  { id: 'accounts', label: 'Accounts', icon: Users },
  { id: 'reference', label: 'Reference pages', icon: Globe2 },
  { id: 'status', label: 'System status', icon: Server },
];

function errorMessage(caught: unknown, fallback: string): string {
  return caught instanceof Error ? caught.message : fallback;
}

const selectClass =
  'h-12 w-full border-2 border-pencil bg-white px-4 font-body text-lg text-pencil focus:border-ballpoint focus:outline-none focus:ring-2 focus:ring-ballpoint/20';

/** Admin-only accounts panel: list, add and queue read-only syncs. */
function AccountsPanel({ token, onUnauthorized, onNavigateExternal }: AdminPageProps) {
  const [accounts, setAccounts] = useState<AccountOut[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const [provider, setProvider] = useState<'imap' | 'eml'>('imap');
  const [address, setAddress] = useState('');
  const [secret, setSecret] = useState('');
  const [busy, setBusy] = useState(false);
  const [gmailBusy, setGmailBusy] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [gmailError, setGmailError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [syncingId, setSyncingId] = useState<number | null>(null);
  const authType = provider === 'eml' ? 'none' : 'password';

  useEffect(() => {
    let active = true;
    fetchAccounts(token)
      .then((payload) => {
        if (active) {
          setAccounts(payload);
          setLoadError(null);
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
        setLoadError(errorMessage(caught, 'Could not load accounts'));
      });
    return () => {
      active = false;
    };
  }, [token, reloadKey, onUnauthorized]);

  const submit = useCallback(
    async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      setBusy(true);
      setFormError(null);
      setNotice(null);
      const payload: AccountCreatePayload = {
        provider,
        address: address.trim(),
        auth_type: authType,
      };
      if (provider === 'imap' && secret.trim() !== '') {
        payload.secret = secret;
      }
      try {
        const created = await createAccount(token, payload);
        setNotice(`Added ${created.provider} account ${created.address}.`);
        setAddress('');
        setSecret('');
        setReloadKey((value) => value + 1);
      } catch (caught) {
        if (caught instanceof ApiError && caught.status === 401) {
          onUnauthorized();
          return;
        }
        setFormError(errorMessage(caught, 'Could not add the account'));
      } finally {
        setBusy(false);
      }
    },
    [token, provider, address, authType, secret, onUnauthorized],
  );

  const connectGmailOauth = useCallback(async () => {
    setGmailBusy(true);
    setGmailError(null);
    setNotice(null);
    try {
      const result = await connectGmail(token, '/admin');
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
      setGmailError(errorMessage(caught, 'Could not start Gmail OAuth connection'));
    } finally {
      setGmailBusy(false);
    }
  }, [token, onUnauthorized, onNavigateExternal]);

  const sync = useCallback(
    async (account: AccountOut) => {
      setSyncingId(account.account_id);
      setFormError(null);
      setNotice(null);
      try {
        const result = await syncAccount(token, account.account_id);
        setNotice(`Sync ${result.status} for ${account.address}.`);
        setReloadKey((value) => value + 1);
      } catch (caught) {
        if (caught instanceof ApiError && caught.status === 401) {
          onUnauthorized();
          return;
        }
        setFormError(errorMessage(caught, 'Could not queue a sync'));
      } finally {
        setSyncingId(null);
      }
    },
    [token, onUnauthorized],
  );

  return (
    <div className="grid gap-6">
      <WobblyCard decoration="tack" tone="postit" className="p-5">
        <h2 className="font-heading flex items-center gap-2 text-2xl">
          <ShieldCheck size={22} strokeWidth={2.5} aria-hidden="true" />
          Connect Gmail with Google OAuth
        </h2>
        <p className="mt-1 font-body text-base text-pencil/70">
          Gmail mailboxes connect only with Google OAuth 2.0 (modify, labels, send scopes for
          explicit user actions). No Gmail app password or raw auth token is ever collected in this
          form.
        </p>
        <div className="mt-4 flex flex-wrap items-center gap-3">
          <WobblyButton
            type="button"
            disabled={gmailBusy}
            onClick={() => void connectGmailOauth()}
            data-testid="admin-gmail-connect"
          >
            {gmailBusy ? 'Opening Google...' : 'Connect Gmail with Google'}
          </WobblyButton>
          <div className="min-w-0 flex-1" aria-live="polite">
            {gmailError && (
              <p role="alert" className="font-body text-base text-marker">
                {gmailError}
              </p>
            )}
          </div>
        </div>
      </WobblyCard>

      <WobblyCard decoration="tape" className="p-5">
        <h2 className="font-heading flex items-center gap-2 text-2xl">
          <UserPlus size={22} strokeWidth={2.5} aria-hidden="true" />
          Add read-only mail account
        </h2>
        <p className="mt-1 font-body text-base text-pencil/70">
          Legacy IMAP and local EML folders remain read-only. Secrets are encrypted at rest and
          never shown again.
        </p>
        <form className="mt-4 grid gap-4 md:grid-cols-2" onSubmit={submit} aria-label="Add mail account">
          <div className="flex flex-col gap-1">
            <label htmlFor="account-provider" className="font-heading text-lg">
              Provider
            </label>
            <select
              id="account-provider"
              value={provider}
              onChange={(event) => setProvider(event.target.value as 'imap' | 'eml')}
              className={selectClass}
              style={{ borderRadius: wobblySm }}
            >
              <option value="imap">IMAP (read-only)</option>
              <option value="eml">EML folder</option>
            </select>
          </div>
          <WobblyInput
            label="Mailbox address"
            type="email"
            value={address}
            onChange={(event) => setAddress(event.target.value)}
            placeholder="inbox@example.com"
            required
          />
          {provider === 'imap' && (
            <WobblyInput
              label="IMAP app password (optional)"
              type="password"
              autoComplete="new-password"
              value={secret}
              onChange={(event) => setSecret(event.target.value)}
              placeholder="Stored encrypted, never displayed"
              hint="Leave blank for accounts without a secret."
            />
          )}
          <div className="flex flex-wrap items-center gap-3 md:col-span-2">
            <WobblyButton type="submit" disabled={busy}>
              <UserPlus size={20} strokeWidth={2.5} aria-hidden="true" />
              {busy ? 'Adding account...' : 'Add account'}
            </WobblyButton>
            <div className="min-w-0 flex-1" aria-live="polite">
              {formError && (
                <p role="alert" className="font-body text-base text-marker">
                  {formError}
                </p>
              )}
              {notice && (
                <p role="status" className="font-body text-base text-ballpoint">
                  {notice}
                </p>
              )}
            </div>
          </div>
        </form>
      </WobblyCard>

      <WobblyCard className="p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="font-heading text-2xl">Mail accounts</h2>
          <WobblyButton
            type="button"
            variant="secondary"
            className="h-11 px-4 text-base"
            onClick={() => setReloadKey((value) => value + 1)}
          >
            <RefreshCw size={18} strokeWidth={2.5} aria-hidden="true" />
            Refresh
          </WobblyButton>
        </div>
        <div className="mt-4" aria-live="polite">
          {accounts === null && !loadError && (
            <p role="status" className="font-body text-lg text-pencil/70">
              Loading accounts...
            </p>
          )}
          {loadError && (
            <p role="alert" className="font-body text-lg text-marker">
              {loadError}
            </p>
          )}
          {accounts !== null && accounts.length === 0 && (
            <p className="font-body text-lg text-pencil/70">No mail accounts yet.</p>
          )}
          {accounts !== null && accounts.length > 0 && (
            <ul className="grid gap-3">
              {accounts.map((account) => (
                <li
                  key={account.account_id}
                  data-testid={`account-row-${account.account_id}`}
                  className="flex flex-wrap items-center justify-between gap-3 border-b-2 border-dashed border-pencil/30 pb-3 font-body text-base"
                >
                  <div className="min-w-0">
                    <p className="break-words font-heading text-lg">{account.address}</p>
                    <p className="text-pencil/70">
                      {account.provider} &middot; {account.auth_type} &middot; {account.status}
                      {account.has_secret ? ' \u00b7 secret saved' : ' \u00b7 no secret'}
                    </p>
                    <p className="text-sm text-pencil/60">
                      Last sync: {account.last_sync ? formatDate(account.last_sync) : 'never'}
                    </p>
                  </div>
                  <WobblyButton
                    type="button"
                    variant="secondary"
                    className="h-11 px-4 text-base"
                    disabled={syncingId === account.account_id}
                    onClick={() => void sync(account)}
                  >
                    <RefreshCw size={18} strokeWidth={2.5} aria-hidden="true" />
                    {syncingId === account.account_id ? 'Queuing...' : 'Sync now'}
                  </WobblyButton>
                </li>
              ))}
            </ul>
          )}
        </div>
      </WobblyCard>
    </div>
  );
}

/** Admin-only reference brand pages panel. */
function ReferencePagesPanel({ token, onUnauthorized }: AdminPageProps) {
  const [pages, setPages] = useState<ReferencePageOut[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const [brand, setBrand] = useState('');
  const [loginUrl, setLoginUrl] = useState('');
  const [allowedDomains, setAllowedDomains] = useState('');
  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    fetchReferencePages(token)
      .then((payload) => {
        if (active) {
          setPages(payload);
          setLoadError(null);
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
        setLoadError(errorMessage(caught, 'Could not load reference pages'));
      });
    return () => {
      active = false;
    };
  }, [token, reloadKey, onUnauthorized]);

  const submit = useCallback(
    async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      setBusy(true);
      setFormError(null);
      setNotice(null);
      const domains = allowedDomains
        .split(',')
        .map((item) => item.trim())
        .filter(Boolean);
      try {
        const created = await createReferencePage(token, {
          brand: brand.trim(),
          login_url: loginUrl.trim(),
          allowed_domains: domains,
        });
        setNotice(`Added reference page for ${created.brand}.`);
        setBrand('');
        setLoginUrl('');
        setAllowedDomains('');
        setReloadKey((value) => value + 1);
      } catch (caught) {
        if (caught instanceof ApiError && caught.status === 401) {
          onUnauthorized();
          return;
        }
        setFormError(errorMessage(caught, 'Could not add the reference page'));
      } finally {
        setBusy(false);
      }
    },
    [token, brand, loginUrl, allowedDomains, onUnauthorized],
  );

  return (
    <div className="grid gap-6">
      <WobblyCard decoration="tack" className="p-5">
        <h2 className="font-heading flex items-center gap-2 text-2xl">
          <BookOpen size={22} strokeWidth={2.5} aria-hidden="true" />
          Add reference brand page
        </h2>
        <p className="mt-1 font-body text-base text-pencil/70">
          The isolated browser captures a screenshot for visual brand-clone matching.
        </p>
        <form
          className="mt-4 grid gap-4 md:grid-cols-2"
          onSubmit={submit}
          aria-label="Add reference page"
        >
          <WobblyInput
            label="Brand name"
            value={brand}
            onChange={(event) => setBrand(event.target.value)}
            placeholder="PayPal"
            required
          />
          <WobblyInput
            label="Login page URL"
            type="url"
            value={loginUrl}
            onChange={(event) => setLoginUrl(event.target.value)}
            placeholder="https://www.paypal.com/signin"
            required
          />
          <div className="md:col-span-2">
            <WobblyInput
              label="Allowed domains (comma separated)"
              value={allowedDomains}
              onChange={(event) => setAllowedDomains(event.target.value)}
              placeholder="paypal.com, www.paypal.com"
              hint="Subdomains of these domains will not be flagged as brand clones."
              required
            />
          </div>
          <div className="flex flex-wrap items-center gap-3 md:col-span-2">
            <WobblyButton type="submit" disabled={busy}>
              <BookOpen size={20} strokeWidth={2.5} aria-hidden="true" />
              {busy ? 'Capturing screenshot...' : 'Add reference page'}
            </WobblyButton>
            <div className="min-w-0 flex-1" aria-live="polite">
              {formError && (
                <p role="alert" className="font-body text-base text-marker">
                  {formError}
                </p>
              )}
              {notice && (
                <p role="status" className="font-body text-base text-ballpoint">
                  {notice}
                </p>
              )}
            </div>
          </div>
        </form>
      </WobblyCard>

      <WobblyCard className="p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="font-heading text-2xl">Reference pages</h2>
          <WobblyButton
            type="button"
            variant="secondary"
            className="h-11 px-4 text-base"
            onClick={() => setReloadKey((value) => value + 1)}
          >
            <RefreshCw size={18} strokeWidth={2.5} aria-hidden="true" />
            Refresh
          </WobblyButton>
        </div>
        <div className="mt-4" aria-live="polite">
          {pages === null && !loadError && (
            <p role="status" className="font-body text-lg text-pencil/70">
              Loading reference pages...
            </p>
          )}
          {loadError && (
            <p role="alert" className="font-body text-lg text-marker">
              {loadError}
            </p>
          )}
          {pages !== null && pages.length === 0 && (
            <p className="font-body text-lg text-pencil/70">No reference pages yet.</p>
          )}
          {pages !== null && pages.length > 0 && (
            <ul className="grid gap-3">
              {pages.map((page) => (
                <li
                  key={page.page_id}
                  data-testid={`reference-row-${page.page_id}`}
                  className="border-b-2 border-dashed border-pencil/30 pb-3 font-body text-base"
                >
                  <p className="font-heading text-lg">{page.brand}</p>
                  <p className="break-all text-pencil/75">{page.login_url}</p>
                  <p className="text-sm text-pencil/60">
                    Allowed domains: {page.allowed_domains.join(', ')}
                  </p>
                  <p className="mt-1 text-sm">
                    {page.has_screenshot ? (
                      <span className="border border-ballpoint px-1.5 font-heading uppercase text-ballpoint">
                        screenshot saved
                      </span>
                    ) : (
                      <span className="font-heading uppercase text-pencil/60">
                        no screenshot
                      </span>
                    )}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </div>
      </WobblyCard>
    </div>
  );
}

/** Admin-only system status panel from /api/v1/status. */
function StatusPanel({ token, onUnauthorized }: AdminPageProps) {
  const [status, setStatus] = useState<StatusOut | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    let active = true;
    fetchStatus(token)
      .then((payload) => {
        if (active) {
          setStatus(payload);
          setError(null);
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
        setError(errorMessage(caught, 'Could not load system status'));
      });
    return () => {
      active = false;
    };
  }, [token, reloadKey, onUnauthorized]);

  return (
    <WobblyCard decoration="tape" className="p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="font-heading flex items-center gap-2 text-2xl">
          <ShieldCheck size={22} strokeWidth={2.5} aria-hidden="true" />
          System status
        </h2>
        <WobblyButton
          type="button"
          variant="secondary"
          className="h-11 px-4 text-base"
          onClick={() => setReloadKey((value) => value + 1)}
        >
          <RefreshCw size={18} strokeWidth={2.5} aria-hidden="true" />
          Refresh
        </WobblyButton>
      </div>
      <div className="mt-4" aria-live="polite">
        {status === null && !error && (
          <p role="status" className="font-body text-lg text-pencil/70">
            Checking system status...
          </p>
        )}
        {error && (
          <p role="alert" className="font-body text-lg text-marker">
            {error}
          </p>
        )}
        {status && (
          <div className="grid gap-4">
            <div className="flex flex-wrap items-center gap-3 font-body text-lg">
              <span
                data-testid="system-status"
                className={`inline-block border-2 border-pencil px-3 py-0.5 font-heading uppercase shadow-sketch-sm ${
                  status.status === 'ok' ? 'bg-postit' : 'bg-marker text-white'
                }`}
                style={{ borderRadius: wobblySm }}
              >
                {status.status}
              </span>
              <span>Version {status.version}</span>
              <span className="text-pencil/70">Accounts: {status.account_count}</span>
              <span className="text-pencil/70">
                Last sync: {status.last_sync ? formatDate(status.last_sync) : 'never'}
              </span>
            </div>
            <ul className="grid gap-2 sm:grid-cols-2">
              {Object.entries(status.dependencies).map(([name, state]) => (
                <li
                  key={name}
                  data-testid={`dependency-${name}`}
                  className="flex items-center justify-between border-2 border-dashed border-pencil/40 px-3 py-2 font-body text-base"
                  style={{ borderRadius: wobblySm }}
                >
                  <span className="font-heading">{name}</span>
                  <span
                    className={
                      state === 'ok'
                        ? 'font-heading uppercase text-ballpoint'
                        : 'font-heading uppercase text-marker'
                    }
                  >
                    {state}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </WobblyCard>
  );
}

/** Admin workspace: accounts, reference pages and system status. */
export function AdminPage({ token, onUnauthorized, onNavigateExternal }: AdminPageProps) {
  const [tab, setTab] = useState<AdminTab>('accounts');

  return (
    <div data-testid="admin-page">
      <p className="font-body text-base uppercase tracking-wide text-ballpoint">Admin desk</p>
      <h1 className="font-heading text-4xl leading-tight md:text-5xl">Control room</h1>
      <p className="mt-1 max-w-2xl font-body text-lg text-pencil/75">
        Manage mail accounts, brand reference pages and check system dependencies.
      </p>

      <div
        className="mt-6 flex flex-wrap gap-3"
        role="group"
        aria-label="Admin sections"
      >
        {TABS.map((item) => {
          const Icon = item.icon;
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              aria-pressed={active}
              onClick={() => setTab(item.id)}
              className={`inline-flex h-11 items-center gap-2 border-2 border-pencil px-4 font-body text-lg shadow-sketch-card transition-transform duration-100 hover:-rotate-1 focus-visible:ring-2 focus-visible:ring-ballpoint/40 ${
                active ? 'bg-pencil text-paper' : 'bg-white text-pencil hover:bg-postit'
              }`}
              style={{ borderRadius: wobblySm }}
            >
              <Icon size={18} strokeWidth={2.5} aria-hidden="true" />
              {item.label}
            </button>
          );
        })}
      </div>

      <div className="mt-6" style={{ borderRadius: wobblyMd }}>
        {tab === 'accounts' && (
          <AccountsPanel
            token={token}
            onUnauthorized={onUnauthorized}
            onNavigateExternal={onNavigateExternal}
          />
        )}
        {tab === 'reference' && (
          <ReferencePagesPanel token={token} onUnauthorized={onUnauthorized} />
        )}
        {tab === 'status' && <StatusPanel token={token} onUnauthorized={onUnauthorized} />}
      </div>
    </div>
  );
}

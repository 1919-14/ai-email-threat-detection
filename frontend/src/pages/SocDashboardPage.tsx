import { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import {
  Activity,
  BadgeCheck,
  Ban,
  ChevronLeft,
  ChevronRight,
  FileSearch,
  History,
  RefreshCw,
  Server,
  ShieldAlert,
  Star,
} from 'lucide-react';
import {
  ApiError,
  fetchSocAccountsHealth,
  fetchSocAllowlist,
  fetchSocAudit,
  fetchSocOverview,
  fetchSocThreats,
  markSpamEmail,
  quarantineEmail,
  unquarantineEmail,
  verifyEmail,
} from '../api';
import { RiskBadge } from '../components/RiskBadge';
import { WobblyButton } from '../components/WobblyButton';
import { WobblyCard } from '../components/WobblyCard';
import { formatDate } from '../format';
import { wobblyMd, wobblySm } from '../theme/tokens';
import type {
  AllowlistOut,
  RiskLevel,
  SocAccountHealth,
  SocAuditListOut,
  SocOverview,
  SocThreat,
  SocThreatListOut,
  SocThreatQuery,
} from '../types';

type SocTab = 'threats' | 'accounts' | 'allowlist' | 'audit';

interface SocDashboardPageProps {
  token: string;
  navigate: (next: string) => void;
  onUnauthorized: () => void;
}

interface ThreatFilters {
  level: '' | RiskLevel;
  folder: string;
  dateFrom: string;
  dateTo: string;
  incomplete: '' | 'true' | 'false';
  search: string;
  ownerEmail: string;
}

const EMPTY_FILTERS: ThreatFilters = {
  level: '',
  folder: '',
  dateFrom: '',
  dateTo: '',
  incomplete: '',
  search: '',
  ownerEmail: '',
};

const PAGE_SIZE = 15;

const TABS: Array<{ id: SocTab; label: string; icon: typeof ShieldAlert }> = [
  { id: 'threats', label: 'Threat queue', icon: FileSearch },
  { id: 'accounts', label: 'Accounts & sync', icon: Server },
  { id: 'allowlist', label: 'Trusted senders', icon: Star },
  { id: 'audit', label: 'Audit log', icon: History },
];

function folderLabel(folder: string): string {
  const names: Record<string, string> = {
    inbox: 'Inbox',
    sent: 'Sent',
    special_queue: 'Special Queue',
    verified: 'AI-Verified',
    quarantine: 'AI-Quarantine',
    spam: 'Spam',
  };
  if (folder.startsWith('custom:')) {
    return folder.split(':', 2)[1]?.replace(/^AI-Folder-/, '') || 'Custom folder';
  }
  return names[folder] ?? folder;
}

function queryFromFilters(filters: ThreatFilters): SocThreatQuery {
  const query: SocThreatQuery = { limit: PAGE_SIZE };
  if (filters.level) {
    query.level = filters.level;
  }
  if (filters.folder) {
    query.folder = filters.folder;
  }
  if (filters.dateFrom) {
    query.date_from = filters.dateFrom;
  }
  if (filters.dateTo) {
    query.date_to = filters.dateTo;
  }
  if (filters.incomplete === 'true') {
    query.incomplete = true;
  } else if (filters.incomplete === 'false') {
    query.incomplete = false;
  }
  if (filters.search.trim()) {
    query.search = filters.search.trim();
  }
  if (filters.ownerEmail.trim()) {
    query.owner_email = filters.ownerEmail.trim();
  }
  return query;
}

function MetricCard({
  id,
  label,
  value,
  hint,
}: {
  id: string;
  label: string;
  value: number | string;
  hint?: string;
}) {
  return (
    <div
      data-testid={`soc-metric-${id}`}
      className="border-2 border-pencil bg-white p-3 shadow-sketch-card"
      style={{ borderRadius: wobblyMd }}
    >
      <p className="font-body text-sm uppercase tracking-wide text-pencil/60">{label}</p>
      <p className="mt-1 font-heading text-3xl leading-none">{value}</p>
      {hint && <p className="mt-1 font-body text-sm text-pencil/65">{hint}</p>}
    </div>
  );
}

/** Admin-only SOC dashboard: global threat queue, overrides, health, allowlist and audit. */
export function SocDashboardPage({
  token,
  navigate,
  onUnauthorized,
}: SocDashboardPageProps) {
  const [tab, setTab] = useState<SocTab>('threats');
  const [overview, setOverview] = useState<SocOverview | null>(null);
  const [overviewError, setOverviewError] = useState<string | null>(null);
  const [overviewKey, setOverviewKey] = useState(0);

  const [draft, setDraft] = useState<ThreatFilters>(EMPTY_FILTERS);
  const [filters, setFilters] = useState<ThreatFilters>(EMPTY_FILTERS);
  const [offset, setOffset] = useState(0);
  const [threatReloadKey, setThreatReloadKey] = useState(0);
  const [threatResult, setThreatResult] = useState<{
    key: string;
    data: SocThreatListOut | null;
    error: string | null;
  } | null>(null);
  const [actionBusy, setActionBusy] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const [accounts, setAccounts] = useState<SocAccountHealth[] | null>(null);
  const [accountsError, setAccountsError] = useState<string | null>(null);
  const [accountsKey, setAccountsKey] = useState(0);

  const [allowlist, setAllowlist] = useState<AllowlistOut[] | null>(null);
  const [allowlistError, setAllowlistError] = useState<string | null>(null);
  const [allowlistKey, setAllowlistKey] = useState(0);

  const [auditAction, setAuditAction] = useState('');
  const [auditResult, setAuditResult] = useState('');
  const [auditApplied, setAuditApplied] = useState({ action: '', result: '' });
  const [auditOffset, setAuditOffset] = useState(0);
  const [auditKey, setAuditKey] = useState(0);
  const [audit, setAudit] = useState<SocAuditListOut | null>(null);
  const [auditError, setAuditError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    fetchSocOverview(token)
      .then((payload) => {
        if (active) {
          setOverview(payload);
          setOverviewError(null);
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
        setOverviewError(caught instanceof Error ? caught.message : 'Could not load SOC metrics');
      });
    return () => {
      active = false;
    };
  }, [token, overviewKey, onUnauthorized]);

  const threatQuery = queryFromFilters(filters);
  const threatRequestKey = `${token}|${JSON.stringify(threatQuery)}|${offset}|${threatReloadKey}`;

  useEffect(() => {
    let active = true;
    fetchSocThreats(token, { ...queryFromFilters(filters), offset })
      .then((payload) => {
        if (active) {
          setThreatResult({ key: threatRequestKey, data: payload, error: null });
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
        setThreatResult({
          key: threatRequestKey,
          data: null,
          error: caught instanceof Error ? caught.message : 'Could not load the threat queue',
        });
      });
    return () => {
      active = false;
    };
  }, [token, filters, offset, threatReloadKey, threatRequestKey, onUnauthorized]);

  useEffect(() => {
    if (tab !== 'accounts') {
      return;
    }
    let active = true;
    fetchSocAccountsHealth(token)
      .then((payload) => {
        if (active) {
          setAccounts(payload);
          setAccountsError(null);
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
        setAccountsError(caught instanceof Error ? caught.message : 'Could not load accounts');
      });
    return () => {
      active = false;
    };
  }, [token, tab, accountsKey, onUnauthorized]);

  useEffect(() => {
    if (tab !== 'allowlist') {
      return;
    }
    let active = true;
    fetchSocAllowlist(token)
      .then((payload) => {
        if (active) {
          setAllowlist(payload);
          setAllowlistError(null);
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
        setAllowlistError(
          caught instanceof Error ? caught.message : 'Could not load allowlist oversight',
        );
      });
    return () => {
      active = false;
    };
  }, [token, tab, allowlistKey, onUnauthorized]);

  useEffect(() => {
    if (tab !== 'audit') {
      return;
    }
    let active = true;
    fetchSocAudit(token, {
      action: auditApplied.action || undefined,
      result: auditApplied.result || undefined,
      limit: 50,
      offset: auditOffset,
    })
      .then((payload) => {
        if (active) {
          setAudit(payload);
          setAuditError(null);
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
        setAuditError(caught instanceof Error ? caught.message : 'Could not load audit log');
      });
    return () => {
      active = false;
    };
  }, [token, tab, auditApplied, auditOffset, auditKey, onUnauthorized]);

  const currentThreats = threatResult?.key === threatRequestKey ? threatResult : null;
  const threatsLoading = currentThreats === null;
  const threatsData = currentThreats?.data ?? null;
  const threatsError = currentThreats?.error ?? null;

  const applyFilters = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      setFilters({ ...draft });
      setOffset(0);
    },
    [draft],
  );

  const resetFilters = useCallback(() => {
    setDraft(EMPTY_FILTERS);
    setFilters(EMPTY_FILTERS);
    setOffset(0);
  }, []);

  const runOverride = useCallback(
    async (
      threat: SocThreat,
      action: 'quarantine' | 'verify' | 'spam' | 'inbox',
      label: string,
    ) => {
      setActionBusy(`${threat.email_id}:${action}`);
      setActionNotice(null);
      setActionError(null);
      try {
        if (action === 'quarantine') {
          await quarantineEmail(token, threat.email_id);
        } else if (action === 'verify') {
          await verifyEmail(token, threat.email_id);
        } else if (action === 'spam') {
          await markSpamEmail(token, threat.email_id);
        } else {
          await unquarantineEmail(token, threat.email_id);
        }
        setActionNotice(
          `Override applied: ${threat.subject || `email #${threat.email_id}`} moved to ${label}.`,
        );
        setThreatReloadKey((value) => value + 1);
        setOverviewKey((value) => value + 1);
      } catch (caught) {
        if (caught instanceof ApiError && caught.status === 401) {
          onUnauthorized();
          return;
        }
        setActionError(
          caught instanceof Error
            ? caught.message
            : 'SOC override failed; nothing was changed. Please retry.',
        );
      } finally {
        setActionBusy(null);
      }
    },
    [token, onUnauthorized],
  );

  const applyAuditFilters = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      setAuditApplied({ action: auditAction.trim(), result: auditResult });
      setAuditOffset(0);
    },
    [auditAction, auditResult],
  );

  const refreshActive = useCallback(() => {
    setOverviewKey((value) => value + 1);
    if (tab === 'threats') {
      setThreatReloadKey((value) => value + 1);
    } else if (tab === 'accounts') {
      setAccountsKey((value) => value + 1);
    } else if (tab === 'allowlist') {
      setAllowlistKey((value) => value + 1);
    } else {
      setAuditKey((value) => value + 1);
    }
  }, [tab]);

  return (
    <div data-testid="soc-dashboard">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="font-body text-base uppercase tracking-wide text-ballpoint">
            Security operations &middot; admin only
          </p>
          <h1 className="font-heading text-4xl leading-tight md:text-5xl">SOC control room</h1>
          <p className="mt-1 max-w-2xl font-body text-lg text-pencil/75">
            Global view across every mailbox: filter the threat queue, override quarantine/verify
            decisions, check sync and watch health, oversee trusted senders and read the recent
            mailbox action audit.
          </p>
        </div>
        <WobblyButton type="button" variant="secondary" className="h-12 px-5 text-base" onClick={refreshActive}>
          <RefreshCw size={20} strokeWidth={2.5} aria-hidden="true" />
          Refresh
        </WobblyButton>
      </div>

      <div className="mt-5" aria-live="polite">
        {overviewError && (
          <p role="alert" className="border-2 border-dashed border-marker bg-white p-3 font-body text-base text-marker" style={{ borderRadius: wobblySm }}>
            {overviewError}
          </p>
        )}
        {overview && (
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
            <MetricCard
              id="emails-processed"
              label="Emails processed"
              value={overview.emails_processed}
              hint={`${overview.emails_total} total`}
            />
            <MetricCard id="quarantined" label="Quarantined" value={overview.quarantined} />
            <MetricCard id="verified" label="Verified" value={overview.verified} />
            <MetricCard id="special-queue" label="Special Queue" value={overview.special_queue} />
            <MetricCard id="allowlisted" label="Allowlisted" value={overview.allowlisted} />
            <MetricCard id="failed-modules" label="Failed modules" value={overview.failed_modules} />
            <MetricCard
              id="incomplete"
              label="Incomplete reports"
              value={overview.incomplete_reports}
              hint={`${overview.reports_total} reports`}
            />
            <MetricCard id="high-critical" label="High / critical" value={overview.high_critical} />
            <MetricCard
              id="gmail-connected"
              label="Gmail connected"
              value={overview.gmail_connected}
              hint={`${overview.accounts_total} accounts`}
            />
            <MetricCard id="sync-errors" label="Sync errors" value={overview.sync_errors} />
            <MetricCard id="watch-active" label="Active watches" value={overview.watch_active} />
            <MetricCard id="audit-events" label="Audit events" value={overview.audit_events} />
          </div>
        )}
      </div>

      <div className="mt-6 flex flex-wrap gap-3" role="group" aria-label="SOC sections">
        {TABS.map((item) => {
          const Icon = item.icon;
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              aria-pressed={active}
              data-testid={`soc-tab-${item.id}`}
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

      <div className="mt-5">
        {tab === 'threats' && (
          <section aria-label="Global threat queue">
            <WobblyCard decoration="tape" className="p-4">
              <h2 className="font-heading flex items-center gap-2 text-2xl">
                <ShieldAlert size={22} strokeWidth={2.5} aria-hidden="true" />
                Global threat queue
              </h2>
              <form className="mt-4 grid gap-3 md:grid-cols-4" onSubmit={applyFilters} aria-label="Threat queue filters">
                <div className="flex flex-col gap-1">
                  <label htmlFor="soc-level" className="font-heading text-base">Risk level</label>
                  <select
                    id="soc-level"
                    value={draft.level}
                    onChange={(event) => setDraft({ ...draft, level: event.target.value as ThreatFilters['level'] })}
                    className="h-11 w-full border-2 border-pencil bg-white px-3 font-body text-base"
                    style={{ borderRadius: wobblySm }}
                  >
                    <option value="">All levels</option>
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                    <option value="critical">Critical</option>
                  </select>
                </div>
                <div className="flex flex-col gap-1">
                  <label htmlFor="soc-folder" className="font-heading text-base">Label / folder</label>
                  <select
                    id="soc-folder"
                    value={draft.folder}
                    onChange={(event) => setDraft({ ...draft, folder: event.target.value })}
                    className="h-11 w-full border-2 border-pencil bg-white px-3 font-body text-base"
                    style={{ borderRadius: wobblySm }}
                  >
                    <option value="">All labels</option>
                    <option value="inbox">Inbox</option>
                    <option value="sent">Sent</option>
                    <option value="special_queue">Special Queue</option>
                    <option value="verified">AI-Verified</option>
                    <option value="quarantine">AI-Quarantine</option>
                    <option value="spam">Spam</option>
                  </select>
                </div>
                <div className="flex flex-col gap-1">
                  <label htmlFor="soc-incomplete" className="font-heading text-base">INCOMPLETE</label>
                  <select
                    id="soc-incomplete"
                    value={draft.incomplete}
                    onChange={(event) => setDraft({ ...draft, incomplete: event.target.value as ThreatFilters['incomplete'] })}
                    className="h-11 w-full border-2 border-pencil bg-white px-3 font-body text-base"
                    style={{ borderRadius: wobblySm }}
                  >
                    <option value="">Any</option>
                    <option value="true">Incomplete only</option>
                    <option value="false">Complete only</option>
                  </select>
                </div>
                <div className="flex flex-col gap-1">
                  <label htmlFor="soc-search" className="font-heading text-base">Search</label>
                  <input
                    id="soc-search"
                    type="search"
                    value={draft.search}
                    onChange={(event) => setDraft({ ...draft, search: event.target.value })}
                    placeholder="Subject, sender, body, account"
                    className="h-11 w-full border-2 border-pencil bg-white px-3 font-body text-base"
                    style={{ borderRadius: wobblySm }}
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <label htmlFor="soc-date-from" className="font-heading text-base">From</label>
                  <input
                    id="soc-date-from"
                    type="date"
                    value={draft.dateFrom}
                    onChange={(event) => setDraft({ ...draft, dateFrom: event.target.value })}
                    className="h-11 w-full border-2 border-pencil bg-white px-3 font-body text-base"
                    style={{ borderRadius: wobblySm }}
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <label htmlFor="soc-date-to" className="font-heading text-base">To</label>
                  <input
                    id="soc-date-to"
                    type="date"
                    value={draft.dateTo}
                    onChange={(event) => setDraft({ ...draft, dateTo: event.target.value })}
                    className="h-11 w-full border-2 border-pencil bg-white px-3 font-body text-base"
                    style={{ borderRadius: wobblySm }}
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <label htmlFor="soc-owner" className="font-heading text-base">Owner email</label>
                  <input
                    id="soc-owner"
                    type="email"
                    value={draft.ownerEmail}
                    onChange={(event) => setDraft({ ...draft, ownerEmail: event.target.value })}
                    placeholder="customer@example.com"
                    className="h-11 w-full border-2 border-pencil bg-white px-3 font-body text-base"
                    style={{ borderRadius: wobblySm }}
                  />
                </div>
                <div className="flex flex-wrap items-end gap-2">
                  <WobblyButton type="submit" className="h-11 px-4 text-base">Apply filters</WobblyButton>
                  <WobblyButton type="button" variant="secondary" className="h-11 px-4 text-base" onClick={resetFilters}>
                    Reset
                  </WobblyButton>
                </div>
              </form>
            </WobblyCard>

            <div className="mt-3" aria-live="polite">
              {actionNotice && (
                <p role="status" data-testid="soc-action-notice" className="border-2 border-dashed border-ballpoint bg-paper px-3 py-2 font-body text-base text-ballpoint" style={{ borderRadius: wobblySm }}>
                  {actionNotice}
                </p>
              )}
              {actionError && (
                <p role="alert" data-testid="soc-action-error" className="border-2 border-dashed border-marker bg-white px-3 py-2 font-body text-base text-marker" style={{ borderRadius: wobblySm }}>
                  {actionError}
                </p>
              )}
            </div>

            <div className="mt-4" aria-live="polite">
              {threatsLoading && (
                <p role="status" className="font-body text-lg text-pencil/75">Loading threat queue...</p>
              )}
              {!threatsLoading && threatsError && (
                <p role="alert" className="border-2 border-dashed border-marker bg-white p-4 font-body text-base text-marker" style={{ borderRadius: wobblyMd }}>
                  {threatsError}
                </p>
              )}
              {!threatsLoading && !threatsError && threatsData && threatsData.items.length === 0 && (
                <p className="border-2 border-dashed border-pencil/40 bg-white/70 p-4 font-body text-lg" style={{ borderRadius: wobblyMd }}>
                  No threats match these filters.
                </p>
              )}
              {!threatsLoading && !threatsError && threatsData && threatsData.items.length > 0 && (
                <>
                  <ul className="space-y-3">
                    {threatsData.items.map((threat) => (
                      <li
                        key={threat.report_id}
                        data-testid={`soc-threat-row-${threat.email_id}`}
                        className="border-2 border-pencil bg-white p-4 shadow-sketch-card"
                        style={{ borderRadius: wobblyMd }}
                      >
                        <div className="flex flex-wrap items-start justify-between gap-3">
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <RiskBadge level={threat.risk_level} score={threat.risk_score} />
                              {threat.is_incomplete && (
                                <span className="inline-block -rotate-2 border-2 border-dashed border-marker bg-white px-2 py-0.5 font-heading text-sm uppercase text-marker" style={{ borderRadius: wobblySm }}>
                                  INCOMPLETE
                                </span>
                              )}
                              <span className="border-2 border-dashed border-pencil/50 px-2 py-0.5 font-heading text-sm uppercase" style={{ borderRadius: wobblySm }}>
                                {folderLabel(threat.folder)}
                              </span>
                            </div>
                            <p className="mt-2 break-words font-heading text-xl">{threat.subject || '(no subject)'}</p>
                            <p className="break-words font-body text-base text-pencil/75">From: {threat.sender || 'unknown sender'}</p>
                            <p className="font-body text-sm text-pencil/65">
                              Owner: {threat.owner_email || 'unassigned'} &middot; Account: {threat.account_address || 'unknown'} &middot; {threat.received_at ? formatDate(threat.received_at) : formatDate(threat.created_at)}
                            </p>
                          </div>
                          <WobblyButton type="button" variant="secondary" className="h-10 px-3 text-base" onClick={() => navigate(`/emails/${threat.email_id}`)}>
                            <FileSearch size={18} strokeWidth={2.5} aria-hidden="true" />
                            Open report
                          </WobblyButton>
                        </div>
                        <div className="mt-3 flex flex-wrap items-center gap-2" aria-label={`Overrides for email ${threat.email_id}`}>
                          <WobblyButton
                            type="button"
                            variant="secondary"
                            className="h-10 px-3 text-sm"
                            disabled={actionBusy !== null || threat.folder === 'quarantine'}
                            onClick={() => void runOverride(threat, 'quarantine', 'AI-Quarantine')}
                          >
                            <Ban size={16} strokeWidth={2.5} aria-hidden="true" />
                            {actionBusy === `${threat.email_id}:quarantine` ? 'Working...' : 'Quarantine'}
                          </WobblyButton>
                          <WobblyButton
                            type="button"
                            variant="secondary"
                            className="h-10 px-3 text-sm"
                            disabled={actionBusy !== null || threat.folder === 'verified'}
                            onClick={() => void runOverride(threat, 'verify', 'AI-Verified')}
                          >
                            <BadgeCheck size={16} strokeWidth={2.5} aria-hidden="true" />
                            {actionBusy === `${threat.email_id}:verify` ? 'Working...' : 'Verify'}
                          </WobblyButton>
                          <WobblyButton
                            type="button"
                            variant="secondary"
                            className="h-10 px-3 text-sm"
                            disabled={actionBusy !== null || threat.folder === 'spam'}
                            onClick={() => void runOverride(threat, 'spam', 'Spam')}
                          >
                            <Ban size={16} strokeWidth={2.5} aria-hidden="true" />
                            {actionBusy === `${threat.email_id}:spam` ? 'Working...' : 'Mark spam'}
                          </WobblyButton>
                          {(threat.folder === 'quarantine' || threat.folder === 'spam') && (
                            <WobblyButton
                              type="button"
                              variant="secondary"
                              className="h-10 px-3 text-sm"
                              disabled={actionBusy !== null}
                              onClick={() => void runOverride(threat, 'inbox', 'Inbox')}
                            >
                              {actionBusy === `${threat.email_id}:inbox` ? 'Working...' : 'Move to Inbox'}
                            </WobblyButton>
                          )}
                          <span className="font-body text-sm text-pencil/60">
                            Report #{threat.report_id}
                          </span>
                        </div>
                      </li>
                    ))}
                  </ul>
                  <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
                    <p className="font-body text-base text-pencil/70">
                      Showing {offset + 1}&ndash;{Math.min(offset + threatsData.items.length, threatsData.total)} of {threatsData.total}
                    </p>
                    <div className="flex items-center gap-2">
                      <WobblyButton
                        type="button"
                        variant="secondary"
                        className="h-10 px-3 text-base"
                        disabled={offset === 0}
                        onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                      >
                        <ChevronLeft size={18} strokeWidth={2.5} aria-hidden="true" />
                        Previous
                      </WobblyButton>
                      <WobblyButton
                        type="button"
                        variant="secondary"
                        className="h-10 px-3 text-base"
                        disabled={offset + PAGE_SIZE >= threatsData.total}
                        onClick={() => setOffset(offset + PAGE_SIZE)}
                      >
                        Next
                        <ChevronRight size={18} strokeWidth={2.5} aria-hidden="true" />
                      </WobblyButton>
                    </div>
                  </div>
                </>
              )}
            </div>
          </section>
        )}

        {tab === 'accounts' && (
          <WobblyCard className="p-5">
            <h2 className="font-heading flex items-center gap-2 text-2xl">
              <Activity size={22} strokeWidth={2.5} aria-hidden="true" />
              Accounts, sync and watch health
            </h2>
            <div className="mt-4" aria-live="polite">
              {accountsError && (
                <p role="alert" className="font-body text-lg text-marker">{accountsError}</p>
              )}
              {accounts === null && !accountsError && (
                <p role="status" className="font-body text-lg text-pencil/70">Loading account health...</p>
              )}
              {accounts !== null && accounts.length === 0 && (
                <p className="font-body text-lg text-pencil/70">No mail accounts connected yet.</p>
              )}
              {accounts !== null && accounts.length > 0 && (
                <ul className="grid gap-3">
                  {accounts.map((account) => (
                    <li
                      key={account.account_id}
                      data-testid={`soc-account-row-${account.account_id}`}
                      className="border-b-2 border-dashed border-pencil/30 pb-3 font-body text-base"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <p className="break-words font-heading text-lg">{account.address}</p>
                        <span className="border-2 border-dashed border-pencil/50 px-2 font-heading text-sm uppercase" style={{ borderRadius: wobblySm }}>
                          {account.provider}
                        </span>
                        <span className={`border-2 px-2 font-heading text-sm uppercase ${
                          account.sync_status === 'error'
                            ? 'border-marker text-marker'
                            : 'border-ballpoint text-ballpoint'
                        }`} style={{ borderRadius: wobblySm }}>
                          sync: {account.sync_status}
                        </span>
                        <span className={`border-2 px-2 font-heading text-sm uppercase ${
                          account.watch_active ? 'border-ballpoint text-ballpoint' : 'border-pencil/50 text-pencil/60'
                        }`} style={{ borderRadius: wobblySm }}>
                          {account.watch_active ? 'watch active' : 'watch inactive'}
                        </span>
                      </div>
                      <p className="text-pencil/75">
                        Owner: {account.owner_email || 'unassigned'} &middot; status: {account.status} &middot; auth: {account.auth_type}
                        {account.has_gmail_tokens ? ' · encrypted OAuth tokens stored' : ''}
                      </p>
                      <p className="text-sm text-pencil/65">
                        Last sync: {account.last_sync ? formatDate(account.last_sync) : 'never'}
                        {account.watch_expires_at ? ` · watch expires ${formatDate(account.watch_expires_at)}` : ''}
                      </p>
                      {account.last_error && (
                        <p role="alert" className="mt-1 break-words text-sm text-marker">
                          Last error: {account.last_error}
                        </p>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </WobblyCard>
        )}

        {tab === 'allowlist' && (
          <WobblyCard className="p-5">
            <h2 className="font-heading flex items-center gap-2 text-2xl">
              <Star size={22} strokeWidth={2.5} aria-hidden="true" />
              Trusted senders oversight
            </h2>
            <p className="mt-1 font-body text-base text-pencil/70">
              Read-only oversight of every customer&apos;s Special Queue allowlist. Each user
              manages their own entries from their inbox or Trusted senders page.
            </p>
            <div className="mt-4" aria-live="polite">
              {allowlistError && (
                <p role="alert" className="font-body text-lg text-marker">{allowlistError}</p>
              )}
              {allowlist === null && !allowlistError && (
                <p role="status" className="font-body text-lg text-pencil/70">Loading trusted senders...</p>
              )}
              {allowlist !== null && allowlist.length === 0 && (
                <p className="font-body text-lg text-pencil/70">No trusted senders configured yet.</p>
              )}
              {allowlist !== null && allowlist.length > 0 && (
                <ul className="grid gap-3">
                  {allowlist.map((entry) => (
                    <li
                      key={entry.allowed_id}
                      data-testid={`soc-allowlist-row-${entry.allowed_id}`}
                      className="border-b-2 border-dashed border-pencil/30 pb-3 font-body text-base"
                    >
                      <p className="break-words font-heading text-lg">{entry.value}</p>
                      <p className="text-pencil/75">
                        {entry.kind === 'domain' ? 'domain + subdomains' : 'exact email'} &middot; owner {entry.owner_email || 'unknown'}
                      </p>
                      {entry.note && <p className="break-words text-pencil/70">Note: {entry.note}</p>}
                      <p className="text-sm text-pencil/55">
                        Added {entry.created_at ? formatDate(entry.created_at) : 'recently'}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </WobblyCard>
        )}

        {tab === 'audit' && (
          <WobblyCard className="p-5">
            <h2 className="font-heading flex items-center gap-2 text-2xl">
              <History size={22} strokeWidth={2.5} aria-hidden="true" />
              Recent mailbox action audit
            </h2>
            <form className="mt-4 flex flex-wrap items-end gap-3" onSubmit={applyAuditFilters} aria-label="Audit filters">
              <div className="flex flex-col gap-1">
                <label htmlFor="soc-audit-action" className="font-heading text-base">Action</label>
                <input
                  id="soc-audit-action"
                  value={auditAction}
                  onChange={(event) => setAuditAction(event.target.value)}
                  placeholder="quarantine, send, allowlist_add..."
                  className="h-11 w-64 border-2 border-pencil bg-white px-3 font-body text-base"
                  style={{ borderRadius: wobblySm }}
                />
              </div>
              <div className="flex flex-col gap-1">
                <label htmlFor="soc-audit-result" className="font-heading text-base">Result</label>
                <select
                  id="soc-audit-result"
                  value={auditResult}
                  onChange={(event) => setAuditResult(event.target.value)}
                  className="h-11 border-2 border-pencil bg-white px-3 font-body text-base"
                  style={{ borderRadius: wobblySm }}
                >
                  <option value="">Any</option>
                  <option value="ok">ok</option>
                  <option value="error">error</option>
                </select>
              </div>
              <WobblyButton type="submit" className="h-11 px-4 text-base">Filter audit</WobblyButton>
            </form>
            <div className="mt-4" aria-live="polite">
              {auditError && (
                <p role="alert" className="font-body text-lg text-marker">{auditError}</p>
              )}
              {audit === null && !auditError && (
                <p role="status" className="font-body text-lg text-pencil/70">Loading audit log...</p>
              )}
              {audit && audit.items.length === 0 && (
                <p className="font-body text-lg text-pencil/70">No mailbox actions recorded yet.</p>
              )}
              {audit && audit.items.length > 0 && (
                <>
                  <ul className="grid gap-3">
                    {audit.items.map((entry) => (
                      <li
                        key={entry.audit_id}
                        data-testid={`soc-audit-row-${entry.audit_id}`}
                        className="border-b-2 border-dashed border-pencil/30 pb-3 font-body text-base"
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="border-2 border-pencil bg-white px-2 font-heading text-sm uppercase" style={{ borderRadius: wobblySm }}>
                            {entry.action}
                          </span>
                          <span className={`border-2 px-2 font-heading text-sm uppercase ${
                            entry.result === 'ok' ? 'border-ballpoint text-ballpoint' : 'border-marker text-marker'
                          }`} style={{ borderRadius: wobblySm }}>
                            {entry.result}
                          </span>
                          <span className="text-pencil/65">{formatDate(entry.created_at)}</span>
                        </div>
                        <p className="mt-1 text-pencil/80">
                          User: {entry.user_email || 'system'} &middot; Account: {entry.account_address || 'n/a'}
                          {entry.message_id ? ` · Message: ${entry.message_id}` : ''}
                        </p>
                        {(entry.labels_before.length > 0 || entry.labels_after.length > 0) && (
                          <p className="break-words text-sm text-pencil/65">
                            Labels: [{entry.labels_before.join(', ') || 'none'}] &rarr; [{entry.labels_after.join(', ') || 'none'}]
                          </p>
                        )}
                        {entry.detail && <p className="break-words text-sm text-pencil/70">{entry.detail}</p>}
                      </li>
                    ))}
                  </ul>
                  <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
                    <p className="font-body text-base text-pencil/70">
                      Showing {auditOffset + 1}&ndash;{Math.min(auditOffset + audit.items.length, audit.total)} of {audit.total}
                    </p>
                    <div className="flex items-center gap-2">
                      <WobblyButton
                        type="button"
                        variant="secondary"
                        className="h-10 px-3 text-base"
                        disabled={auditOffset === 0}
                        onClick={() => setAuditOffset(Math.max(0, auditOffset - 50))}
                      >
                        <ChevronLeft size={18} strokeWidth={2.5} aria-hidden="true" />
                        Previous
                      </WobblyButton>
                      <WobblyButton
                        type="button"
                        variant="secondary"
                        className="h-10 px-3 text-base"
                        disabled={auditOffset + 50 >= audit.total}
                        onClick={() => setAuditOffset(auditOffset + 50)}
                      >
                        Next
                        <ChevronRight size={18} strokeWidth={2.5} aria-hidden="true" />
                      </WobblyButton>
                    </div>
                  </div>
                </>
              )}
            </div>
          </WobblyCard>
        )}
      </div>
    </div>
  );
}

import { useCallback, useEffect, useRef, useState } from 'react';
import {
  ChevronLeft,
  ChevronRight,
  Clock3,
  FilterX,
  RefreshCw,
} from 'lucide-react';
import { ApiError, fetchEmails } from '../api';
import { PullRefreshIndicator } from '../components/PullToRefresh';
import { usePullToRefresh } from '../hooks/usePullToRefresh';
import { RiskBadge } from '../components/RiskBadge';
import { WobblyButton } from '../components/WobblyButton';
import { formatDate } from '../format';
import {
  buildInboxRoute,
  inboxFolder,
  inboxIncompleteFilter,
  inboxLevelFilter,
  inboxOffset,
  inboxReadFilter,
  inboxSearch,
} from '../routing';
import type { InboxReadFilter } from '../routing';
import { wobblyMd, wobblySm } from '../theme/tokens';
import type { EmailListOut, RiskLevel } from '../types';

const PAGE_SIZE = 25;

const FOLDER_TITLES: Record<string, string> = {
  all: 'All mail',
  inbox: 'Inbox',
  unverified: 'Unverified',
  sent: 'Sent',
  special_queue: 'Special Queue',
  verified: 'AI-Verified',
  quarantine: 'AI-Quarantine',
  spam: 'Spam',
};

function folderTitle(folder: string): string {
  if (folder.startsWith('custom:')) {
    return folder.split(':', 2)[1]?.replace(/^AI-Folder-/, '') || 'Custom folder';
  }
  return FOLDER_TITLES[folder] ?? 'Inbox';
}

function emptyStateCopy(
  folder: string,
  filtersActive: boolean,
  folderLabel: string,
): { title: string; hint: string } {
  if (filtersActive) {
    return {
      title: 'No mail matches these filters',
      hint: 'Try clearing a filter or searching for a different sender, subject or phrase.',
    };
  }
  switch (folder) {
    case 'all':
      return {
        title: 'Your mailbox is empty',
        hint: 'Synced Gmail mail and uploaded .eml files will appear here after analysis.',
      };
    case 'inbox':
      return {
        title: 'Inbox zero ? you are all caught up',
        hint: 'New Gmail mail appears here automatically; suspicious mail is routed to AI-Quarantine or Spam.',
      };
    case 'unverified':
      return {
        title: 'No mail waiting for verification',
        hint: 'Newly synced Gmail messages appear here while they are being analysed, then move to their routed folder.',
      };
    case 'verified':
      return {
        title: 'No AI-Verified mail yet',
        hint: 'Complete, low-risk checks land here automatically when they pass analysis.',
      };
    case 'quarantine':
      return {
        title: 'AI-Quarantine is empty',
        hint: 'Phishing-style or high-risk mail caught by the analyzers will be held here for review.',
      };
    case 'spam':
      return {
        title: 'No mail in Spam yet',
        hint: 'Spam-style mail detected by the analyzers will appear here automatically.',
      };
    case 'special_queue':
      return {
        title: 'No trusted mail yet',
        hint: 'Messages from senders or domains you always allow appear here without deep scanning.',
      };
    case 'sent':
      return {
        title: 'No sent mail yet',
        hint: 'Mail you send from Compose or Reply appears here as a read copy.',
      };
    default:
      return {
        title: `No mail in ${folderLabel} yet`,
        hint: 'Messages routed to this folder will appear here automatically.',
      };
  }
}

interface MailInboxPageProps {
  token: string;
  route: string;
  navigate: (next: string) => void;
  onUnauthorized: () => void;
  onMailboxChanged?: () => void;
}

interface InboxResult {
  key: string;
  data: EmailListOut | null;
  error: string | null;
}

/** Gmail-like inbox list in the hand-drawn sketchbook style with unread and risk filters. */
export function MailInboxPage({
  token,
  route,
  navigate,
  onUnauthorized,
  onMailboxChanged,
}: MailInboxPageProps) {
  const folder = inboxFolder(route);
  const search = inboxSearch(route);
  const offset = inboxOffset(route);
  const readFilter = inboxReadFilter(route);
  const levelFilter = inboxLevelFilter(route);
  const incompleteFilter = inboxIncompleteFilter(route);
  const [autoTick, setAutoTick] = useState(0);
  const [refreshing, setRefreshing] = useState(false);
  const [result, setResult] = useState<InboxResult | null>(null);
  const inboxRef = useRef<HTMLDivElement>(null);
  const requestKey = `${token}|${folder}|${search}|${offset}|${readFilter}|${levelFilter}|${incompleteFilter}`;

  useEffect(() => {
    let active = true;
    fetchEmails(token, {
      folder: folder === 'all' ? undefined : folder,
      search: search || undefined,
      unread: readFilter === 'unread' ? true : readFilter === 'read' ? false : undefined,
      level: levelFilter || undefined,
      incomplete: incompleteFilter ? true : undefined,
      limit: PAGE_SIZE,
      offset,
    })
      .then((payload) => {
        if (active) {
          setResult({ key: requestKey, data: payload, error: null });
          setRefreshing(false);
          // Keep sidebar unread numbers in step after sync/refresh.
          onMailboxChanged?.();
        }
      })
      .catch((caught: unknown) => {
        if (!active) {
          return;
        }
        setRefreshing(false);
        if (caught instanceof ApiError && caught.status === 401) {
          onUnauthorized();
          return;
        }
        setResult({
          key: requestKey,
          data: null,
          error: caught instanceof Error ? caught.message : 'Could not load mail',
        });
      });
    return () => {
      active = false;
    };
  }, [
    token,
    folder,
    search,
    offset,
    readFilter,
    levelFilter,
    incompleteFilter,
    autoTick,
    requestKey,
    onUnauthorized,
    onMailboxChanged,
  ]);

  // Auto-refresh like a real mailbox; new mail/sync results appear without user action.
  useEffect(() => {
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        setRefreshing(true);
        setAutoTick((value) => value + 1);
      }
    }, 5000);
    return () => window.clearInterval(timer);
  }, [token, folder, search, offset, readFilter, levelFilter, incompleteFilter]);

  const current = result?.key === requestKey ? result : null;
  const loading = current === null;
  const data = current?.data ?? null;
  const error = current?.error ?? null;

  const triggerRefresh = useCallback(() => {
    setRefreshing(true);
    setAutoTick((value) => value + 1);
    onMailboxChanged?.();
  }, [onMailboxChanged]);

  const retry = triggerRefresh;

  const { pullDistance, phase: pullPhase } = usePullToRefresh({
    containerRef: inboxRef,
    onRefresh: triggerRefresh,
    refreshing,
    disabled: loading,
  });

  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const rangeStart = total === 0 ? 0 : offset + 1;
  const rangeEnd = offset + items.length;
  const title = folderTitle(folder);
  const hasFilters = readFilter !== '' || levelFilter !== '' || incompleteFilter;
  const filtersActive = hasFilters || search !== '';

  const go = (overrides: {
    status?: InboxReadFilter;
    level?: '' | RiskLevel;
    incomplete?: boolean;
    offset?: number;
  }) => {
    navigate(
      buildInboxRoute({
        folder,
        q: search,
        status: overrides.status ?? readFilter,
        level: overrides.level ?? levelFilter,
        incomplete: overrides.incomplete ?? incompleteFilter,
        offset: overrides.offset ?? 0,
      }),
    );
  };

  const clearFilters = () => {
    navigate(
      buildInboxRoute({
        folder,
        q: search,
        status: '',
        level: '',
        incomplete: false,
        offset: 0,
      }),
    );
  };

  const selectClass =
    'h-10 border-2 border-pencil bg-white px-3 font-body text-base text-pencil focus:border-ballpoint focus:outline-none focus:ring-2 focus:ring-ballpoint/20';

  return (
    <div data-testid="mail-inbox" ref={inboxRef} className="relative">
      <PullRefreshIndicator distance={pullDistance} phase={pullPhase} />
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="font-body text-base uppercase tracking-wide text-ballpoint">
            Mailbox {search ? `· search "${search}"` : ''}
          </p>
          <h1 className="font-heading text-4xl leading-tight md:text-5xl">{title}</h1>
          <p className="mt-1 max-w-2xl font-body text-lg text-pencil/75">
            AI routes mail automatically: malicious to AI-Quarantine, spam to Spam, clean verified
            mail to AI-Verified, and trusted senders to Special Queue. Unread messages are bright
            and bold; opened mail turns muted and its unread count drops. Mail auto-syncs and
            auto-refreshes; swipe down on the list (trackpad or touchscreen) or click Refresh any
            time.
          </p>
        </div>
        <button
          type="button"
          onClick={triggerRefresh}
          className="inline-flex h-12 items-center gap-2 border-[3px] border-pencil bg-white px-5 font-body text-lg shadow-sketch transition-transform duration-100 hover:rotate-1 hover:translate-x-[2px] hover:translate-y-[2px] hover:bg-ballpoint hover:text-white hover:shadow-sketch-sm active:translate-x-[4px] active:translate-y-[4px] active:shadow-none focus-visible:ring-2 focus-visible:ring-ballpoint/40"
          style={{ borderRadius: wobblySm }}
        >
          <RefreshCw size={20} strokeWidth={2.5} aria-hidden="true" />
          Refresh
        </button>
      </div>

      {(loading || (refreshing && pullPhase !== 'refreshing')) && (
        <div
          data-testid="mail-refresh-bar"
          role="status"
          aria-label="Refreshing mail"
          className="sticky top-0 z-20 mt-4 h-2 w-full overflow-hidden border-2 border-pencil bg-white"
          style={{ borderRadius: wobblySm }}
        >
          <div className="aetd-refresh-bar-inner" />
        </div>
      )}

      <section
        className="mt-5 flex flex-wrap items-end gap-3 border-2 border-dashed border-pencil/50 bg-white/80 p-3"
        style={{ borderRadius: wobblyMd }}
        aria-label="Inbox filters"
      >
        <div className="flex flex-col gap-1">
          <label htmlFor="inbox-read-filter" className="font-heading text-base">
            Read state
          </label>
          <select
            id="inbox-read-filter"
            value={readFilter}
            onChange={(event) => go({ status: event.target.value as InboxReadFilter })}
            className={selectClass}
            style={{ borderRadius: wobblySm }}
          >
            <option value="">All mail</option>
            <option value="unread">Unread only</option>
            <option value="read">Read only</option>
          </select>
        </div>
        <div className="flex flex-col gap-1">
          <label htmlFor="inbox-level-filter" className="font-heading text-base">
            Risk level
          </label>
          <select
            id="inbox-level-filter"
            value={levelFilter}
            onChange={(event) => go({ level: event.target.value as '' | RiskLevel })}
            className={selectClass}
            style={{ borderRadius: wobblySm }}
          >
            <option value="">All levels</option>
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
        </div>
        <label
          className="flex h-10 cursor-pointer items-center gap-2 border-2 border-pencil bg-white px-3 font-body text-base"
          style={{ borderRadius: wobblySm }}
        >
          <input
            type="checkbox"
            checked={incompleteFilter}
            onChange={(event) => go({ incomplete: event.target.checked })}
            className="h-4 w-4 accent-ballpoint"
          />
          INCOMPLETE only
        </label>
        {hasFilters && (
          <WobblyButton
            type="button"
            variant="secondary"
            className="h-10 px-3 text-base"
            onClick={clearFilters}
          >
            <FilterX size={18} strokeWidth={2.5} aria-hidden="true" />
            Clear filters
          </WobblyButton>
        )}
        <span className="ml-auto font-body text-sm text-pencil/65">
          {total} message{total === 1 ? '' : 's'} match
        </span>
      </section>

      <div className="mt-5" aria-live="polite">
        {loading && (
          <p className="font-body text-xl text-pencil/75" role="status">
            Opening the mailbag...
          </p>
        )}

        {!loading && error && (
          <div
            role="alert"
            className="border-2 border-dashed border-marker bg-white p-5 font-body text-lg text-marker shadow-sketch-card"
            style={{ borderRadius: wobblyMd }}
          >
            <p className="font-heading text-2xl">Could not load mail</p>
            <p className="mt-1 text-pencil/80">{error}</p>
            <WobblyButton variant="secondary" className="mt-4" onClick={retry}>
              Try again
            </WobblyButton>
          </div>
        )}

        {!loading && !error && data !== null && items.length === 0 && (
          <div
            className="border-2 border-dashed border-pencil/50 bg-white/70 p-6 font-body text-lg shadow-sketch-card"
            style={{ borderRadius: wobblyMd }}
          >
            <p className="font-heading text-2xl">
              {emptyStateCopy(folder, filtersActive, title).title}
            </p>
            <p className="mt-1 text-pencil/75">
              {emptyStateCopy(folder, filtersActive, title).hint}
            </p>
          </div>
        )}

        {!loading && !error && items.length > 0 && (
          <>
            <ul className="space-y-3">
              {items.map((item) => {
                const unread = !item.is_read;
                return (
                  <li key={item.email_id}>
                    <button
                      type="button"
                      data-testid={`mail-row-${item.email_id}`}
                      data-folder={item.folder ?? 'inbox'}
                      data-has-report={item.report ? 'true' : 'false'}
                      data-read={unread ? 'false' : 'true'}
                      onClick={() => navigate(`/emails/${item.email_id}`)}
                      className={`block w-full border-2 p-4 text-left transition-transform duration-100 hover:-rotate-[0.4deg] focus-visible:ring-2 focus-visible:ring-ballpoint/40 ${
                        unread
                          ? 'border-[3px] border-pencil bg-white shadow-sketch'
                          : 'border-pencil/35 bg-white/55 shadow-none hover:border-pencil hover:bg-white hover:shadow-sketch-card'
                      }`}
                      style={{ borderRadius: wobblyMd }}
                    >
                      <span className="flex flex-wrap items-start justify-between gap-2">
                        <span className="flex min-w-0 flex-wrap items-center gap-2">
                          {unread ? (
                            <span
                              className="inline-flex items-center gap-1.5 border-2 border-ballpoint bg-paper px-2 py-0.5 font-heading text-xs uppercase tracking-wide text-ballpoint"
                              style={{ borderRadius: wobblySm }}
                            >
                              <span
                                aria-hidden="true"
                                className="h-2 w-2 rounded-full bg-ballpoint"
                              />
                              UNREAD
                            </span>
                          ) : (
                            <span
                              className="border border-pencil/35 px-2 py-0.5 font-heading text-xs uppercase tracking-wide text-pencil/50"
                              style={{ borderRadius: wobblySm }}
                            >
                              READ
                            </span>
                          )}
                          {item.report ? (
                            <RiskBadge
                              level={item.report.risk_level}
                              score={item.report.risk_score}
                            />
                          ) : (
                            <span
                              className="inline-flex items-center gap-1 border-2 border-dashed border-pencil/50 px-2 py-0.5 font-heading text-sm uppercase text-pencil/70"
                              style={{ borderRadius: wobblySm }}
                            >
                              <Clock3 size={14} strokeWidth={2.5} aria-hidden="true" />
                              {item.status === 'failed' ? 'Parse failed' : 'Analysing'}
                            </span>
                          )}
                          {item.report?.is_incomplete && (
                            <span
                              className="inline-block -rotate-2 border-2 border-dashed border-marker bg-white px-2 py-0.5 font-heading text-sm uppercase text-marker"
                              style={{ borderRadius: wobblySm }}
                            >
                              INCOMPLETE
                            </span>
                          )}
                        </span>
                        <time
                          className={`font-body text-sm ${unread ? 'font-heading text-pencil/80' : 'text-pencil/55'}`}
                          dateTime={item.received_at ?? undefined}
                        >
                          {item.received_at ? formatDate(item.received_at) : 'time unknown'}
                        </time>
                      </span>
                      <span
                        className={`mt-2 block break-words font-heading text-xl leading-snug ${
                          unread ? 'text-pencil' : 'text-pencil/65'
                        }`}
                      >
                        {item.subject || '(no subject)'}
                      </span>
                      <span
                        className={`mt-0.5 block break-words font-body text-base ${
                          unread ? 'text-pencil/85' : 'text-pencil/60'
                        }`}
                      >
                        {item.folder === 'sent'
                          ? `To: ${item.recipients || 'recipient'}`
                          : `From: ${item.sender || 'unknown sender'}`}
                      </span>
                      {item.snippet && (
                        <span
                          className={`mt-1 line-clamp-2 block break-words font-body text-base ${
                            unread ? 'text-pencil/70' : 'text-pencil/50'
                          }`}
                        >
                          {item.snippet}
                        </span>
                      )}
                    </button>
                  </li>
                );
              })}
            </ul>

            <div className="mt-6 flex flex-wrap items-center justify-between gap-4">
              <p className="font-body text-base text-pencil/70">
                Showing {rangeStart}&ndash;{rangeEnd} of {total}
              </p>
              <div className="flex items-center gap-3">
                <WobblyButton
                  variant="secondary"
                  disabled={offset === 0}
                  onClick={() => go({ offset: Math.max(0, offset - PAGE_SIZE) })}
                >
                  <ChevronLeft size={20} strokeWidth={3} aria-hidden="true" />
                  Previous
                </WobblyButton>
                <WobblyButton
                  variant="secondary"
                  disabled={offset + PAGE_SIZE >= total}
                  onClick={() => go({ offset: offset + PAGE_SIZE })}
                >
                  Next
                  <ChevronRight size={20} strokeWidth={3} aria-hidden="true" />
                </WobblyButton>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

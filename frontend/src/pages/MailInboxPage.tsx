import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import {
  ChevronLeft,
  ChevronRight,
  Clock3,
  FileText,
  RefreshCw,
  Upload,
} from 'lucide-react';
import { ApiError, fetchEmails, uploadEmail } from '../api';
import { RiskBadge } from '../components/RiskBadge';
import { WobblyButton } from '../components/WobblyButton';
import { formatDate } from '../format';
import { buildInboxRoute, inboxFolder, inboxOffset, inboxSearch } from '../routing';
import { wobblyMd, wobblySm } from '../theme/tokens';
import type { EmailListOut } from '../types';

const PAGE_SIZE = 25;

const FOLDER_TITLES: Record<string, string> = {
  all: 'All mail',
  inbox: 'Inbox',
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

interface MailInboxPageProps {
  token: string;
  route: string;
  navigate: (next: string) => void;
  onUnauthorized: () => void;
}

interface InboxResult {
  key: string;
  data: EmailListOut | null;
  error: string | null;
}

/** Gmail-like inbox list in the hand-drawn sketchbook style. */
export function MailInboxPage({ token, route, navigate, onUnauthorized }: MailInboxPageProps) {
  const folder = inboxFolder(route);
  const search = inboxSearch(route);
  const offset = inboxOffset(route);
  const [reloadKey, setReloadKey] = useState(0);
  const [result, setResult] = useState<InboxResult | null>(null);
  const [uploadBusy, setUploadBusy] = useState(false);
  const [uploadNotice, setUploadNotice] = useState<string | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const requestKey = `${token}|${folder}|${search}|${offset}|${reloadKey}`;

  useEffect(() => {
    let active = true;
    fetchEmails(token, {
      folder: folder === 'all' ? undefined : folder,
      search: search || undefined,
      limit: PAGE_SIZE,
      offset,
    })
      .then((payload) => {
        if (active) {
          setResult({ key: requestKey, data: payload, error: null });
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
        setResult({
          key: requestKey,
          data: null,
          error: caught instanceof Error ? caught.message : 'Could not load mail',
        });
      });
    return () => {
      active = false;
    };
  }, [token, folder, search, offset, reloadKey, requestKey, onUnauthorized]);

  const current = result?.key === requestKey ? result : null;
  const loading = current === null;
  const data = current?.data ?? null;
  const error = current?.error ?? null;

  const retry = useCallback(() => setReloadKey((value) => value + 1), []);

  const handleUpload = useCallback(
    async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      const file = fileInputRef.current?.files?.[0];
      if (!file) {
        setUploadError('Choose an .eml file first.');
        setUploadNotice(null);
        return;
      }
      setUploadBusy(true);
      setUploadError(null);
      setUploadNotice(null);
      try {
        const payload = await uploadEmail(token, file);
        const note = payload.parse_error ? ` Parse issue: ${payload.parse_error}.` : '';
        setUploadNotice(
          payload.duplicate
            ? `Already in the casebook as email #${payload.email_id}.${note}`
            : `Uploaded ${file.name} as email #${payload.email_id}. Analysis is queued - refresh in a moment to see its report.${note}`,
        );
        if (fileInputRef.current) {
          fileInputRef.current.value = '';
        }
        setReloadKey((value) => value + 1);
      } catch (caught) {
        if (caught instanceof ApiError && caught.status === 401) {
          onUnauthorized();
          return;
        }
        setUploadError(caught instanceof Error ? caught.message : 'Upload failed');
      } finally {
        setUploadBusy(false);
      }
    },
    [token, onUnauthorized],
  );

  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const rangeStart = total === 0 ? 0 : offset + 1;
  const rangeEnd = offset + items.length;
  const title = folderTitle(folder);

  const goToOffset = (nextOffset: number) => {
    navigate(buildInboxRoute({ folder, q: search, offset: Math.max(0, nextOffset) }));
  };

  return (
    <div data-testid="mail-inbox">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="font-body text-base uppercase tracking-wide text-ballpoint">
            Mailbox {search ? `· search "${search}"` : ''}
          </p>
          <h1 className="font-heading text-4xl leading-tight md:text-5xl">{title}</h1>
          <p className="mt-1 max-w-2xl font-body text-lg text-pencil/75">
            Scanned mail lands here like a regular inbox. Open any message to see its Forensic
            Diagnosis X-Ray, move it between folders, or reply safely.
          </p>
        </div>
        <button
          type="button"
          onClick={retry}
          className="inline-flex h-12 items-center gap-2 border-[3px] border-pencil bg-white px-5 font-body text-lg shadow-sketch transition-transform duration-100 hover:rotate-1 hover:translate-x-[2px] hover:translate-y-[2px] hover:bg-ballpoint hover:text-white hover:shadow-sketch-sm active:translate-x-[4px] active:translate-y-[4px] active:shadow-none focus-visible:ring-2 focus-visible:ring-ballpoint/40"
          style={{ borderRadius: wobblySm }}
        >
          <RefreshCw size={20} strokeWidth={2.5} aria-hidden="true" />
          Refresh
        </button>
      </div>

      <details
        className="mt-5 border-2 border-dashed border-pencil/60 bg-white/80 p-4 shadow-sketch-card"
        style={{ borderRadius: wobblyMd }}
      >
        <summary className="flex cursor-pointer items-center gap-2 font-heading text-xl">
          <FileText size={20} strokeWidth={2.5} aria-hidden="true" />
          Upload an .eml file
        </summary>
        <form
          className="mt-3 flex flex-wrap items-end gap-4"
          onSubmit={handleUpload}
          aria-label="Upload an email"
        >
          <div className="min-w-[220px] flex-1">
            <label htmlFor="eml-upload" className="block font-heading text-lg text-pencil">
              Upload an email (.eml)
            </label>
            <input
              ref={fileInputRef}
              id="eml-upload"
              name="file"
              type="file"
              accept=".eml,message/rfc822"
              className="mt-2 block w-full cursor-pointer border-2 border-pencil bg-paper px-3 py-2 font-body text-base file:mr-3 file:cursor-pointer file:border-2 file:border-pencil file:bg-postit file:px-3 file:py-1 file:font-body file:text-base file:text-pencil focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ballpoint/40"
              style={{ borderRadius: wobblySm }}
            />
          </div>
          <WobblyButton type="submit" disabled={uploadBusy}>
            <Upload size={20} strokeWidth={3} aria-hidden="true" />
            {uploadBusy ? 'Uploading...' : 'Upload & queue analysis'}
          </WobblyButton>
        </form>
        <div className="mt-2" aria-live="polite">
          {uploadNotice && (
            <p
              role="status"
              className="border-2 border-dashed border-ballpoint bg-paper px-3 py-2 font-body text-base text-ballpoint"
              style={{ borderRadius: wobblySm }}
            >
              {uploadNotice}
            </p>
          )}
          {uploadError && (
            <p
              role="alert"
              className="border-2 border-dashed border-marker bg-white px-3 py-2 font-body text-base text-marker"
              style={{ borderRadius: wobblySm }}
            >
              {uploadError}
            </p>
          )}
        </div>
      </details>

      <div className="mt-6" aria-live="polite">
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
              {search ? 'No mail matches this search' : `No mail in ${title} yet`}
            </p>
            <p className="mt-1 text-pencil/75">
              {search
                ? 'Try a different sender, subject or phrase.'
                : 'Connect Gmail to sync your mailbox, or upload an .eml file above.'}
            </p>
          </div>
        )}

        {!loading && !error && items.length > 0 && (
          <>
            <ul className="space-y-3">
              {items.map((item) => (
                <li key={item.email_id}>
                  <button
                    type="button"
                    data-testid={`mail-row-${item.email_id}`}
                    data-folder={item.folder ?? 'inbox'}
                    data-has-report={item.report ? 'true' : 'false'}
                    onClick={() => navigate(`/emails/${item.email_id}`)}
                    className="block w-full border-2 border-pencil bg-white p-4 text-left shadow-sketch-card transition-transform duration-100 hover:-rotate-[0.4deg] hover:shadow-sketch focus-visible:ring-2 focus-visible:ring-ballpoint/40"
                    style={{ borderRadius: wobblyMd }}
                  >
                    <span className="flex flex-wrap items-start justify-between gap-2">
                      <span className="flex min-w-0 flex-wrap items-center gap-2">
                        {item.report ? (
                          <RiskBadge level={item.report.risk_level} score={item.report.risk_score} />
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
                        className="font-body text-sm text-pencil/65"
                        dateTime={item.received_at ?? undefined}
                      >
                        {item.received_at ? formatDate(item.received_at) : 'time unknown'}
                      </time>
                    </span>
                    <span className="mt-2 block break-words font-heading text-xl leading-snug">
                      {item.subject || '(no subject)'}
                    </span>
                    <span className="mt-0.5 block break-words font-body text-base text-pencil/75">
                      From: {item.sender || 'unknown sender'}
                    </span>
                    {item.snippet && (
                      <span className="mt-1 line-clamp-2 block break-words font-body text-base text-pencil/65">
                        {item.snippet}
                      </span>
                    )}
                  </button>
                </li>
              ))}
            </ul>

            <div className="mt-6 flex flex-wrap items-center justify-between gap-4">
              <p className="font-body text-base text-pencil/70">
                Showing {rangeStart}&ndash;{rangeEnd} of {total}
              </p>
              <div className="flex items-center gap-3">
                <WobblyButton
                  variant="secondary"
                  disabled={offset === 0}
                  onClick={() => goToOffset(offset - PAGE_SIZE)}
                >
                  <ChevronLeft size={20} strokeWidth={3} aria-hidden="true" />
                  Previous
                </WobblyButton>
                <WobblyButton
                  variant="secondary"
                  disabled={offset + PAGE_SIZE >= total}
                  onClick={() => goToOffset(offset + PAGE_SIZE)}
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

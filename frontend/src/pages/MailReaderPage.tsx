import { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import {
  ArrowLeft,
  Ban,
  Globe2,
  MapPin,
  MessageSquare,
  Paperclip,
  RefreshCw,
  Reply,
  ShieldCheck,
  Sparkles,
  Star,
} from 'lucide-react';
import {
  ApiError,
  createAllowlistEntry,
  explainReport,
  fetchEmailDetail,
  fetchReport,
  markSpamEmail,
  quarantineEmail,
  submitFeedback,
  unquarantineEmail,
  verifyEmail,
} from '../api';
import { ComposeModal } from '../components/ComposeModal';
import { ForensicDiagnosisPanel } from '../components/ForensicDiagnosisPanel';
import { IncompleteBanner } from '../components/IncompleteBanner';
import { ModuleCard } from '../components/ModuleCard';
import { RiskBadge } from '../components/RiskBadge';
import { SenderMap } from '../components/SenderMap';
import { WobblyButton } from '../components/WobblyButton';
import { WobblyCard } from '../components/WobblyCard';
import { formatDate, formatFileSize } from '../format';
import { senderDomain, senderEmailAddress } from '../forensic';
import { buildInboxRoute } from '../routing';
import { wobblyMd, wobblySm } from '../theme/tokens';
import type {
  EmailDetail,
  ExplanationOut,
  FeedbackLabel,
  ReportDetail,
} from '../types';

const FEEDBACK_OPTIONS: Array<{ value: FeedbackLabel; label: string; hint: string }> = [
  { value: 'correct', label: 'Correct verdict', hint: 'The score and label were right.' },
  {
    value: 'false_positive',
    label: 'False positive',
    hint: 'The email was flagged but is safe.',
  },
  {
    value: 'false_negative',
    label: 'False negative',
    hint: 'The email is malicious but was missed.',
  },
];

const FOLDER_NAMES: Record<string, string> = {
  inbox: 'Inbox',
  special_queue: 'Special Queue',
  verified: 'AI-Verified',
  quarantine: 'AI-Quarantine',
  spam: 'Spam',
};

function folderName(folder: string | undefined): string {
  if (!folder) {
    return 'Inbox';
  }
  if (folder.startsWith('custom:')) {
    return folder.split(':', 2)[1]?.replace(/^AI-Folder-/, '') || 'Custom folder';
  }
  return FOLDER_NAMES[folder] ?? folder;
}

interface MailReaderPageProps {
  token: string;
  emailId: number;
  navigate: (next: string) => void;
  onUnauthorized: () => void;
}

interface ReaderResult {
  key: string;
  email: EmailDetail | null;
  report: ReportDetail | null;
  reportError: string | null;
  error: string | null;
}

/** Gmail-like reader: plain-text message, actions and Forensic Diagnosis X-Ray. */
export function MailReaderPage({
  token,
  emailId,
  navigate,
  onUnauthorized,
}: MailReaderPageProps) {
  const [result, setResult] = useState<ReaderResult | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const requestKey = `${token}|${emailId}|${reloadKey}`;
  const [actionBusy, setActionBusy] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [replyOpen, setReplyOpen] = useState(false);
  const [explanation, setExplanation] = useState<ExplanationOut | null>(null);
  const [explainBusy, setExplainBusy] = useState(false);
  const [explainError, setExplainError] = useState<string | null>(null);
  const [feedbackLabel, setFeedbackLabel] = useState<FeedbackLabel>('correct');
  const [feedbackComment, setFeedbackComment] = useState('');
  const [feedbackBusy, setFeedbackBusy] = useState(false);
  const [feedbackNotice, setFeedbackNotice] = useState<string | null>(null);
  const [feedbackError, setFeedbackError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const email = await fetchEmailDetail(token, emailId);
        let report: ReportDetail | null = null;
        let reportError: string | null = null;
        const reportId = email.report?.report_id;
        if (reportId) {
          try {
            report = await fetchReport(token, reportId);
          } catch (caught) {
            if (caught instanceof ApiError && caught.status === 401) {
              throw caught;
            }
            reportError =
              caught instanceof Error
                ? caught.message
                : 'Could not load the full threat report';
          }
        }
        if (active) {
          setResult({ key: requestKey, email, report, reportError, error: null });
        }
      } catch (caught) {
        if (!active) {
          return;
        }
        if (caught instanceof ApiError && caught.status === 401) {
          onUnauthorized();
          return;
        }
        setResult({
          key: requestKey,
          email: null,
          report: null,
          reportError: null,
          error: caught instanceof Error ? caught.message : 'Could not load this email',
        });
      }
    }
    void load();
    return () => {
      active = false;
    };
  }, [token, emailId, reloadKey, requestKey, onUnauthorized]);

  const current = result?.key === requestKey ? result : null;
  const loading = current === null;
  const email = current?.email ?? null;
  const report = current?.report ?? null;
  const reportError = current?.reportError ?? null;
  const error = current?.error ?? null;

  const retry = useCallback(() => setReloadKey((value) => value + 1), []);

  const runAction = useCallback(
    async (action: string, actionFn: () => Promise<{ folder: string; changed: boolean }>, label: string) => {
      setActionBusy(action);
      setActionNotice(null);
      setActionError(null);
      try {
        const response = await actionFn();
        setActionNotice(
          `${label} - now in ${folderName(response.folder)}.${
            response.changed ? ' Gmail labels updated.' : ' No changes were needed.'
          }`,
        );
        setReloadKey((value) => value + 1);
        return true;
      } catch (caught) {
        if (caught instanceof ApiError && caught.status === 401) {
          onUnauthorized();
          return false;
        }
        setActionError(
          caught instanceof Error
            ? caught.message
            : 'Mailbox action failed; nothing changed. Please retry.',
        );
        return false;
      } finally {
        setActionBusy(null);
      }
    },
    [onUnauthorized],
  );

  const allow = useCallback(
    async (kind: 'email' | 'domain', value: string) => {
      setActionBusy(`allow-${kind}`);
      setActionNotice(null);
      setActionError(null);
      try {
        const created = await createAllowlistEntry(token, { kind, value });
        setActionNotice(
          `${created.value} added to Special Queue. Future mail from this ${
            created.kind === 'domain' ? 'domain' : 'sender'
          } skips deep scanning and lands in Special Queue.`,
        );
      } catch (caught) {
        if (caught instanceof ApiError && caught.status === 401) {
          onUnauthorized();
          return;
        }
        if (caught instanceof ApiError && caught.status === 409) {
          setActionNotice('That sender or domain is already in your Special Queue.');
          return;
        }
        setActionError(
          caught instanceof Error ? caught.message : 'Could not add this sender to Special Queue',
        );
      } finally {
        setActionBusy(null);
      }
    },
    [token, onUnauthorized],
  );

  const handleExplain = useCallback(async () => {
    const reportId = report?.report_id;
    if (!reportId) {
      return;
    }
    setExplainBusy(true);
    setExplainError(null);
    try {
      const payload = await explainReport(token, reportId);
      setExplanation(payload);
    } catch (caught) {
      if (caught instanceof ApiError && caught.status === 401) {
        onUnauthorized();
        return;
      }
      setExplainError(
        caught instanceof Error ? caught.message : 'Could not explain this report right now.',
      );
    } finally {
      setExplainBusy(false);
    }
  }, [token, report, onUnauthorized]);

  const handleFeedback = useCallback(
    async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      const reportId = report?.report_id;
      if (!reportId) {
        return;
      }
      setFeedbackBusy(true);
      setFeedbackError(null);
      setFeedbackNotice(null);
      const chosen = FEEDBACK_OPTIONS.find((item) => item.value === feedbackLabel);
      try {
        const saved = await submitFeedback(token, reportId, {
          label: feedbackLabel,
          comment: feedbackComment.trim() === '' ? null : feedbackComment.trim(),
        });
        setFeedbackNotice(
          `Feedback saved (#${saved.feedback_id}): ${chosen?.label ?? saved.label}. Thank you - it helps retrain the detectors.`,
        );
        setFeedbackComment('');
      } catch (caught) {
        if (caught instanceof ApiError && caught.status === 401) {
          onUnauthorized();
          return;
        }
        setFeedbackError(caught instanceof Error ? caught.message : 'Could not save feedback.');
      } finally {
        setFeedbackBusy(false);
      }
    },
    [token, report, feedbackLabel, feedbackComment, onUnauthorized],
  );

  const senderEmail = senderEmailAddress(email?.sender);
  const domain = senderDomain(email?.sender);

  if (loading) {
    return (
      <div aria-live="polite">
        <WobblyButton variant="secondary" onClick={() => navigate('/inbox')}>
          <ArrowLeft size={20} strokeWidth={3} aria-hidden="true" />
          Back to inbox
        </WobblyButton>
        <p className="mt-6 font-body text-xl text-pencil/75" role="status">
          Sharpening pencils and opening the message...
        </p>
      </div>
    );
  }

  if (error || !email) {
    return (
      <div aria-live="polite">
        <WobblyButton variant="secondary" onClick={() => navigate('/inbox')}>
          <ArrowLeft size={20} strokeWidth={3} aria-hidden="true" />
          Back to inbox
        </WobblyButton>
        <div
          role="alert"
          className="mt-6 border-2 border-dashed border-marker bg-white p-5 font-body text-lg text-marker shadow-sketch-card"
          style={{ borderRadius: wobblyMd }}
        >
          <p className="font-heading text-2xl">Could not load this email</p>
          <p className="mt-1 text-pencil/80">{error || 'Email not found'}</p>
          <WobblyButton variant="secondary" className="mt-4" onClick={retry}>
            <RefreshCw size={20} strokeWidth={2.5} aria-hidden="true" />
            Try again
          </WobblyButton>
        </div>
      </div>
    );
  }

  return (
    <div data-testid="mail-reader">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <WobblyButton
          variant="secondary"
          onClick={() => navigate(buildInboxRoute({ folder: email.folder || 'inbox' }))}
        >
          <ArrowLeft size={20} strokeWidth={3} aria-hidden="true" />
          Back to inbox
        </WobblyButton>
        <span
          data-testid="reader-folder"
          className="inline-block rotate-1 border-2 border-pencil bg-postit px-3 py-1 font-heading text-base shadow-sketch-sm"
          style={{ borderRadius: wobblySm }}
        >
          {folderName(email.folder)}
        </span>
      </div>

      <article className="mt-5">
        <header className="border-b-2 border-dashed border-pencil/40 pb-4">
          <p className="font-body text-base uppercase tracking-wide text-ballpoint">
            Message #{email.email_id}
          </p>
          <h1 className="mt-1 break-words font-heading text-4xl leading-tight md:text-5xl">
            {email.subject || '(no subject)'}
          </h1>
          <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 font-body text-lg text-pencil/80">
            <span className="break-words">From: {email.sender || 'unknown sender'}</span>
            <span>
              {email.received_at ? formatDate(email.received_at) : 'received time unknown'}
            </span>
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-3">
            {report ? (
              <RiskBadge level={report.risk_level} score={report.risk_score} />
            ) : (
              <span
                className="border-2 border-dashed border-pencil/50 px-2 py-0.5 font-heading text-sm uppercase text-pencil/70"
                style={{ borderRadius: wobblySm }}
              >
                {email.status === 'failed' ? 'Parse failed' : 'Analysis pending'}
              </span>
            )}
            {report?.is_incomplete && (
              <span
                className="inline-block -rotate-2 border-2 border-dashed border-marker bg-white px-2 py-0.5 font-heading text-base uppercase text-marker"
                style={{ borderRadius: wobblySm }}
              >
                INCOMPLETE
              </span>
            )}
            {report?.summary && (
              <span className="font-body text-base text-pencil/70">
                {report.risk_score.toFixed(1)} / 100
              </span>
            )}
          </div>
        </header>

        {report?.is_incomplete && (
          <div className="mt-5">
            <IncompleteBanner />
          </div>
        )}

        <section
          className="mt-5 flex flex-wrap items-center gap-2 border-2 border-dashed border-pencil/40 bg-white/80 p-3"
          style={{ borderRadius: wobblyMd }}
          aria-label="Mailbox actions"
        >
          <WobblyButton
            type="button"
            variant="secondary"
            className="h-10 px-3 text-base"
            disabled={actionBusy !== null || email.folder === 'quarantine'}
            onClick={() =>
              void runAction(
                'quarantine',
                () => quarantineEmail(token, email.email_id),
                'Moved to AI-Quarantine',
              )
            }
          >
            <Ban size={18} strokeWidth={2.5} aria-hidden="true" />
            {actionBusy === 'quarantine' ? 'Quarantining...' : 'Quarantine'}
          </WobblyButton>
          <WobblyButton
            type="button"
            variant="secondary"
            className="h-10 px-3 text-base"
            disabled={actionBusy !== null || email.folder === 'verified'}
            onClick={() =>
              void runAction(
                'verify',
                () => verifyEmail(token, email.email_id),
                'Marked AI-Verified',
              )
            }
          >
            <ShieldCheck size={18} strokeWidth={2.5} aria-hidden="true" />
            {actionBusy === 'verify' ? 'Marking...' : 'Verify safe'}
          </WobblyButton>
          <WobblyButton
            type="button"
            variant="secondary"
            className="h-10 px-3 text-base"
            disabled={actionBusy !== null || email.folder === 'spam'}
            onClick={() =>
              void runAction(
                'spam',
                () => markSpamEmail(token, email.email_id),
                'Marked as spam',
              )
            }
          >
            <Ban size={18} strokeWidth={2.5} aria-hidden="true" />
            {actionBusy === 'spam' ? 'Marking spam...' : 'Mark spam'}
          </WobblyButton>
          {(email.folder === 'quarantine' || email.folder === 'spam') && (
            <WobblyButton
              type="button"
              variant="secondary"
              className="h-10 px-3 text-base"
              disabled={actionBusy !== null}
              onClick={() =>
                void runAction(
                  'inbox',
                  () => unquarantineEmail(token, email.email_id),
                  'Moved back to Inbox',
                )
              }
            >
              <ArrowLeft size={18} strokeWidth={2.5} aria-hidden="true" />
              {actionBusy === 'inbox' ? 'Moving...' : 'Move to Inbox'}
            </WobblyButton>
          )}
          {email.gmail_thread_id && (
            <WobblyButton
              type="button"
              variant="secondary"
              className="h-10 px-3 text-base"
              disabled={actionBusy !== null}
              onClick={() => setReplyOpen(true)}
            >
              <Reply size={18} strokeWidth={2.5} aria-hidden="true" />
              Reply
            </WobblyButton>
          )}
          {senderEmail && (
            <WobblyButton
              type="button"
              variant="secondary"
              className="h-10 px-3 text-base"
              disabled={actionBusy !== null}
              onClick={() => void allow('email', senderEmail)}
              aria-label={`Always allow ${senderEmail}`}
            >
              <Star size={18} strokeWidth={2.5} aria-hidden="true" />
              {actionBusy === 'allow-email' ? 'Adding...' : 'Always allow sender'}
            </WobblyButton>
          )}
          {domain && (
            <WobblyButton
              type="button"
              variant="secondary"
              className="h-10 px-3 text-base"
              disabled={actionBusy !== null}
              onClick={() => void allow('domain', domain)}
              aria-label={`Always allow domain ${domain}`}
            >
              <Globe2 size={18} strokeWidth={2.5} aria-hidden="true" />
              {actionBusy === 'allow-domain' ? 'Adding...' : 'Always allow domain'}
            </WobblyButton>
          )}
        </section>

        <div className="mt-3" aria-live="polite">
          {actionNotice && (
            <p
              role="status"
              data-testid="reader-action-notice"
              className="border-2 border-dashed border-ballpoint bg-paper px-3 py-2 font-body text-base text-ballpoint"
              style={{ borderRadius: wobblySm }}
            >
              {actionNotice}
            </p>
          )}
          {actionError && (
            <p
              role="alert"
              data-testid="reader-action-error"
              className="border-2 border-dashed border-marker bg-white px-3 py-2 font-body text-base text-marker"
              style={{ borderRadius: wobblySm }}
            >
              {actionError}
            </p>
          )}
        </div>

        <div className="mt-6">
          <ForensicDiagnosisPanel
            report={report}
            email={email}
            reportError={reportError}
          />
        </div>

        <section className="mt-8 grid gap-6 md:grid-cols-[1.3fr_1fr]">
          <WobblyCard className="p-5">
            <h2 className="font-heading text-2xl">Message (plain text)</h2>
            <p className="mt-1 font-body text-base text-pencil/65">
              Shown as sanitised plain text &mdash; raw HTML and remote images never load.
            </p>
            {email.body ? (
              <div
                data-testid="email-body"
                className="mt-3 whitespace-pre-wrap break-words border-2 border-dashed border-pencil/40 bg-paper p-4 font-body text-lg leading-relaxed"
                style={{ borderRadius: wobblySm }}
              >
                {email.body}
              </div>
            ) : (
              <p className="mt-3 font-body text-lg text-pencil/70">
                No readable body could be extracted.
              </p>
            )}
            {email.parse_error && (
              <p
                role="status"
                className="mt-3 border-2 border-dashed border-marker bg-white p-3 font-body text-base text-marker"
                style={{ borderRadius: wobblySm }}
              >
                Parse note: {email.parse_error}
              </p>
            )}
          </WobblyCard>

          <div className="flex flex-col gap-6">
            <WobblyCard className="p-5">
              <h2 className="font-heading flex items-center gap-2 text-2xl">
                <MapPin size={22} strokeWidth={2.5} aria-hidden="true" />
                Sender authentication &amp; location
              </h2>
              <div className="mt-3 grid grid-cols-3 gap-2 font-body text-sm">
                {(
                  [
                    ['SPF', email.auth_results?.spf],
                    ['DKIM', email.auth_results?.dkim],
                    ['DMARC', email.auth_results?.dmarc],
                  ] as const
                ).map(([label, value]) => (
                  <div
                    key={label}
                    className="border-2 border-dashed border-pencil/30 px-2 py-1"
                    style={{ borderRadius: wobblySm }}
                  >
                    <span className="block font-heading text-xs uppercase text-pencil/60">
                      {label}
                    </span>
                    <span
                      className={
                        value && value !== 'pass'
                          ? 'font-heading text-marker'
                          : 'font-heading text-ballpoint'
                      }
                    >
                      {value || 'not provided'}
                    </span>
                  </div>
                ))}
              </div>
              {email.sender_geo ? (
                <div data-testid="sender-geo" className="mt-3 font-body text-base">
                  <p className="break-all font-heading text-lg">
                    {email.sender_geo.sender_ip}
                  </p>
                  <p className="mt-1 text-pencil/80">
                    {[email.sender_geo.city, email.sender_geo.country]
                      .filter(Boolean)
                      .join(', ') || 'Location details unavailable for this IP'}
                  </p>
                  {email.sender_geo.latitude !== null &&
                    email.sender_geo.longitude !== null && (
                      <>
                        <p className="mt-1 text-pencil/65">
                          {email.sender_geo.latitude.toFixed(4)},{' '}
                          {email.sender_geo.longitude.toFixed(4)}
                        </p>
                        <SenderMap
                          latitude={email.sender_geo.latitude}
                          longitude={email.sender_geo.longitude}
                          placeLabel={
                            [email.sender_geo.city, email.sender_geo.country]
                              .filter(Boolean)
                              .join(', ') || email.sender_geo.sender_ip
                          }
                        />
                      </>
                    )}
                </div>
              ) : (
                <p
                  data-testid="sender-geo-unavailable"
                  className="mt-3 font-body text-base text-pencil/75"
                >
                  Unavailable &mdash; no public sending IP was found in the headers.
                </p>
              )}
              {(email.header_anomalies ?? []).length > 0 && (
                <ul className="mt-3 space-y-1 font-body text-sm text-marker">
                  {(email.header_anomalies ?? []).map((anomaly) => (
                    <li key={`${anomaly.code}-${anomaly.detail}`}>
                      {anomaly.code}: {anomaly.detail}
                    </li>
                  ))}
                </ul>
              )}
              <p className="mt-3 font-body text-sm text-pencil/60">
                Sending server location comes from mail headers and can be forged.
              </p>
            </WobblyCard>

            <WobblyCard className="p-5">
              <h2 className="font-heading text-2xl">Links ({email.links.length})</h2>
              {email.links.length === 0 ? (
                <p className="mt-2 font-body text-lg text-pencil/70">No links found.</p>
              ) : (
                <ul className="mt-3 space-y-3">
                  {email.links.map((link) => (
                    <li
                      key={link.link_id}
                      className="border-b-2 border-dashed border-pencil/30 pb-2 font-body text-base"
                    >
                      <span
                        className={`break-all underline decoration-2 underline-offset-2 ${
                          link.is_domain_mismatch
                            ? 'text-marker decoration-marker decoration-wavy'
                            : 'text-pencil decoration-ballpoint'
                        }`}
                      >
                        {link.url}
                      </span>
                      <span className="mt-1 flex flex-wrap items-center gap-2 text-pencil/65">
                        <span>{link.domain || 'unknown domain'}</span>
                        {link.is_domain_mismatch && (
                          <span className="border border-marker px-1.5 font-heading text-sm uppercase text-marker">
                            anchor mismatch
                          </span>
                        )}
                      </span>
                      {link.anchor_text && (
                        <span className="mt-1 block break-words text-pencil/75">
                          Shown as: {link.anchor_text}
                        </span>
                      )}
                    </li>
                  ))}
                </ul>
              )}
              <p className="mt-3 font-body text-sm text-pencil/60">
                Links are shown as plain text and are not clickable.
              </p>
            </WobblyCard>

            <WobblyCard className="p-5">
              <h2 className="font-heading text-2xl">
                Attachments ({email.attachments.length})
              </h2>
              {email.attachments.length === 0 ? (
                <p className="mt-2 font-body text-lg text-pencil/70">No attachments.</p>
              ) : (
                <ul className="mt-3 space-y-2">
                  {email.attachments.map((attachment) => (
                    <li
                      key={attachment.attachment_id}
                      className="flex items-start gap-2 border-b-2 border-dashed border-pencil/30 pb-2 font-body text-base"
                    >
                      <Paperclip
                        size={18}
                        strokeWidth={2.5}
                        aria-hidden="true"
                        className="mt-1 shrink-0"
                      />
                      <span className="min-w-0 break-words">
                        <span className="block font-heading text-lg">
                          {attachment.file_name || 'unnamed attachment'}
                        </span>
                        <span className="block text-pencil/70">
                          {attachment.file_type || 'unknown type'} &middot;{' '}
                          {formatFileSize(attachment.size)}
                          {attachment.is_inline_image ? ' \u00b7 inline image' : ''}
                        </span>
                        <span className="block truncate text-pencil/50">
                          sha256 {attachment.sha256}
                        </span>
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </WobblyCard>
          </div>
        </section>

        {report && (
          <>
            {report.summary && (
              <WobblyCard decoration="tape" className="mt-8 p-5">
                <h2 className="font-heading text-2xl">Summary</h2>
                <p className="mt-2 break-words font-body text-lg leading-relaxed text-pencil/85">
                  {report.summary}
                </p>
              </WobblyCard>
            )}

            <WobblyCard
              decoration="tack"
              tone="postit"
              className="mt-8 p-5 md:-rotate-[0.4deg]"
              data-testid="explanation-card"
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="font-heading flex items-center gap-2 text-2xl">
                    <Sparkles size={22} strokeWidth={2.5} aria-hidden="true" />
                    Plain-language explanation
                  </h2>
                  <p className="mt-1 font-body text-base text-pencil/70">
                    Only calls the AI when you click. The first answer is saved and reused later.
                  </p>
                </div>
                <WobblyButton
                  type="button"
                  variant="secondary"
                  onClick={() => void handleExplain()}
                  disabled={explainBusy}
                  aria-label="Explain this threat report"
                >
                  <Sparkles size={20} strokeWidth={2.5} aria-hidden="true" />
                  {explainBusy
                    ? 'Putting it in plain words...'
                    : explanation
                      ? 'Explain again (saved copy)'
                      : 'Explain this report'}
                </WobblyButton>
              </div>
              <div className="mt-3" aria-live="polite">
                {explainError && (
                  <p
                    role="alert"
                    className="border-2 border-dashed border-marker bg-white px-3 py-2 font-body text-base text-marker"
                    style={{ borderRadius: wobblySm }}
                  >
                    {explainError}
                  </p>
                )}
                {explanation ? (
                  <>
                    <div
                      data-testid="explanation-text"
                      className="whitespace-pre-wrap break-words border-2 border-dashed border-pencil/50 bg-white/85 p-4 font-body text-lg leading-relaxed"
                      style={{ borderRadius: wobblySm }}
                    >
                      {explanation.explanation_text}
                    </div>
                    <p
                      data-testid="explanation-meta"
                      className="mt-2 font-body text-sm text-pencil/65"
                    >
                      {explanation.cached
                        ? 'Saved explanation reused (no new AI call)'
                        : 'Freshly generated and saved'}{' '}
                      &middot; model {explanation.llm_model}
                    </p>
                  </>
                ) : (
                  !explainBusy &&
                  !explainError && (
                    <p className="font-body text-base text-pencil/70">
                      No explanation yet. Click &ldquo;Explain this report&rdquo; for a short
                      write-up.
                    </p>
                  )
                )}
              </div>
            </WobblyCard>

            <section className="mt-10" aria-labelledby="reader-modules-heading">
              <h2 id="reader-modules-heading" className="font-heading text-3xl">
                Analyzer cards
              </h2>
              <p className="mt-1 font-body text-lg text-pencil/70">
                Four independent modules; any failed module makes the whole report INCOMPLETE.
              </p>
              <div className="mt-5 grid gap-8 md:grid-cols-2 md:gap-x-6 md:gap-y-8">
                {report.modules.map((module, index) => (
                  <ModuleCard key={module.module} module={module} index={index} />
                ))}
              </div>
            </section>

            <WobblyCard decoration="tape" className="mt-10 p-5" data-testid="feedback-card">
              <h2 className="font-heading flex items-center gap-2 text-2xl">
                <MessageSquare size={22} strokeWidth={2.5} aria-hidden="true" />
                Was this verdict right?
              </h2>
              <p className="mt-1 font-body text-base text-pencil/70">
                Your feedback is saved for retraining and can be exported as CSV or JSON.
              </p>
              <form
                className="mt-4 grid gap-4"
                onSubmit={handleFeedback}
                aria-label="Report feedback"
              >
                <fieldset>
                  <legend className="font-heading text-lg">Verdict feedback</legend>
                  <div className="mt-2 grid gap-3 sm:grid-cols-3">
                    {FEEDBACK_OPTIONS.map((option) => (
                      <label
                        key={option.value}
                        className={`flex cursor-pointer items-start gap-2 border-2 border-pencil p-3 font-body text-base shadow-sketch-card transition-transform duration-100 hover:-rotate-1 ${
                          feedbackLabel === option.value ? 'bg-postit' : 'bg-white'
                        }`}
                        style={{ borderRadius: wobblySm }}
                      >
                        <input
                          type="radio"
                          name="reader-feedback-label"
                          value={option.value}
                          checked={feedbackLabel === option.value}
                          onChange={() => setFeedbackLabel(option.value)}
                          className="mt-1 h-4 w-4 accent-ballpoint"
                        />
                        <span>
                          <span className="block font-heading text-lg">{option.label}</span>
                          <span className="block text-sm text-pencil/70">{option.hint}</span>
                        </span>
                      </label>
                    ))}
                  </div>
                </fieldset>
                <div className="flex flex-col gap-1">
                  <label htmlFor="reader-feedback-comment" className="font-heading text-lg">
                    Comment (optional)
                  </label>
                  <textarea
                    id="reader-feedback-comment"
                    name="comment"
                    rows={3}
                    maxLength={2000}
                    value={feedbackComment}
                    onChange={(event) => setFeedbackComment(event.target.value)}
                    placeholder="What did the analyzers get right or miss?"
                    className="w-full border-2 border-pencil bg-white px-4 py-3 font-body text-lg text-pencil placeholder:text-pencil/40 focus:border-ballpoint focus:outline-none focus:ring-2 focus:ring-ballpoint/20"
                    style={{ borderRadius: wobblySm }}
                  />
                </div>
                <div className="flex flex-wrap items-center gap-3">
                  <WobblyButton type="submit" disabled={feedbackBusy}>
                    <MessageSquare size={20} strokeWidth={2.5} aria-hidden="true" />
                    {feedbackBusy ? 'Saving feedback...' : 'Save feedback'}
                  </WobblyButton>
                  <div className="min-w-0 flex-1" aria-live="polite">
                    {feedbackNotice && (
                      <p
                        role="status"
                        data-testid="feedback-notice"
                        className="border-2 border-dashed border-ballpoint bg-paper px-3 py-2 font-body text-base text-ballpoint"
                        style={{ borderRadius: wobblySm }}
                      >
                        {feedbackNotice}
                      </p>
                    )}
                    {feedbackError && (
                      <p
                        role="alert"
                        className="border-2 border-dashed border-marker bg-white px-3 py-2 font-body text-base text-marker"
                        style={{ borderRadius: wobblySm }}
                      >
                        {feedbackError}
                      </p>
                    )}
                  </div>
                </div>
              </form>
            </WobblyCard>
          </>
        )}

        {!report && !reportError && (
          <div
            className="mt-8 border-2 border-dashed border-pencil/50 bg-white/70 p-5 font-body text-lg shadow-sketch-card"
            style={{ borderRadius: wobblyMd }}
          >
            <p className="font-heading text-2xl">Analysis is still running</p>
            <p className="mt-1 text-pencil/75">
              Refresh in a moment to see the threat report and Forensic Diagnosis.
            </p>
            <WobblyButton variant="secondary" className="mt-4" onClick={retry}>
              <RefreshCw size={20} strokeWidth={2.5} aria-hidden="true" />
              Refresh
            </WobblyButton>
          </div>
        )}
      </article>

      {replyOpen && (
        <ComposeModal
          token={token}
          mode="reply"
          replyEmailId={email.email_id}
          replyTo={email.sender}
          replySubject={email.subject}
          onClose={() => setReplyOpen(false)}
          onUnauthorized={onUnauthorized}
          onSent={(resultPayload) => {
            setActionNotice(`Reply sent to Gmail (id ${resultPayload.message_id}).`);
            setReplyOpen(false);
          }}
        />
      )}
    </div>
  );
}

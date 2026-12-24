import { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import {
  ArrowLeft,
  MapPin,
  MessageSquare,
  Paperclip,
  RefreshCw,
  Reply,
  Sparkles,
} from 'lucide-react';
import { ApiError, explainReport, fetchReport, submitFeedback } from '../api';
import { ComposeModal } from '../components/ComposeModal';
import { IncompleteBanner } from '../components/IncompleteBanner';
import { ModuleCard } from '../components/ModuleCard';
import { RiskBadge } from '../components/RiskBadge';
import { SenderMap } from '../components/SenderMap';
import { WobblyButton } from '../components/WobblyButton';
import { WobblyCard } from '../components/WobblyCard';
import { formatDate, formatFileSize } from '../format';
import { wobblyMd, wobblySm } from '../theme/tokens';
import type {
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

interface ReportDetailPageProps {
  token: string;
  reportId: number;
  onBack: () => void;
  onUnauthorized: () => void;
}

interface DetailResult {
  key: string;
  detail: ReportDetail | null;
  error: string | null;
}

/** Report detail: organic score circle, INCOMPLETE stamp, four module cards and plain email. */
export function ReportDetailPage({
  token,
  reportId,
  onBack,
  onUnauthorized,
}: ReportDetailPageProps) {
  const [result, setResult] = useState<DetailResult | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const requestKey = `${token}|${reportId}|${reloadKey}`;
  const [explanation, setExplanation] = useState<ExplanationOut | null>(null);
  const [explainBusy, setExplainBusy] = useState(false);
  const [explainError, setExplainError] = useState<string | null>(null);
  const [feedbackLabel, setFeedbackLabel] = useState<FeedbackLabel>('correct');
  const [feedbackComment, setFeedbackComment] = useState('');
  const [feedbackBusy, setFeedbackBusy] = useState(false);
  const [feedbackNotice, setFeedbackNotice] = useState<string | null>(null);
  const [feedbackError, setFeedbackError] = useState<string | null>(null);
  const [replyOpen, setReplyOpen] = useState(false);
  const [replyNotice, setReplyNotice] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    fetchReport(token, reportId)
      .then((payload) => {
        if (active) {
          setResult({ key: requestKey, detail: payload, error: null });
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
          detail: null,
          error: caught instanceof Error ? caught.message : 'Could not load the report',
        });
      });
    return () => {
      active = false;
    };
  }, [token, reportId, reloadKey, requestKey, onUnauthorized]);

  const current = result?.key === requestKey ? result : null;
  const loading = current === null;
  const detail = current?.detail ?? null;
  const error = current?.error ?? null;

  const retry = useCallback(() => setReloadKey((value) => value + 1), []);

  const handleExplain = useCallback(async () => {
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
  }, [token, reportId, onUnauthorized]);

  const handleFeedback = useCallback(
    async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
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
    [token, reportId, feedbackLabel, feedbackComment, onUnauthorized],
  );

  return (
    <div>
      <WobblyButton variant="secondary" onClick={onBack}>
        <ArrowLeft size={20} strokeWidth={3} aria-hidden="true" />
        Back to reports
      </WobblyButton>

      <div className="mt-6" aria-live="polite">
        {loading && (
          <p className="font-body text-xl text-pencil/75" role="status">
            Sharpening pencils and opening the report...
          </p>
        )}

        {!loading && error && (
          <div
            role="alert"
            className="border-2 border-dashed border-marker bg-white p-5 font-body text-lg text-marker shadow-sketch-card"
            style={{ borderRadius: wobblyMd }}
          >
            <p className="font-heading text-2xl">Could not load the report</p>
            <p className="mt-1 text-pencil/80">{error}</p>
            <WobblyButton variant="secondary" className="mt-4" onClick={retry}>
              <RefreshCw size={20} strokeWidth={2.5} aria-hidden="true" />
              Try again
            </WobblyButton>
          </div>
        )}

        {!loading && !error && detail && (
          <article>
            <section className="grid gap-6 md:grid-cols-[auto_1fr] md:items-center">
              <div
                role="img"
                aria-label={`Risk score ${detail.risk_score.toFixed(1)} out of 100`}
                className="mx-auto flex h-36 w-36 rotate-1 flex-col items-center justify-center border-[3px] border-pencil bg-white shadow-sketch"
                style={{ borderRadius: '58% 42% 55% 45% / 45% 55% 40% 60%' }}
              >
                <span className="font-heading text-5xl leading-none">
                  {detail.risk_score.toFixed(1)}
                </span>
                <span className="font-body text-base text-pencil/70">out of 100</span>
              </div>
              <div>
                <p className="font-body text-base uppercase tracking-wide text-ballpoint">
                  Threat report #{detail.report_id}
                </p>
                <h1 className="mt-1 break-words font-heading text-4xl leading-tight md:text-5xl">
                  {detail.subject || '(no subject)'}
                </h1>
                <p className="mt-2 break-words font-body text-lg text-pencil/75">
                  From: {detail.sender || 'unknown sender'} &middot;{' '}
                  {formatDate(detail.received_at ?? detail.created_at)}
                </p>
                <div className="mt-3 flex flex-wrap items-center gap-3">
                  <RiskBadge level={detail.risk_level} />
                  {detail.is_incomplete && (
                    <span
                      className="inline-block -rotate-2 border-2 border-dashed border-marker bg-white px-2 py-0.5 font-heading text-base uppercase text-marker"
                      style={{ borderRadius: wobblySm }}
                    >
                      INCOMPLETE
                    </span>
                  )}
                  {detail.email.gmail_thread_id && (
                    <WobblyButton
                      type="button"
                      variant="secondary"
                      className="h-10 px-4 text-base"
                      onClick={() => setReplyOpen(true)}
                    >
                      <Reply size={18} strokeWidth={2.5} aria-hidden="true" />
                      Reply
                    </WobblyButton>
                  )}
                  {replyNotice && (
                    <span
                      role="status"
                      className="border-2 border-dashed border-ballpoint bg-paper px-2 py-1 font-body text-sm text-ballpoint"
                      style={{ borderRadius: wobblySm }}
                    >
                      {replyNotice}
                    </span>
                  )}
                </div>
              </div>
            </section>

            {detail.is_incomplete && (
              <div className="mt-7">
                <IncompleteBanner />
              </div>
            )}

            {detail.summary && (
              <WobblyCard decoration="tape" className="mt-8 p-5">
                <h2 className="font-heading text-2xl">Summary</h2>
                <p className="mt-2 break-words font-body text-lg leading-relaxed text-pencil/85">
                  {detail.summary}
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
                    Only calls the AI when you click. The first answer is saved; later clicks reuse
                    that saved copy without another AI call.
                  </p>
                </div>
                <WobblyButton
                  type="button"
                  variant="secondary"
                  onClick={handleExplain}
                  disabled={explainBusy || loading}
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
                      write-up of the evidence.
                    </p>
                  )
                )}
              </div>
            </WobblyCard>

            <section className="mt-10" aria-labelledby="module-cards-heading">
              <h2 id="module-cards-heading" className="font-heading text-3xl">
                Analyzer cards
              </h2>
              <p className="mt-1 font-body text-lg text-pencil/70">
                Four independent modules; any failed module makes the whole report INCOMPLETE.
              </p>
              <div className="mt-5 grid gap-8 md:grid-cols-2 md:gap-x-6 md:gap-y-8">
                {detail.modules.map((module, index) => (
                  <ModuleCard key={module.module} module={module} index={index} />
                ))}
              </div>
            </section>

            <section className="mt-10 grid gap-6 md:grid-cols-[1.3fr_1fr]">
              <WobblyCard className="p-5">
                <h2 className="font-heading text-2xl">Email body (plain text)</h2>
                <p className="mt-1 font-body text-base text-pencil/65">
                  Sanitised plain text only &mdash; raw HTML is never rendered.
                </p>
                {detail.email.body ? (
                  <div
                    data-testid="email-body"
                    className="mt-3 whitespace-pre-wrap break-words border-2 border-dashed border-pencil/40 bg-paper p-4 font-body text-lg leading-relaxed"
                    style={{ borderRadius: wobblySm }}
                  >
                    {detail.email.body}
                  </div>
                ) : (
                  <p className="mt-3 font-body text-lg text-pencil/70">
                    No readable body could be extracted.
                  </p>
                )}
                {detail.email.parse_error && (
                  <p
                    role="status"
                    className="mt-3 border-2 border-dashed border-marker bg-white p-3 font-body text-base text-marker"
                    style={{ borderRadius: wobblySm }}
                  >
                    Parse note: {detail.email.parse_error}
                  </p>
                )}
              </WobblyCard>

              <div className="flex flex-col gap-6">
                <WobblyCard className="p-5">
                  <h2 className="font-heading flex items-center gap-2 text-2xl">
                    <MapPin size={22} strokeWidth={2.5} aria-hidden="true" />
                    Sending server location
                  </h2>
                  {detail.email.sender_geo ? (
                    <div data-testid="sender-geo" className="mt-3 font-body text-base">
                      <p className="font-heading text-lg break-all">
                        {detail.email.sender_geo.sender_ip}
                      </p>
                      <p className="mt-1 text-pencil/80">
                        {[detail.email.sender_geo.city, detail.email.sender_geo.country]
                          .filter(Boolean)
                          .join(', ') || 'Location details unavailable for this IP'}
                      </p>
                      {detail.email.sender_geo.latitude !== null &&
                        detail.email.sender_geo.longitude !== null && (
                          <>
                            <p className="mt-1 text-pencil/65">
                              {detail.email.sender_geo.latitude.toFixed(4)},{' '}
                              {detail.email.sender_geo.longitude.toFixed(4)}
                            </p>
                            <SenderMap
                              latitude={detail.email.sender_geo.latitude}
                              longitude={detail.email.sender_geo.longitude}
                              placeLabel={
                                [detail.email.sender_geo.city, detail.email.sender_geo.country]
                                  .filter(Boolean)
                                  .join(', ') || detail.email.sender_geo.sender_ip
                              }
                            />
                          </>
                        )}
                    </div>
                  ) : (
                    <p
                      data-testid="sender-geo-unavailable"
                      className="mt-3 font-body text-lg text-pencil/75"
                    >
                      Unavailable &mdash; no public sending IP was found in the headers. Providers
                      such as Gmail often hide the sender&apos;s IP.
                    </p>
                  )}
                  <div className="mt-4 grid grid-cols-3 gap-2 font-body text-sm">
                    {(
                      [
                        ['SPF', detail.email.auth_results?.spf],
                        ['DKIM', detail.email.auth_results?.dkim],
                        ['DMARC', detail.email.auth_results?.dmarc],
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
                  {(detail.email.header_anomalies ?? []).length > 0 && (
                    <ul className="mt-3 space-y-1 font-body text-sm text-marker">
                      {(detail.email.header_anomalies ?? []).map((anomaly) => (
                        <li key={`${anomaly.code}-${anomaly.detail}`}>
                          {anomaly.code}: {anomaly.detail}
                        </li>
                      ))}
                    </ul>
                  )}
                  <p className="mt-3 font-body text-sm text-pencil/60">
                    Estimated from mail headers and labeled as the sending server location, not the
                    sender&apos;s personal location. Headers can be forged.
                  </p>
                </WobblyCard>

                <WobblyCard className="p-5">
                  <h2 className="font-heading text-2xl">Links ({detail.email.links.length})</h2>
                  {detail.email.links.length === 0 ? (
                    <p className="mt-2 font-body text-lg text-pencil/70">No links found.</p>
                  ) : (
                    <ul className="mt-3 space-y-3">
                      {detail.email.links.map((link) => (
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
                    Attachments ({detail.email.attachments.length})
                  </h2>
                  {detail.email.attachments.length === 0 ? (
                    <p className="mt-2 font-body text-lg text-pencil/70">No attachments.</p>
                  ) : (
                    <ul className="mt-3 space-y-2">
                      {detail.email.attachments.map((attachment) => (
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

            <WobblyCard
              decoration="tape"
              className="mt-10 p-5"
              data-testid="feedback-card"
            >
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
                          name="feedback-label"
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
                  <label htmlFor="feedback-comment" className="font-heading text-lg">
                    Comment (optional)
                  </label>
                  <textarea
                    id="feedback-comment"
                    name="comment"
                    rows={3}
                    maxLength={2000}
                    value={feedbackComment}
                    onChange={(event) => setFeedbackComment(event.target.value)}
                    placeholder="What did the analyzers get right or miss?"
                    className="w-full border-2 border-pencil bg-white px-4 py-3 font-body text-lg text-pencil placeholder:text-pencil/40 focus:border-ballpoint focus:outline-none focus:ring-2 focus:ring-ballpoint/20"
                    style={{ borderRadius: wobblySm }}
                  />
                  <span className="font-body text-sm text-pencil/60">
                    {feedbackComment.length}/2000 characters
                  </span>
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
          </article>
        )}
      </div>
      {replyOpen && detail && (
        <ComposeModal
          token={token}
          mode="reply"
          replyEmailId={detail.email.email_id}
          replyTo={detail.email.sender}
          replySubject={detail.email.subject}
          onClose={() => setReplyOpen(false)}
          onUnauthorized={onUnauthorized}
          onSent={(result) => setReplyNotice(`Reply sent to Gmail (id ${result.message_id}).`)}
        />
      )}
    </div>
  );
}

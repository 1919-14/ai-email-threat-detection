import { useCallback, useState } from 'react';
import type { FormEvent } from 'react';
import { CheckCircle2, Send, X } from 'lucide-react';
import { ApiError, composeEmail, replyEmail } from '../api';
import { WobblyButton } from './WobblyButton';
import { WobblyCard } from './WobblyCard';
import { WobblyInput } from './WobblyInput';
import { wobblyMd, wobblySm } from '../theme/tokens';
import type { SendResponse } from '../types';

interface ComposeModalProps {
  token: string;
  mode: 'compose' | 'reply';
  replyEmailId?: number;
  replyTo?: string | null;
  replySubject?: string | null;
  onClose: () => void;
  onUnauthorized: () => void;
  onSent?: (result: SendResponse) => void;
}

/** Explicit-send compose/reply window: preview, checkbox confirmation and no auto-send. */
export function ComposeModal({
  token,
  mode,
  replyEmailId,
  replyTo,
  replySubject,
  onClose,
  onUnauthorized,
  onSent,
}: ComposeModalProps) {
  const [to, setTo] = useState('');
  const [subject, setSubject] = useState('');
  const [body, setBody] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [sent, setSent] = useState<SendResponse | null>(null);

  const recipients = to
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
  const canSend =
    !busy &&
    confirmed &&
    body.trim() !== '' &&
    (mode === 'reply' ? replyEmailId !== undefined : recipients.length > 0);

  const handleSubmit = useCallback(
    async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (!canSend) {
        return;
      }
      setBusy(true);
      setError(null);
      try {
        const result =
          mode === 'reply'
            ? await replyEmail(token, replyEmailId ?? 0, {
                body,
                confirmed: true,
              })
            : await composeEmail(token, {
                to: recipients,
                subject,
                body,
                confirmed: true,
              });
        setSent(result);
        onSent?.(result);
      } catch (caught) {
        if (caught instanceof ApiError && caught.status === 401) {
          onUnauthorized();
          return;
        }
        setError(caught instanceof Error ? caught.message : 'Could not send the message');
      } finally {
        setBusy(false);
      }
    },
    [canSend, mode, token, replyEmailId, body, recipients, subject, onSent, onUnauthorized],
  );

  return (
    <div
      className="fixed inset-0 z-50 flex items-end justify-center bg-pencil/40 p-4 sm:items-center"
      role="dialog"
      aria-modal="true"
      aria-labelledby="compose-title"
    >
      <WobblyCard
        decoration="tape"
        className="max-h-[90vh] w-full max-w-2xl overflow-y-auto p-5"
        style={{ borderRadius: wobblyMd }}
      >
        <div className="flex items-start justify-between gap-3">
          <div>
            <h2 id="compose-title" className="font-heading text-2xl">
              {mode === 'reply' ? 'Reply with Gmail' : 'New message'}
            </h2>
            <p className="mt-1 font-body text-base text-pencil/70">
              Sent from your connected Gmail account only when you click Send. Nothing is sent
              automatically.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close compose window"
            className="flex h-10 w-10 items-center justify-center border-2 border-pencil bg-white shadow-sketch-sm focus-visible:ring-2 focus-visible:ring-ballpoint/40"
            style={{ borderRadius: wobblySm }}
          >
            <X size={20} strokeWidth={2.5} aria-hidden="true" />
          </button>
        </div>

        {sent ? (
          <div className="mt-5" role="status" aria-live="polite">
            <p className="flex items-center gap-2 border-2 border-dashed border-ballpoint bg-paper p-4 font-body text-lg text-ballpoint"
              style={{ borderRadius: wobblySm }}
            >
              <CheckCircle2 size={22} strokeWidth={2.5} aria-hidden="true" />
              Message sent to Gmail (id {sent.message_id}).
            </p>
            <WobblyButton type="button" className="mt-4" onClick={onClose}>
              Close
            </WobblyButton>
          </div>
        ) : (
          <form className="mt-4 grid gap-4" onSubmit={handleSubmit} aria-label="Send email form">
            {mode === 'reply' ? (
              <div
                className="border-2 border-dashed border-pencil/40 bg-paper p-3 font-body text-base"
                style={{ borderRadius: wobblySm }}
              >
                <p className="break-words">
                  To: {replyTo || 'original sender'}
                </p>
                <p className="break-words text-pencil/70">
                  Subject: {replySubject ? `Re: ${replySubject.replace(/^re:\s*/i, '')}` : '(no subject)'}
                </p>
              </div>
            ) : (
              <>
                <WobblyInput
                  label="To"
                  value={to}
                  onChange={(event) => setTo(event.target.value)}
                  placeholder="person@example.com, another@example.com"
                  required
                />
                <WobblyInput
                  label="Subject"
                  value={subject}
                  onChange={(event) => setSubject(event.target.value)}
                  placeholder="Subject"
                />
              </>
            )}
            <div className="flex flex-col gap-1">
              <label htmlFor="compose-body" className="font-heading text-lg">
                Message
              </label>
              <textarea
                id="compose-body"
                rows={6}
                maxLength={50000}
                value={body}
                onChange={(event) => setBody(event.target.value)}
                placeholder="Write a plain-text message..."
                required
                className="w-full border-2 border-pencil bg-white px-4 py-3 font-body text-lg text-pencil placeholder:text-pencil/40 focus:border-ballpoint focus:outline-none focus:ring-2 focus:ring-ballpoint/20"
                style={{ borderRadius: wobblySm }}
              />
              <span className="font-body text-xs text-pencil/60">
                HTML tags are stripped before sending; attachments are not added in this quick
                window.
              </span>
            </div>

            <section
              aria-label="Draft preview"
              className="border-2 border-dashed border-pencil/40 bg-paper p-3"
              style={{ borderRadius: wobblySm }}
            >
              <h3 className="font-heading text-base uppercase text-pencil/70">Draft preview</h3>
              <p className="mt-1 whitespace-pre-wrap break-words font-body text-base text-pencil/85">
                {body.trim() || 'Your message preview appears here.'}
              </p>
            </section>

            <label
              className="flex cursor-pointer items-start gap-2 border-2 border-pencil bg-white p-3 font-body text-base"
              style={{ borderRadius: wobblySm }}
            >
              <input
                type="checkbox"
                checked={confirmed}
                onChange={(event) => setConfirmed(event.target.checked)}
                className="mt-1 h-4 w-4 accent-ballpoint"
              />
              <span>I confirm I want to send this message now.</span>
            </label>

            <div className="flex flex-wrap items-center gap-3">
              <WobblyButton type="submit" disabled={!canSend}>
                <Send size={20} strokeWidth={3} aria-hidden="true" />
                {busy ? 'Sending...' : error ? 'Try sending again' : 'Send'}
              </WobblyButton>
              <div className="min-w-0 flex-1" aria-live="polite">
                {error && (
                  <p
                    role="alert"
                    className="border-2 border-dashed border-marker bg-white px-3 py-2 font-body text-base text-marker"
                    style={{ borderRadius: wobblySm }}
                  >
                    {error}
                  </p>
                )}
              </div>
            </div>
          </form>
        )}
      </WobblyCard>
    </div>
  );
}

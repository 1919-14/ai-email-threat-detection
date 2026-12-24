import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { CheckCircle2, Paperclip, Send, X } from 'lucide-react';
import {
  ApiError,
  composeEmail,
  fetchRecipientSuggestions,
  replyEmail,
} from '../api';
import { WobblyButton } from './WobblyButton';
import { WobblyCard } from './WobblyCard';
import { WobblyInput } from './WobblyInput';
import { wobblyMd, wobblySm } from '../theme/tokens';
import type { AttachmentInput, RecipientSuggestion, SendResponse } from '../types';

const MAX_ATTACHMENTS = 5;
const MAX_ATTACHMENT_BYTES = 2 * 1024 * 1024;
const MAX_TOTAL_ATTACHMENT_BYTES = 5 * 1024 * 1024;
const ALLOWED_EXTENSIONS = '.pdf,.txt,.csv,.png,.jpg,.jpeg,.gif,.zip';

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

function readAsBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error('Could not read the attachment'));
    reader.onload = () => {
      const value = typeof reader.result === 'string' ? reader.result : '';
      const comma = value.indexOf(',');
      resolve(comma >= 0 ? value.slice(comma + 1) : '');
    };
    reader.readAsDataURL(file);
  });
}

/** Explicit-send compose/reply window: readable card, attachments, inbox suggestions, confirmation. */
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
  const [replyToValue, setReplyToValue] = useState(replyTo ?? '');
  const [replySubjectValue, setReplySubjectValue] = useState(() => {
    if (!replySubject) {
      return 'Re: ';
    }
    return /^re:\s*/i.test(replySubject) ? replySubject : `Re: ${replySubject}`;
  });
  const [body, setBody] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [sent, setSent] = useState<SendResponse | null>(null);
  const [attachments, setAttachments] = useState<AttachmentInput[]>([]);
  const [attachmentNames, setAttachmentNames] = useState<string[]>([]);
  const [suggestions, setSuggestions] = useState<RecipientSuggestion[]>([]);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const recipients = to
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
  const canSend =
    !busy &&
    confirmed &&
    body.trim() !== '' &&
    (mode === 'reply' ? replyEmailId !== undefined : recipients.length > 0);

  const currentToken = mode === 'compose' ? (to.split(',').pop() ?? '').trim() : '';

  useEffect(() => {
    if (mode !== 'compose' || currentToken.length < 2) {
      return;
    }
    let active = true;
    const timer = window.setTimeout(() => {
      fetchRecipientSuggestions(token, currentToken)
        .then((items) => {
          if (!active) {
            return;
          }
          setSuggestions(
            items.filter((item) => item.email.toLowerCase() !== currentToken.toLowerCase()),
          );
        })
        .catch(() => {
          if (active) {
            setSuggestions([]);
          }
        });
    }, 150);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [token, mode, currentToken]);

  const applySuggestion = useCallback(
    (email: string) => {
      const parts = to
        .split(',')
        .map((item) => item.trim());
      if (parts.length === 0) {
        setTo(email);
      } else {
        parts[parts.length - 1] = email;
        setTo(parts.join(', '));
      }
      setSuggestions([]);
    },
    [to],
  );

  const handleFiles = useCallback(async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) {
      return;
    }
    setError(null);
    const incoming = Array.from(fileList);
    if (attachments.length + incoming.length > MAX_ATTACHMENTS) {
      setError(`You can attach up to ${MAX_ATTACHMENTS} files.`);
      return;
    }
    const nextAttachments: AttachmentInput[] = [];
    const nextNames: string[] = [];
    let totalBytes = 0;
    for (const file of incoming) {
      if (file.size > MAX_ATTACHMENT_BYTES) {
        setError(`${file.name} is larger than 2 MB.`);
        return;
      }
      totalBytes += file.size;
      if (totalBytes > MAX_TOTAL_ATTACHMENT_BYTES) {
        setError('Attachments can total at most 5 MB.');
        return;
      }
      try {
        const dataBase64 = await readAsBase64(file);
        nextAttachments.push({
          filename: file.name,
          content_type: file.type || 'application/octet-stream',
          data_base64: dataBase64,
        });
        nextNames.push(`${file.name} (${Math.max(1, Math.round(file.size / 1024))} KB)`);
      } catch (caught) {
        setError(caught instanceof Error ? caught.message : 'Could not read attachment');
        return;
      }
    }
    setAttachments((current) => [...current, ...nextAttachments]);
    setAttachmentNames((current) => [...current, ...nextNames]);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  }, [attachments]);

  const removeAttachment = useCallback((index: number) => {
    setAttachments((current) => current.filter((_item, itemIndex) => itemIndex !== index));
    setAttachmentNames((current) => current.filter((_item, itemIndex) => itemIndex !== index));
  }, []);

  const handleSubmit = useCallback(
    async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (!canSend) {
        return;
      }
      setBusy(true);
      setError(null);
      const attachmentPayload = attachments.length > 0 ? attachments : undefined;
      try {
        const result =
          mode === 'reply'
            ? await replyEmail(token, replyEmailId ?? 0, {
                body,
                ...(attachmentPayload ? { attachments: attachmentPayload } : {}),
                ...(replyToValue.trim() ? { to: replyToValue.trim() } : {}),
                ...(replySubjectValue.trim() ? { subject: replySubjectValue.trim() } : {}),
                confirmed: true,
              })
            : await composeEmail(token, {
                to: recipients,
                subject,
                body,
                ...(attachmentPayload ? { attachments: attachmentPayload } : {}),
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
    [
      canSend,
      mode,
      token,
      replyEmailId,
      body,
      recipients,
      subject,
      attachments,
      replyToValue,
      replySubjectValue,
      onSent,
      onUnauthorized,
    ],
  );

  return (
    <div
      className="fixed inset-0 z-50 flex items-end justify-center bg-black/60 p-4 sm:items-center"
      role="dialog"
      aria-modal="true"
      aria-labelledby="compose-title"
    >
      <WobblyCard
        decoration="tape"
        className="max-h-[90vh] w-full max-w-2xl overflow-y-auto p-5 text-pencil"
        style={{ borderRadius: wobblyMd }}
      >
        <div className="flex items-start justify-between gap-3">
          <div>
            <h2 id="compose-title" className="font-heading text-2xl text-pencil">
              {mode === 'reply' ? 'Reply with Gmail' : 'New message'}
            </h2>
            <p className="mt-1 font-body text-base text-pencil/75">
              Sent from your connected Gmail account only when you click Send. Nothing is sent
              automatically.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close compose window"
            className="flex h-10 w-10 items-center justify-center border-2 border-pencil bg-white text-pencil shadow-sketch-sm focus-visible:ring-2 focus-visible:ring-ballpoint/40"
            style={{ borderRadius: wobblySm }}
          >
            <X size={20} strokeWidth={2.5} aria-hidden="true" />
          </button>
        </div>

        {sent ? (
          <div className="mt-5" role="status" aria-live="polite">
            <p
              className="flex items-center gap-2 border-2 border-dashed border-ballpoint bg-paper p-4 font-body text-lg text-ballpoint"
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
          <form className="mt-4 grid gap-4 text-pencil" onSubmit={handleSubmit} aria-label="Send email form">
            {mode === 'reply' ? (
              <>
                <WobblyInput
                  label="To"
                  value={replyToValue}
                  onChange={(event) => setReplyToValue(event.target.value)}
                  placeholder="recipient@example.com"
                  required
                />
                <WobblyInput
                  label="Subject"
                  value={replySubjectValue}
                  onChange={(event) => setReplySubjectValue(event.target.value)}
                  placeholder="Re: subject"
                />
                <p className="font-body text-xs text-pencil/65">
                  Recipient and Re: subject are filled automatically from this email and remain
                  editable.
                </p>
              </>
            ) : (
              <>
                <div className="relative">
                  <WobblyInput
                    label="To"
                    value={to}
                    onChange={(event) => {
                      setTo(event.target.value);
                      setSuggestions([]);
                    }}
                    placeholder="Start typing a name or email..."
                    autoComplete="off"
                    required
                  />
                  {currentToken.length >= 2 && suggestions.length > 0 && (
                    <ul
                      role="listbox"
                      aria-label="Recipient suggestions"
                      data-testid="recipient-suggestions"
                      className="absolute z-10 mt-1 w-full border-2 border-pencil bg-white shadow-sketch"
                      style={{ borderRadius: wobblySm }}
                    >
                      {suggestions
                        .filter(
                          (item) =>
                            item.email.toLowerCase().includes(currentToken.toLowerCase()) ||
                            (item.name ?? '').toLowerCase().includes(currentToken.toLowerCase()),
                        )
                        .map((item) => (
                        <li key={item.email} role="option" aria-selected="false">
                          <button
                            type="button"
                            onClick={() => applySuggestion(item.email)}
                            className="flex w-full flex-col items-start px-3 py-2 text-left font-body text-base text-pencil hover:bg-postit focus-visible:bg-postit"
                          >
                            <span className="font-heading">{item.email}</span>
                            {item.name && <span className="text-sm text-pencil/65">{item.name}</span>}
                          </button>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
                <WobblyInput
                  label="Subject"
                  value={subject}
                  onChange={(event) => setSubject(event.target.value)}
                  placeholder="Subject"
                />
              </>
            )}
            <div className="flex flex-col gap-1">
              <label htmlFor="compose-body" className="font-heading text-lg text-pencil">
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
              <span className="font-body text-xs text-pencil/65">
                HTML tags are removed before sending. Use the attachment area below for files.
              </span>
            </div>

            <div
              className="border-2 border-dashed border-pencil/45 bg-white p-3 text-pencil"
              style={{ borderRadius: wobblySm }}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label htmlFor="compose-attachments" className="flex items-center gap-2 font-heading text-lg text-pencil">
                  <Paperclip size={18} strokeWidth={2.5} aria-hidden="true" />
                  Attachments (optional)
                </label>
                <span className="font-body text-sm text-pencil/60">
                  Up to 5 files, 2 MB each (PDF, TXT, CSV, PNG, JPG, GIF, ZIP)
                </span>
              </div>
              <input
                ref={fileInputRef}
                id="compose-attachments"
                type="file"
                multiple
                accept={ALLOWED_EXTENSIONS}
                onChange={(event) => void handleFiles(event.target.files)}
                className="mt-2 block w-full cursor-pointer font-body text-base text-pencil file:mr-3 file:cursor-pointer file:border-2 file:border-pencil file:bg-postit file:px-3 file:py-1 file:font-body file:text-base file:text-pencil focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ballpoint/40"
              />
              {attachmentNames.length > 0 && (
                <ul className="mt-2 grid gap-1" aria-label="Selected attachments">
                  {attachmentNames.map((name, index) => (
                    <li
                      key={`${name}-${index}`}
                      className="flex items-center justify-between gap-2 border-b border-dashed border-pencil/30 pb-1 font-body text-base text-pencil"
                    >
                      <span className="min-w-0 break-words">{name}</span>
                      <button
                        type="button"
                        onClick={() => removeAttachment(index)}
                        aria-label={`Remove ${name}`}
                        className="border border-pencil px-2 font-heading text-sm text-pencil hover:bg-marker hover:text-white"
                        style={{ borderRadius: wobblySm }}
                      >
                        Remove
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <section
              aria-label="Draft preview"
              className="border-2 border-dashed border-pencil/40 bg-paper p-3 text-pencil"
              style={{ borderRadius: wobblySm }}
            >
              <h3 className="font-heading text-base uppercase text-pencil/75">Draft preview</h3>
              <p className="mt-1 whitespace-pre-wrap break-words font-body text-base text-pencil">
                {body.trim() || 'Your message preview appears here.'}
              </p>
            </section>

            <label
              className="flex cursor-pointer items-start gap-2 border-2 border-pencil bg-white p-3 font-body text-base text-pencil"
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

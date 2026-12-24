import { useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { Upload, X } from 'lucide-react';
import { ApiError, uploadEmail } from '../api';
import { WobblyButton } from './WobblyButton';
import { WobblyCard } from './WobblyCard';
import { wobblyMd, wobblySm } from '../theme/tokens';

interface AnalyseMailModalProps {
  token: string;
  onClose: () => void;
  onUnauthorized: () => void;
  onUploaded?: () => void;
}

/** Sidebar-triggered `.eml` upload dialog; keeps the inbox and reader free of upload bars. */
export function AnalyseMailModal({
  token,
  onClose,
  onUnauthorized,
  onUploaded,
}: AnalyseMailModalProps) {
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  async function handleUpload(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const file = fileInputRef.current?.files?.[0];
    if (!file) {
      setError('Choose an .eml file first.');
      setNotice(null);
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const payload = await uploadEmail(token, file);
      const note = payload.parse_error ? ` Parse issue: ${payload.parse_error}.` : '';
      setNotice(
        payload.duplicate
          ? `Already in the casebook as email #${payload.email_id}.${note}`
          : `Uploaded ${file.name} as email #${payload.email_id}. Analysis is queued - check All mail or the routed folder in a moment.${note}`,
      );
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
      onUploaded?.();
    } catch (caught) {
      if (caught instanceof ApiError && caught.status === 401) {
        onUnauthorized();
        return;
      }
      setError(caught instanceof Error ? caught.message : 'Upload failed');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-end justify-center bg-black/60 p-4 sm:items-center"
      role="dialog"
      aria-modal="true"
      aria-labelledby="analyse-mail-title"
    >
      <WobblyCard
        decoration="tape"
        className="w-full max-w-xl p-5 text-pencil"
        style={{ borderRadius: wobblyMd }}
      >
        <div className="flex items-start justify-between gap-3">
          <div>
            <p className="font-body text-base uppercase tracking-wide text-ballpoint">Custom mail</p>
            <h2 id="analyse-mail-title" className="font-heading text-2xl">
              Analyse custom mail
            </h2>
            <p className="mt-1 font-body text-base text-pencil/70">
              Upload a `.eml` file to run the four analyzers. It is automatically routed to
              AI-Quarantine, Spam, AI-Verified or Special Queue. Your Gmail mailbox is unchanged.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close analyse custom mail"
            className="flex h-10 w-10 shrink-0 items-center justify-center border-2 border-pencil bg-white shadow-sketch-sm focus-visible:ring-2 focus-visible:ring-ballpoint/40"
            style={{ borderRadius: wobblySm }}
          >
            <X size={20} strokeWidth={2.5} aria-hidden="true" />
          </button>
        </div>

        <form className="mt-4 grid gap-4" onSubmit={handleUpload} aria-label="Analyse custom mail upload">
          <div className="flex flex-col gap-1">
            <label htmlFor="eml-upload" className="font-heading text-lg">
              Upload an email (.eml)
            </label>
            <input
              ref={fileInputRef}
              id="eml-upload"
              name="file"
              type="file"
              accept=".eml,message/rfc822"
              className="block w-full cursor-pointer border-2 border-pencil bg-paper px-3 py-2 font-body text-base file:mr-3 file:cursor-pointer file:border-2 file:border-pencil file:bg-postit file:px-3 file:py-1 file:font-body file:text-base file:text-pencil focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ballpoint/40"
              style={{ borderRadius: wobblySm }}
            />
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <WobblyButton type="submit" disabled={busy}>
              <Upload size={20} strokeWidth={3} aria-hidden="true" />
              {busy ? 'Uploading...' : 'Upload & queue analysis'}
            </WobblyButton>
            <WobblyButton type="button" variant="secondary" onClick={onClose}>
              Close
            </WobblyButton>
          </div>
          <div aria-live="polite">
            {notice && (
              <p
                role="status"
                data-testid="analyse-notice"
                className="border-2 border-dashed border-ballpoint bg-paper px-3 py-2 font-body text-base text-ballpoint"
                style={{ borderRadius: wobblySm }}
              >
                {notice}
              </p>
            )}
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
        </form>
      </WobblyCard>
    </div>
  );
}

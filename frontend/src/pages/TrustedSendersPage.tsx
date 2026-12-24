import { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { BadgeCheck, Plus, RefreshCw, Trash2 } from 'lucide-react';
import {
  ApiError,
  createAllowlistEntry,
  deleteAllowlistEntry,
  fetchAllowlist,
} from '../api';
import { WobblyButton } from '../components/WobblyButton';
import { WobblyCard } from '../components/WobblyCard';
import { WobblyInput } from '../components/WobblyInput';
import { formatDate } from '../format';
import { wobblySm } from '../theme/tokens';
import type { AllowlistOut } from '../types';

interface TrustedSendersPageProps {
  token: string;
  userEmail?: string;
  onUnauthorized: () => void;
}

/** Manage the Special Queue allowlist: future mail from listed senders skips deep scanning. */
export function TrustedSendersPage({
  token,
  userEmail,
  onUnauthorized,
}: TrustedSendersPageProps) {
  const [entries, setEntries] = useState<AllowlistOut[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const [kind, setKind] = useState<'email' | 'domain'>('email');
  const [value, setValue] = useState('');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [deletingId, setDeletingId] = useState<number | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    fetchAllowlist(token)
      .then((payload) => {
        if (active) {
          setEntries(payload);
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
        setLoadError(caught instanceof Error ? caught.message : 'Could not load trusted senders');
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
      try {
        const created = await createAllowlistEntry(token, {
          kind,
          value: value.trim(),
          note: note.trim() === '' ? null : note.trim(),
        });
        setNotice(
          `${created.value} added to Special Queue. Future messages from this ${
            created.kind === 'domain' ? 'domain' : 'sender'
          } will skip deep scanning and land in Special Queue.`,
        );
        setValue('');
        setNote('');
        setReloadKey((current) => current + 1);
      } catch (caught) {
        if (caught instanceof ApiError && caught.status === 401) {
          onUnauthorized();
          return;
        }
        setFormError(
          caught instanceof ApiError && caught.status === 409
            ? 'That sender or domain is already in your Special Queue.'
            : caught instanceof Error
              ? caught.message
              : 'Could not add this sender',
        );
      } finally {
        setBusy(false);
      }
    },
    [token, kind, value, note, onUnauthorized],
  );

  const remove = useCallback(
    async (entry: AllowlistOut) => {
      setDeletingId(entry.allowed_id);
      setFormError(null);
      setNotice(null);
      try {
        await deleteAllowlistEntry(token, entry.allowed_id);
        setNotice(
          `${entry.value} removed. Future messages from this ${
            entry.kind === 'domain' ? 'domain' : 'sender'
          } will be scanned normally again.`,
        );
        setReloadKey((current) => current + 1);
      } catch (caught) {
        if (caught instanceof ApiError && caught.status === 401) {
          onUnauthorized();
          return;
        }
        setFormError(caught instanceof Error ? caught.message : 'Could not remove this sender');
      } finally {
        setDeletingId(null);
      }
    },
    [token, onUnauthorized],
  );

  return (
    <div data-testid="trusted-senders-page">
      <p className="font-body text-base uppercase tracking-wide text-ballpoint">Special Queue</p>
      <h1 className="font-heading text-4xl leading-tight md:text-5xl">Trusted senders</h1>
      <p className="mt-1 max-w-2xl font-body text-lg text-pencil/75">
        Mail from these senders skips deep scanning and lands straight in Special Queue. Changes
        apply to future messages; already delivered mail keeps its report.
      </p>

      <div className="mt-6 grid gap-6 lg:grid-cols-[1fr_1.2fr]">
        <WobblyCard decoration="tape" tone="postit" className="p-5">
          <h2 className="font-heading flex items-center gap-2 text-2xl">
            <Plus size={22} strokeWidth={2.5} aria-hidden="true" />
            Add trusted sender
          </h2>
          <form className="mt-4 grid gap-4" onSubmit={submit} aria-label="Add trusted sender">
            <div className="flex flex-col gap-1">
              <label htmlFor="allowlist-kind" className="font-heading text-lg">
                Type
              </label>
              <select
                id="allowlist-kind"
                value={kind}
                onChange={(event) => setKind(event.target.value as 'email' | 'domain')}
                className="h-12 w-full border-2 border-pencil bg-white px-4 font-body text-lg text-pencil focus:border-ballpoint focus:outline-none focus:ring-2 focus:ring-ballpoint/20"
                style={{ borderRadius: wobblySm }}
              >
                <option value="email">Exact email address</option>
                <option value="domain">Whole domain (and subdomains)</option>
              </select>
            </div>
            <WobblyInput
              label={kind === 'domain' ? 'Domain' : 'Email address'}
              value={value}
              onChange={(event) => setValue(event.target.value)}
              placeholder={kind === 'domain' ? 'bank.example' : 'alerts@bank.example'}
              hint={
                kind === 'domain'
                  ? 'Matches bank.example and mail.bank.example, never look-alike domains.'
                  : 'Matches this exact sender address only.'
              }
              required
            />
            <WobblyInput
              label="Note (optional)"
              value={note}
              onChange={(event) => setNote(event.target.value)}
              placeholder="Why do you trust this sender?"
              maxLength={500}
            />
            <div aria-live="polite">
              {formError && (
                <p
                  role="alert"
                  className="border-2 border-dashed border-marker bg-white px-3 py-2 font-body text-base text-marker"
                  style={{ borderRadius: wobblySm }}
                >
                  {formError}
                </p>
              )}
              {notice && (
                <p
                  role="status"
                  className="border-2 border-dashed border-ballpoint bg-white px-3 py-2 font-body text-base text-ballpoint"
                  style={{ borderRadius: wobblySm }}
                >
                  {notice}
                </p>
              )}
            </div>
            <WobblyButton type="submit" disabled={busy}>
              <BadgeCheck size={20} strokeWidth={2.5} aria-hidden="true" />
              {busy ? 'Adding...' : 'Add to Special Queue'}
            </WobblyButton>
          </form>
        </WobblyCard>

        <WobblyCard className="p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="font-heading text-2xl">Your trusted senders</h2>
            <WobblyButton
              type="button"
              variant="secondary"
              className="h-11 px-4 text-base"
              onClick={() => setReloadKey((current) => current + 1)}
            >
              <RefreshCw size={18} strokeWidth={2.5} aria-hidden="true" />
              Refresh
            </WobblyButton>
          </div>
          <div className="mt-4" aria-live="polite">
            {entries === null && !loadError && (
              <p role="status" className="font-body text-lg text-pencil/70">
                Loading trusted senders...
              </p>
            )}
            {loadError && (
              <p role="alert" className="font-body text-lg text-marker">
                {loadError}
              </p>
            )}
            {entries !== null && entries.length === 0 && (
              <p className="font-body text-lg text-pencil/70">
                No trusted senders yet. Add one from here or from any email.
              </p>
            )}
            {entries !== null && entries.length > 0 && (
              <ul className="grid gap-3">
                {entries.map((entry) => {
                  const isOwn = !userEmail || !entry.owner_email || entry.owner_email === userEmail;
                  return (
                    <li
                      key={entry.allowed_id}
                      data-testid={`allowlist-row-${entry.allowed_id}`}
                      className="flex flex-wrap items-start justify-between gap-3 border-b-2 border-dashed border-pencil/30 pb-3 font-body text-base"
                    >
                      <div className="min-w-0">
                        <p className="break-words font-heading text-lg">{entry.value}</p>
                        <p className="text-sm text-pencil/70">
                          {entry.kind === 'domain' ? 'domain + subdomains' : 'exact email'}
                          {entry.owner_email && ` · owner ${entry.owner_email}`}
                        </p>
                        {entry.note && <p className="break-words text-pencil/75">{entry.note}</p>}
                        <p className="text-sm text-pencil/55">
                          Added {entry.created_at ? formatDate(entry.created_at) : 'recently'}
                        </p>
                      </div>
                      {isOwn && (
                        <WobblyButton
                          type="button"
                          variant="secondary"
                          className="h-10 px-3 text-sm"
                          disabled={deletingId === entry.allowed_id}
                          onClick={() => void remove(entry)}
                          aria-label={`Remove ${entry.value}`}
                        >
                          <Trash2 size={16} strokeWidth={2.5} aria-hidden="true" />
                          {deletingId === entry.allowed_id ? 'Removing...' : 'Remove'}
                        </WobblyButton>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        </WobblyCard>
      </div>
    </div>
  );
}

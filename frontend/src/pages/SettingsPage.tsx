import { Check, Palette, Settings2, ShieldCheck, Star } from 'lucide-react';
import { WobblyButton } from '../components/WobblyButton';
import { WobblyCard } from '../components/WobblyCard';
import { THEME_OPTIONS, themeCssVars } from '../theme/preferences';
import type { AppPreferences, ShellTheme } from '../theme/preferences';
import { wobblySm } from '../theme/tokens';
import type { User } from '../types';

interface SettingsPageProps {
  user: User;
  preferences: AppPreferences;
  onChange: (next: AppPreferences) => void;
  navigate: (next: string) => void;
}

/** Consumer settings: appearance themes, reading preferences and account shortcuts. */
export function SettingsPage({ user, preferences, onChange, navigate }: SettingsPageProps) {
  const chooseTheme = (theme: ShellTheme) => {
    onChange({ ...preferences, theme });
  };

  return (
    <div data-testid="settings-page">
      <p className="font-body text-base uppercase tracking-wide text-ballpoint">Preferences</p>
      <h1 className="font-heading text-4xl leading-tight md:text-5xl">Settings</h1>
      <p className="mt-1 max-w-2xl font-body text-lg text-pencil/75">
        Make the mailbox comfortable to read. Theme and reading choices are saved on this device.
      </p>

      <div className="mt-6 grid gap-6 lg:grid-cols-[1.35fr_1fr]">
        <WobblyCard decoration="tape" className="p-5">
          <h2 className="font-heading flex items-center gap-2 text-2xl">
            <Palette size={22} strokeWidth={2.5} aria-hidden="true" />
            Appearance &amp; theme
          </h2>
          <p className="mt-1 font-body text-base text-pencil/70">
            Choose how strongly the chrome contrasts with your mail. The bright mailbox stays the
            focus in every theme.
          </p>
          <div className="mt-4 grid gap-3" role="radiogroup" aria-label="Theme">
            {THEME_OPTIONS.map((option) => {
              const selected = preferences.theme === option.value;
              const vars = themeCssVars(option.value);
              return (
                <button
                  key={option.value}
                  type="button"
                  role="radio"
                  aria-checked={selected}
                  data-testid={`theme-option-${option.value}`}
                  onClick={() => chooseTheme(option.value)}
                  className={`flex w-full items-center gap-4 border-2 p-3 text-left transition-transform duration-100 hover:-rotate-[0.3deg] focus-visible:ring-2 focus-visible:ring-ballpoint/40 ${
                    selected
                      ? 'border-pencil bg-postit shadow-sketch-sm'
                      : 'border-pencil/50 bg-white shadow-sketch-card hover:border-pencil'
                  }`}
                  style={{ borderRadius: wobblySm }}
                >
                  <span
                    aria-hidden="true"
                    className="flex h-14 w-24 shrink-0 overflow-hidden border-2 border-pencil"
                    style={{ borderRadius: wobblySm }}
                  >
                    <span
                      className="flex w-1/3 flex-col gap-1 p-1"
                      style={{ backgroundColor: vars['--chrome-bg'] }}
                    >
                      <span
                        className="h-1.5 w-full"
                        style={{ backgroundColor: vars['--chrome-accent'] }}
                      />
                      <span
                        className="h-1.5 w-full opacity-70"
                        style={{ backgroundColor: vars['--chrome-text'] }}
                      />
                      <span
                        className="h-1.5 w-2/3 opacity-50"
                        style={{ backgroundColor: vars['--chrome-text'] }}
                      />
                    </span>
                    <span className="flex flex-1 items-center justify-center bg-paper">
                      <span className="h-3 w-2/3 border border-pencil bg-white" />
                    </span>
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="flex items-center gap-2 font-heading text-lg">
                      {option.label}
                      {selected && (
                        <span className="inline-flex items-center gap-1 border border-ballpoint px-1.5 text-xs uppercase text-ballpoint">
                          <Check size={12} strokeWidth={3} aria-hidden="true" />
                          Active
                        </span>
                      )}
                    </span>
                    <span className="mt-0.5 block font-body text-base text-pencil/70">
                      {option.description}
                    </span>
                  </span>
                </button>
              );
            })}
          </div>
        </WobblyCard>

        <div className="flex flex-col gap-6">
          <WobblyCard decoration="tack" className="p-5">
            <h2 className="font-heading flex items-center gap-2 text-2xl">
              <Settings2 size={22} strokeWidth={2.5} aria-hidden="true" />
              Reading options
            </h2>
            <label
              className="mt-4 flex cursor-pointer items-start gap-3 border-2 border-pencil/50 bg-white p-3 font-body text-base text-pencil"
              style={{ borderRadius: wobblySm }}
            >
              <input
                type="checkbox"
                checked={preferences.markReadOnOpen}
                onChange={(event) =>
                  onChange({ ...preferences, markReadOnOpen: event.target.checked })
                }
                className="mt-1 h-4 w-4 accent-ballpoint"
                data-testid="pref-mark-read-on-open"
              />
              <span>
                <span className="block font-heading text-lg">Mark email as read when I open it</span>
                <span className="block text-sm text-pencil/70">
                  When on, opening a message removes it from the unread counts and mutes its row.
                  When off, use Mark read on the message itself.
                </span>
              </span>
            </label>
            <p className="mt-3 border-2 border-dashed border-pencil/35 bg-paper p-3 font-body text-sm text-pencil/70" style={{ borderRadius: wobblySm }}>
              The Forensic Diagnosis X-Ray always opens collapsed so the message content is visible
              first; click View report to expand full evidence.
            </p>
          </WobblyCard>

          <WobblyCard className="p-5">
            <h2 className="font-heading flex items-center gap-2 text-2xl">
              <ShieldCheck size={22} strokeWidth={2.5} aria-hidden="true" />
              Account &amp; privacy
            </h2>
            <p className="mt-3 break-all font-body text-base text-pencil/80">
              Signed in as <strong>{user.name}</strong> ({user.email}) &middot; role {user.role}
            </p>
            <p className="mt-2 font-body text-sm text-pencil/70">
              Gmail connects only through Google OAuth 2.0 from the sidebar. Your Gmail password or
              app tokens are never asked for in settings. Permanent delete/trash and background
              auto-send are not available.
            </p>
            <div className="mt-4 flex flex-wrap gap-2">
              <WobblyButton
                type="button"
                variant="secondary"
                className="h-10 px-3 text-base"
                onClick={() => navigate('/allowlist')}
              >
                <Star size={18} strokeWidth={2.5} aria-hidden="true" />
                Trusted senders
              </WobblyButton>
              <WobblyButton
                type="button"
                variant="secondary"
                className="h-10 px-3 text-base"
                onClick={() => navigate('/inbox')}
              >
                Back to inbox
              </WobblyButton>
            </div>
          </WobblyCard>
        </div>
      </div>
    </div>
  );
}

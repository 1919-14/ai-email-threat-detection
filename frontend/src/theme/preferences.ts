export type ShellTheme = 'contrast' | 'sketch' | 'blackout';

export interface AppPreferences {
  theme: ShellTheme;
  markReadOnOpen: boolean;
}

const PREFERENCES_KEY = 'aetd.preferences';

export const DEFAULT_PREFERENCES: AppPreferences = {
  theme: 'contrast',
  markReadOnOpen: true,
};

export const THEME_OPTIONS: Array<{
  value: ShellTheme;
  label: string;
  description: string;
}> = [
  {
    value: 'contrast',
    label: 'Gmail Contrast',
    description: 'Dark charcoal header and sidebar with a bright paper mailbox — focuses the eye on mail.',
  },
  {
    value: 'sketch',
    label: 'Sketch Paper',
    description: 'Light hand-drawn paper header and sidebar with a paper mailbox.',
  },
  {
    value: 'blackout',
    label: 'High Contrast',
    description: 'Pure black chrome with a pure white mailbox for maximum separation.',
  },
];

export function loadPreferences(): AppPreferences {
  try {
    const raw = window.localStorage.getItem(PREFERENCES_KEY);
    if (!raw) {
      return { ...DEFAULT_PREFERENCES };
    }
    const parsed = JSON.parse(raw) as Partial<AppPreferences>;
    const theme: ShellTheme =
      parsed.theme === 'sketch' || parsed.theme === 'blackout' || parsed.theme === 'contrast'
        ? parsed.theme
        : DEFAULT_PREFERENCES.theme;
    return {
      theme,
      markReadOnOpen:
        typeof parsed.markReadOnOpen === 'boolean'
          ? parsed.markReadOnOpen
          : DEFAULT_PREFERENCES.markReadOnOpen,
    };
  } catch {
    return { ...DEFAULT_PREFERENCES };
  }
}

export function savePreferences(preferences: AppPreferences): void {
  try {
    window.localStorage.setItem(PREFERENCES_KEY, JSON.stringify(preferences));
  } catch {
    // Storage can be unavailable (private mode); in-memory preferences still apply.
  }
}

export function themeCssVars(theme: ShellTheme): Record<string, string> {
  if (theme === 'sketch') {
    return {
      '--shell-bg': '#fdfbf7',
      '--chrome-bg': '#ffffff',
      '--chrome-text': '#2d2d2d',
      '--chrome-border': 'rgba(45, 45, 45, 0.25)',
      '--chrome-input-bg': '#fdfbf7',
      '--chrome-muted': 'rgba(45, 45, 45, 0.6)',
      '--chrome-hover': '#fdfbf7',
      '--chrome-accent': '#2d5da1',
      '--chrome-shadow': 'rgba(45, 45, 45, 0.12)',
    };
  }
  if (theme === 'blackout') {
    return {
      '--shell-bg': '#000000',
      '--chrome-bg': '#000000',
      '--chrome-text': '#ffffff',
      '--chrome-border': 'rgba(255, 255, 255, 0.38)',
      '--chrome-input-bg': '#141414',
      '--chrome-muted': 'rgba(255, 255, 255, 0.68)',
      '--chrome-hover': 'rgba(255, 255, 255, 0.14)',
      '--chrome-accent': '#fff9c4',
      '--chrome-shadow': 'rgba(255, 255, 255, 0.18)',
    };
  }
  return {
    '--shell-bg': '#171717',
    '--chrome-bg': '#111111',
    '--chrome-text': '#fdfbf7',
    '--chrome-border': 'rgba(255, 255, 255, 0.16)',
    '--chrome-input-bg': '#2a2a2a',
    '--chrome-muted': 'rgba(255, 255, 255, 0.58)',
    '--chrome-hover': 'rgba(255, 255, 255, 0.1)',
    '--chrome-accent': '#fff9c4',
    '--chrome-shadow': 'rgba(0, 0, 0, 0.35)',
  };
}

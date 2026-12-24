import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { SettingsPage } from './SettingsPage';
import { DEFAULT_PREFERENCES } from '../theme/preferences';

const user = {
  analyst_id: 4,
  name: 'Asha Analyst',
  email: 'asha@example.org',
  role: 'user',
};

describe('SettingsPage', () => {
  it('changes the saved theme option and reading preference', async () => {
    const onChange = vi.fn();
    const navigate = vi.fn();
    const ui = userEvent.setup();
    render(
      <SettingsPage
        user={user}
        preferences={DEFAULT_PREFERENCES}
        onChange={onChange}
        navigate={navigate}
      />,
    );
    expect(screen.getByRole('heading', { level: 1, name: /^settings$/i })).toBeInTheDocument();
    expect(screen.getByTestId('theme-option-contrast')).toHaveAttribute('aria-checked', 'true');
    expect(screen.getByTestId('theme-option-contrast')).toHaveTextContent('Gmail Contrast');

    await ui.click(screen.getByTestId('theme-option-sketch'));
    expect(onChange).toHaveBeenLastCalledWith({
      ...DEFAULT_PREFERENCES,
      theme: 'sketch',
    });
    await ui.click(screen.getByTestId('theme-option-blackout'));
    expect(onChange).toHaveBeenLastCalledWith({
      ...DEFAULT_PREFERENCES,
      theme: 'blackout',
    });

    await ui.click(screen.getByTestId('pref-mark-read-on-open'));
    expect(onChange).toHaveBeenLastCalledWith({
      ...DEFAULT_PREFERENCES,
      markReadOnOpen: false,
    });
    await ui.click(screen.getByRole('button', { name: /trusted senders/i }));
    expect(navigate).toHaveBeenCalledWith('/allowlist');
    expect(screen.getByText(/gmail connects only through google oauth/i)).toBeInTheDocument();
  });
});

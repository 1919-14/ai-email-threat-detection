import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { LoginPage } from './LoginPage';

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function mockStatus(configured = true) {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    if (String(input) === '/api/v1/auth/google/status') {
      return jsonResponse({ configured });
    }
    return jsonResponse({ detail: 'Not found' }, 404);
  });
}

describe('LoginPage', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('shows Google OAuth as the only sign-in method', async () => {
    mockStatus(true);
    const onGoogleSignIn = vi.fn();
    const user = userEvent.setup();
    render(<LoginPage onGoogleSignIn={onGoogleSignIn} />);

    expect(screen.getByRole('heading', { name: /sign in to mailsketch/i })).toBeInTheDocument();
    await waitFor(() => expect(screen.getByTestId('google-sign-in')).toBeEnabled());
    await user.click(screen.getByRole('button', { name: /sign in with google/i }));
    expect(onGoogleSignIn).toHaveBeenCalledTimes(1);
    expect(
      screen.getByText(/we never ask for your gmail password or an app token/i),
    ).toBeInTheDocument();
    expect(screen.queryByLabelText(/email/i)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/password/i)).not.toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: /sign in with password/i }),
    ).not.toBeInTheDocument();
  });

  it('explains when Google login is not configured and disables that button', async () => {
    mockStatus(false);
    render(<LoginPage onGoogleSignIn={vi.fn()} />);
    await waitFor(() =>
      expect(
        screen.getByText(/google sign-in is not configured on this server yet/i),
      ).toBeInTheDocument(),
    );
    expect(screen.getByRole('button', { name: /sign in with google/i })).toBeDisabled();
    expect(screen.queryByLabelText(/password/i)).not.toBeInTheDocument();
  });

  it('keeps the Google button usable when the status probe is unreachable', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new TypeError('network down'));
    render(<LoginPage onGoogleSignIn={vi.fn()} />);
    await waitFor(() => expect(screen.getByTestId('google-sign-in')).toBeEnabled());
  });
});

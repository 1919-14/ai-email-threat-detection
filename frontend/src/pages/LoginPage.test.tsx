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

const loginPayload = {
  access_token: 'jwt-token-123',
  token_type: 'bearer',
  user: {
    analyst_id: 4,
    name: 'Asha Analyst',
    email: 'analyst@example.org',
    role: 'user',
  },
};

function mockStatus(configured = true) {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    if (String(input) === '/api/v1/auth/google/status') {
      return jsonResponse({ configured });
    }
    return jsonResponse(loginPayload);
  });
}

describe('LoginPage', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('shows the Google OAuth button and the owner password fallback', async () => {
    mockStatus(true);
    const onGoogleSignIn = vi.fn();
    const user = userEvent.setup();
    render(<LoginPage onLogin={vi.fn()} onGoogleSignIn={onGoogleSignIn} />);

    expect(screen.getByRole('heading', { name: /sign in to mailsketch/i })).toBeInTheDocument();
    await waitFor(() => expect(screen.getByTestId('google-sign-in')).toBeEnabled());
    await user.click(screen.getByRole('button', { name: /sign in with google/i }));
    expect(onGoogleSignIn).toHaveBeenCalledTimes(1);
    expect(
      screen.getByText(/we never ask for your gmail password or an app token/i),
    ).toBeInTheDocument();
    expect(screen.getByLabelText(/email/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/password/i)).toBeInTheDocument();
  });

  it('explains when Google login is not configured and disables that button', async () => {
    mockStatus(false);
    render(<LoginPage onLogin={vi.fn()} onGoogleSignIn={vi.fn()} />);
    await waitFor(() =>
      expect(screen.getByText(/google sign-in is not configured on this server yet/i)).toBeInTheDocument(),
    );
    expect(screen.getByRole('button', { name: /sign in with google/i })).toBeDisabled();
  });

  it('posts credentials and returns the session on success', async () => {
    const fetchMock = mockStatus(true);
    const onLogin = vi.fn();
    const user = userEvent.setup();
    render(<LoginPage onLogin={onLogin} />);

    await user.type(screen.getByLabelText(/email/i), 'analyst@example.org');
    await user.type(screen.getByLabelText(/password/i), 'correct horse battery staple');
    await user.click(screen.getByRole('button', { name: /sign in with password/i }));

    await waitFor(() => expect(onLogin).toHaveBeenCalledTimes(1));
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/auth/login',
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          email: 'analyst@example.org',
          password: 'correct horse battery staple',
        }),
      }),
    );
    expect(onLogin).toHaveBeenCalledWith({
      token: 'jwt-token-123',
      user: loginPayload.user,
    });
  });

  it('shows a friendly error for bad credentials and stays on the form', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      if (String(input) === '/api/v1/auth/google/status') {
        return jsonResponse({ configured: true });
      }
      return jsonResponse({ detail: 'Invalid email or password' }, 401);
    });
    const onLogin = vi.fn();
    const user = userEvent.setup();
    render(<LoginPage onLogin={onLogin} />);

    await user.type(screen.getByLabelText(/email/i), 'analyst@example.org');
    await user.type(screen.getByLabelText(/password/i), 'wrong');
    await user.click(screen.getByRole('button', { name: /sign in with password/i }));

    await waitFor(() =>
      expect(screen.getByRole('alert')).toHaveTextContent('Invalid email or password'),
    );
    expect(onLogin).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: /sign in with password/i })).toBeEnabled();
  });

  it('shows an error when the API is unreachable', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new TypeError('network down'));
    const user = userEvent.setup();
    render(<LoginPage onLogin={vi.fn()} />);

    await user.type(screen.getByLabelText(/email/i), 'analyst@example.org');
    await user.type(screen.getByLabelText(/password/i), 'secret');
    await user.click(screen.getByRole('button', { name: /sign in with password/i }));

    await waitFor(() =>
      expect(screen.getByRole('alert')).toHaveTextContent('Could not reach the API'),
    );
  });
});

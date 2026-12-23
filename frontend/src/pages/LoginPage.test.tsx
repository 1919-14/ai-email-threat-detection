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
    role: 'analyst',
  },
};

describe('LoginPage', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('posts credentials and returns the session on success', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(jsonResponse(loginPayload));
    const onLogin = vi.fn();
    const user = userEvent.setup();
    render(<LoginPage onLogin={onLogin} />);

    expect(screen.getByRole('heading', { name: /analyst login/i })).toBeInTheDocument();
    await user.type(screen.getByLabelText(/email/i), 'analyst@example.org');
    await user.type(screen.getByLabelText(/password/i), 'correct horse battery staple');
    await user.click(screen.getByRole('button', { name: /sign in/i }));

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
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({ detail: 'Invalid email or password' }, 401),
    );
    const onLogin = vi.fn();
    const user = userEvent.setup();
    render(<LoginPage onLogin={onLogin} />);

    await user.type(screen.getByLabelText(/email/i), 'analyst@example.org');
    await user.type(screen.getByLabelText(/password/i), 'wrong');
    await user.click(screen.getByRole('button', { name: /sign in/i }));

    await waitFor(() =>
      expect(screen.getByRole('alert')).toHaveTextContent('Invalid email or password'),
    );
    expect(onLogin).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: /sign in/i })).toBeEnabled();
  });

  it('shows an error when the API is unreachable', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new TypeError('network down'));
    const user = userEvent.setup();
    render(<LoginPage onLogin={vi.fn()} />);

    await user.type(screen.getByLabelText(/email/i), 'analyst@example.org');
    await user.type(screen.getByLabelText(/password/i), 'secret');
    await user.click(screen.getByRole('button', { name: /sign in/i }));

    await waitFor(() =>
      expect(screen.getByRole('alert')).toHaveTextContent('Could not reach the API'),
    );
  });
});

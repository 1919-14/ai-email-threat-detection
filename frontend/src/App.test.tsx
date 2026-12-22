import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import App from './App';

const healthPayload = {
  status: 'ok',
  service: 'api',
  version: '0.1.0',
  dependencies: { database: 'ok', redis: 'ok' },
};

describe('App skeleton', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('shows the product title and renders API health from /api/v1/health', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response(JSON.stringify(healthPayload), { status: 200 }));

    render(<App />);

    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/Every shady email/i);
    await waitFor(() => expect(screen.getByText(/API is healthy/i)).toBeInTheDocument());
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/health');
    expect(screen.getByText('database')).toBeInTheDocument();
    expect(screen.getByText('redis')).toBeInTheDocument();
  });

  it('shows a friendly error when the API is unreachable', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('connection refused'));

    render(<App />);

    await waitFor(() => expect(screen.getByText(/API is not answering/i)).toBeInTheDocument());
    expect(screen.getByText('connection refused')).toBeInTheDocument();
  });

  it('re-checks health when the button is pressed', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response(JSON.stringify(healthPayload), { status: 200 }));
    const user = userEvent.setup();

    render(<App />);
    await waitFor(() => expect(screen.getByText(/API is healthy/i)).toBeInTheDocument());

    await user.click(screen.getByRole('button', { name: /check the wiring/i }));

    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
  });
});

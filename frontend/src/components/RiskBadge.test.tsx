import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { IncompleteBanner } from './IncompleteBanner';
import { ModuleCard } from './ModuleCard';
import { RiskBadge } from './RiskBadge';

describe('RiskBadge', () => {
  it.each([
    ['low', 'Low risk', 'border-ballpoint'],
    ['medium', 'Medium risk', 'bg-postit'],
    ['high', 'High risk', 'border-marker'],
    ['critical', 'Critical risk', 'bg-marker'],
  ] as const)('renders the %s sticky-note badge', (level, label, styleToken) => {
    const { container } = render(<RiskBadge level={level} score={85} />);

    const badge = screen.getByText(label).closest('[data-risk-level]');
    expect(badge).not.toBeNull();
    expect(badge).toHaveAttribute('data-risk-level', level);
    expect(badge?.className).toContain(styleToken);
    expect(badge?.textContent).toContain('score 85.0');
    expect(container.querySelector('[data-risk-level]')).toHaveAttribute(
      'data-risk-level',
      level,
    );
  });

  it('critical uses a dashed treatment and omits the score when not provided', () => {
    render(<RiskBadge level="critical" />);

    const badge = screen.getByText('Critical risk').closest('[data-risk-level]');
    expect(badge?.className).toContain('border-dashed');
    expect(badge?.textContent).not.toContain('score');
  });
});

describe('IncompleteBanner', () => {
  it('is an alert that never calls an incomplete report safe', () => {
    render(<IncompleteBanner />);

    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent(/INCOMPLETE ANALYSIS/i);
    expect(alert).toHaveTextContent(/not cleared as safe/i);
  });
});

describe('ModuleCard', () => {
  it('renders module title, verdict, status and dashed evidence lines', () => {
    render(
      <ModuleCard
        index={0}
        module={{
          module: 'text',
          status: 'ok',
          label: 'malicious',
          score: 0.9,
          model_version: 'rules-v0',
          evidence: [
            {
              code: 'text_credential_request',
              severity: 'high',
              detail: 'Credential request wording (1 match): password',
            },
          ],
        }}
      />,
    );

    expect(screen.getByRole('heading', { name: /text analysis/i })).toBeInTheDocument();
    expect(screen.getByText('ok')).toBeInTheDocument();
    expect(screen.getByText('malicious')).toBeInTheDocument();
    expect(screen.getByText('module score 0.90')).toBeInTheDocument();
    expect(screen.getByText('text_credential_request')).toBeInTheDocument();
    expect(screen.getByText(/credential request wording/i)).toBeInTheDocument();
  });

  it('renders a failed module loudly and handles skipped modules without evidence', () => {
    const { rerender } = render(
      <ModuleCard
        index={1}
        module={{
          module: 'document',
          status: 'failed',
          label: 'incomplete',
          score: 0,
          model_version: 'rules-v0',
          evidence: [{ code: 'analyzer_error', severity: 'high', detail: 'boom' }],
        }}
      />,
    );

    const failedCard = screen.getByRole('heading', { name: /document analysis/i }).closest(
      '[data-module]',
    );
    expect(failedCard).toHaveClass('border-dashed', 'border-marker');
    expect(screen.getByText('analyzer_error')).toBeInTheDocument();

    rerender(
      <ModuleCard
        index={2}
        module={{
          module: 'image',
          status: 'skipped',
          label: 'not_applicable',
          score: 0,
          model_version: 'rules-v0',
          evidence: [],
        }}
      />,
    );
    expect(screen.getByText(/nothing relevant to inspect/i)).toBeInTheDocument();
  });
});

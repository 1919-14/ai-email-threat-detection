import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ForensicDiagnosisPanel } from './ForensicDiagnosisPanel';
import type { ReportDetail } from '../types';

function makeReport(overrides: Partial<ReportDetail> = {}): ReportDetail {
  return {
    report_id: 1,
    email_id: 2,
    subject: 'Hello',
    sender: 'Sender <sender@example.com>',
    received_at: '2026-12-20T10:00:00',
    risk_score: 85,
    risk_level: 'critical',
    is_incomplete: false,
    created_at: '2026-12-20T10:01:00',
    summary: 'Risk 85 (critical).',
    modules: [
      {
        module: 'text',
        status: 'ok',
        label: 'malicious',
        score: 0.9,
        model_version: 'rules-v0',
        evidence: [
          { code: 'text_credential_request', severity: 'high', detail: 'asks for password' },
          { code: 'link_domain_mismatch', severity: 'high', detail: 'anchor says bank.example' },
        ],
      },
      {
        module: 'link',
        status: 'ok',
        label: 'clean',
        score: 0.1,
        model_version: 'rules-v0',
        evidence: [],
      },
      {
        module: 'image',
        status: 'ok',
        label: 'clean',
        score: 0,
        model_version: 'rules-v0',
        evidence: [],
      },
      {
        module: 'document',
        status: 'ok',
        label: 'clean',
        score: 0,
        model_version: 'rules-v0',
        evidence: [],
      },
    ],
    email: {
      email_id: 2,
      account_id: 1,
      message_id: '<x@example.com>',
      subject: 'Hello',
      sender: 'Sender <sender@example.com>',
      received_at: '2026-12-20T10:00:00',
      status: 'done',
      parse_error: null,
      report: { report_id: 1, risk_score: 85, risk_level: 'critical', is_incomplete: false },
      body: 'Body',
      sender_ip: null,
      sender_geo: null,
      auth_results: { spf: 'fail', dkim: 'pass', dmarc: 'fail' },
      header_anomalies: [],
      links: [],
      attachments: [],
    },
    ...overrides,
  };
}

describe('ForensicDiagnosisPanel', () => {
  it('maps evidence codes and auth failures to plain-English findings', () => {
    render(<ForensicDiagnosisPanel report={makeReport()} />);
    expect(screen.getByTestId('forensic-diagnosis')).toBeInTheDocument();
    expect(screen.getByTestId('forensic-overall')).toHaveTextContent('High risk');
    expect(screen.getByTestId('forensic-finding-credential_request')).toHaveTextContent(
      /asks for passwords or credentials/i,
    );
    expect(screen.getByTestId('forensic-finding-link_mismatch')).toHaveTextContent(
      /link text hides the real destination/i,
    );
    expect(screen.getByTestId('forensic-finding-auth_failed')).toHaveTextContent(
      /sender authentication failed/i,
    );
    expect(screen.getByText(/Technical details for analysts/i)).toBeInTheDocument();
    expect(screen.getByTestId('technical-module-text')).toHaveTextContent(
      'text_credential_request',
    );
    expect(screen.queryByTestId('forensic-incomplete')).not.toBeInTheDocument();
  });

  it('marks INCOMPLETE reports as NOT fully verified and never calls them safe', () => {
    const report = makeReport({
      risk_score: 0,
      risk_level: 'low',
      is_incomplete: true,
      modules: makeReport().modules.map((module) =>
        module.module === 'link'
          ? {
              ...module,
              status: 'failed',
              label: 'incomplete',
              score: 0,
              evidence: [
                { code: 'analyzer_error', severity: 'high', detail: 'Analyzer raised Timeout' },
              ],
            }
          : module,
      ),
    });
    render(<ForensicDiagnosisPanel report={report} />);
    expect(screen.getByTestId('forensic-overall')).toHaveTextContent(
      /Needs caution — not fully verified/i,
    );
    expect(screen.getByTestId('forensic-incomplete')).toHaveTextContent(/NOT fully verified/i);
    expect(screen.getByTestId('forensic-finding-failed_link')).toHaveTextContent(
      /Links check could not finish/i,
    );
    expect(screen.queryByTestId('forensic-finding-clean_checks')).not.toBeInTheDocument();
    expect(screen.getByTestId('forensic-summary').textContent).not.toMatch(/\bis safe\b/i);
  });

  it('shows a clean verified result for complete low-risk mail', () => {
    const report = makeReport({
      risk_score: 2,
      risk_level: 'low',
      is_incomplete: false,
      modules: makeReport().modules.map((module) => ({
        ...module,
        status: 'ok',
        label: 'clean',
        score: 0,
        evidence: [],
      })),
    });
    report.email.auth_results = { spf: 'pass', dkim: 'pass', dmarc: 'pass' };
    render(<ForensicDiagnosisPanel report={report} />);
    expect(screen.getByTestId('forensic-overall')).toHaveTextContent(/^Verified$/);
    expect(screen.getByTestId('forensic-finding-auth_passed')).toBeInTheDocument();
    expect(screen.getByTestId('forensic-finding-clean_checks')).toBeInTheDocument();
  });

  it('shows trusted sender bypass clearly and handles missing reports', () => {
    const trusted = makeReport({
      risk_score: 0,
      risk_level: 'low',
      is_incomplete: false,
      modules: makeReport().modules.map((module) => ({
        ...module,
        status: 'skipped',
        label: 'not_applicable',
        score: 0,
        evidence: [
          { code: 'trusted_sender_bypass', severity: 'info', detail: 'allowlisted sender' },
        ],
      })),
    });
    const { unmount } = render(<ForensicDiagnosisPanel report={trusted} />);
    expect(screen.getByTestId('forensic-overall')).toHaveTextContent(/Trusted sender/i);
    expect(screen.getByTestId('forensic-finding-trusted_sender')).toHaveTextContent(
      /allowlisted this sender/i,
    );
    unmount();

    render(<ForensicDiagnosisPanel report={null} />);
    expect(screen.getByTestId('forensic-overall')).toHaveTextContent(/Not analysed yet/i);
  });
});

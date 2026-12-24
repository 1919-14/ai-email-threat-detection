import type { ModuleResult, ReportDetail } from './types';

export type DiagnosisTone = 'trusted' | 'caution' | 'danger' | 'info';

export interface ForensicFinding {
  key: string;
  title: string;
  tone: DiagnosisTone;
  detail?: string;
}

export interface ForensicDiagnosis {
  overall: { label: string; tone: DiagnosisTone };
  summary: string;
  findings: ForensicFinding[];
  incomplete: boolean;
  technicalModules: ModuleResult[];
}

interface AuthSnapshot {
  spf: string | null;
  dkim: string | null;
  dmarc: string | null;
}

interface DiagnosisEmail {
  auth_results?: AuthSnapshot | null;
  sender?: string | null;
}

const MODULE_NAMES: Record<string, string> = {
  text: 'Message wording',
  link: 'Links',
  image: 'Images',
  document: 'Attachments',
};

function finding(
  key: string,
  title: string,
  tone: DiagnosisTone,
  detail?: string,
): ForensicFinding {
  return { key, title, tone, detail };
}

function mapEvidenceCode(code: string, detail: string): ForensicFinding | null {
  const lower = code.toLowerCase();
  if (lower === 'trusted_sender_bypass') {
    return finding(
      'trusted_sender',
      'Trusted sender',
      'trusted',
      'You allowlisted this sender, so it went to Special Queue without deep scanning.',
    );
  }
  if (lower === 'brand_clone_wrong_domain' || lower === 'link_brand_lookalike') {
    return finding('domain_lookalike', 'Domain lookalike detected', 'danger', detail);
  }
  if (lower === 'link_domain_mismatch') {
    return finding('link_mismatch', 'Link text hides the real destination', 'danger', detail);
  }
  if (lower.startsWith('header_auth_') && /fail|softfail|permerror/.test(lower)) {
    return finding('auth_failed', 'Sender authentication failed', 'danger', detail);
  }
  if (lower === 'text_credential_request') {
    return finding('credential_request', 'Message asks for passwords or credentials', 'danger', detail);
  }
  if (lower === 'text_urgency' || lower === 'text_threat') {
    return finding('urgency', 'Pressure or threatening wording', 'caution', detail);
  }
  if (lower === 'text_financial_lure') {
    return finding('financial_lure', 'Financial lure detected', 'danger', detail);
  }
  if (lower === 'text_spam' || lower === 'text_phishing') {
    return finding('phishing_wording', 'Suspicious message wording', 'caution', detail);
  }
  if (
    lower === 'virustotal_malicious' ||
    lower === 'document_eicar_signature' ||
    lower === 'document_executable' ||
    lower === 'office_macro_project' ||
    lower === 'office_vba_suspicious' ||
    lower === 'pdf_javascript' ||
    lower === 'pdf_launch_action' ||
    lower === 'document_yara_match' ||
    lower === 'sandbox_pdf_javascript'
  ) {
    return finding('attachment_risk', 'Attachment risk detected', 'danger', detail);
  }
  if (
    lower === 'pdf_auto_action' ||
    lower === 'pdf_embedded_file' ||
    lower === 'pdf_additional_actions' ||
    lower === 'sandbox_office_macro_project' ||
    lower === 'virustotal_suspicious' ||
    lower === 'virustotal_unknown'
  ) {
    return finding('attachment_caution', 'Suspicious attachment feature', 'caution', detail);
  }
  if (
    lower === 'image_metadata_payload' ||
    lower === 'image_embedded_payload' ||
    lower === 'image_extension_mismatch' ||
    lower === 'image_appended_data' ||
    lower === 'image_signature_mismatch'
  ) {
    return finding(
      'image_risk',
      'Image file risk detected',
      lower === 'image_metadata_payload' || lower === 'image_embedded_payload'
        ? 'danger'
        : 'caution',
      detail,
    );
  }
  if (
    lower === 'link_fetch_blocked' ||
    lower.startsWith('link_brand') ||
    lower.startsWith('link_source_')
  ) {
    return finding('link_risk', 'Suspicious link behavior', 'caution', detail);
  }
  if (lower.startsWith('link_')) {
    return finding('link_caution', 'Link check warning', 'caution', detail);
  }
  return null;
}

export function buildForensicDiagnosis(
  report: ReportDetail | null | undefined,
  email?: DiagnosisEmail | null,
): ForensicDiagnosis {
  if (!report) {
    return {
      overall: { label: 'Not analysed yet', tone: 'caution' },
      summary: 'No security diagnosis is available for this message yet.',
      findings: [finding('not_analysed', 'Analysis still pending', 'caution')],
      incomplete: false,
      technicalModules: [],
    };
  }

  const incomplete =
    report.is_incomplete || report.modules.some((module) => module.status === 'failed');
  const findings: ForensicFinding[] = [];
  const seen = new Set<string>();
  const push = (item: ForensicFinding): void => {
    if (!seen.has(item.key)) {
      seen.add(item.key);
      findings.push(item);
    }
  };

  for (const module of report.modules) {
    if (module.status === 'failed') {
      push(
        finding(
          `failed_${module.module}`,
          `${MODULE_NAMES[module.module] ?? module.module} check could not finish`,
          'danger',
          'This email is NOT fully verified. Treat links and attachments with caution.',
        ),
      );
    }
    for (const item of module.evidence ?? []) {
      const mapped = mapEvidenceCode(item.code, item.detail);
      if (mapped) {
        push(mapped);
      }
    }
  }

  const auth = email?.auth_results ?? report.email.auth_results;
  const authValues = [auth?.spf, auth?.dkim, auth?.dmarc].filter(
    (value): value is string => typeof value === 'string' && value.trim() !== '',
  );
  if (authValues.some((value) => /fail|softfail|permerror/i.test(value))) {
    push(
      finding(
        'auth_failed',
        'Sender authentication failed (SPF/DKIM/DMARC)',
        'danger',
        `SPF: ${auth?.spf || 'not provided'} · DKIM: ${auth?.dkim || 'not provided'} · DMARC: ${auth?.dmarc || 'not provided'}`,
      ),
    );
  } else if (authValues.length === 3 && authValues.every((value) => /^pass$/i.test(value.trim()))) {
    push(
      finding(
        'auth_passed',
        'Sender authentication passed',
        'trusted',
        'SPF, DKIM and DMARC all passed.',
      ),
    );
  }

  const trustedSender = findings.some((item) => item.key === 'trusted_sender');
  if (!incomplete && report.risk_level === 'low' && !trustedSender) {
    push(
      finding(
        'clean_checks',
        'Verified sender and clean checks',
        'trusted',
        'All four checks completed with no suspicious findings.',
      ),
    );
  }

  let overall: ForensicDiagnosis['overall'];
  let summary: string;
  if (incomplete) {
    overall = { label: 'Needs caution — not fully verified', tone: 'danger' };
    summary =
      'Some security checks did not finish. This message is NOT fully verified; treat links and attachments with caution.';
  } else if (trustedSender) {
    overall = { label: 'Trusted sender', tone: 'trusted' };
    summary = 'This sender is in your Special Queue allowlist and was delivered to priority inbox.';
  } else if (report.risk_level === 'high' || report.risk_level === 'critical') {
    overall = { label: 'High risk', tone: 'danger' };
    summary =
      'Strong signs of a threat were detected. Avoid clicking links or opening attachments until you verify the sender another way.';
  } else if (report.risk_level === 'medium') {
    overall = { label: 'Some caution', tone: 'caution' };
    summary = 'Some checks were uncertain. Look carefully before clicking links or replying.';
  } else {
    overall = { label: 'Verified', tone: 'trusted' };
    summary = 'All checks completed and nothing suspicious was found.';
  }

  return {
    overall,
    summary,
    findings: findings.slice(0, 10),
    incomplete,
    technicalModules: report.modules,
  };
}

export function senderEmailAddress(sender: string | null | undefined): string | null {
  if (!sender) {
    return null;
  }
  const match = sender.match(/[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/);
  return match ? match[0].toLowerCase() : null;
}

export function senderDomain(sender: string | null | undefined): string | null {
  const email = senderEmailAddress(sender);
  if (!email) {
    return null;
  }
  return email.split('@')[1] ?? null;
}

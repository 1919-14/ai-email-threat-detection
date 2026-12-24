import { AlertOctagon, AlertTriangle, CheckCircle2, ChevronDown, Info, ShieldAlert } from 'lucide-react';
import { buildForensicDiagnosis } from '../forensic';
import type { DiagnosisTone } from '../forensic';
import { wobblySm } from '../theme/tokens';
import type { EmailDetail, ReportDetail } from '../types';

interface ForensicDiagnosisPanelProps {
  report: ReportDetail | null;
  email?: EmailDetail | null;
  reportError?: string | null;
}

const TONE_STYLES: Record<DiagnosisTone, string> = {
  trusted: 'border-ballpoint bg-paper text-ballpoint',
  caution: 'border-pencil bg-postit text-pencil',
  danger: 'border-marker bg-white text-marker',
  info: 'border-pencil bg-white text-pencil',
};

function ToneIcon({ tone }: { tone: DiagnosisTone }) {
  if (tone === 'trusted') {
    return <CheckCircle2 size={18} strokeWidth={2.5} aria-hidden="true" />;
  }
  if (tone === 'danger') {
    return <AlertOctagon size={18} strokeWidth={2.5} aria-hidden="true" />;
  }
  if (tone === 'caution') {
    return <AlertTriangle size={18} strokeWidth={2.5} aria-hidden="true" />;
  }
  return <Info size={18} strokeWidth={2.5} aria-hidden="true" />;
}

/**
 * Plain-English "X-ray" of a threat report. Failed/incomplete checks are always
 * shown as NOT fully verified, never as safe, and raw evidence stays expandable.
 */
export function ForensicDiagnosisPanel({ report, email, reportError }: ForensicDiagnosisPanelProps) {
  const diagnosis = buildForensicDiagnosis(report, email ?? report?.email ?? null);

  return (
    <section
      data-testid="forensic-diagnosis"
      aria-labelledby="forensic-diagnosis-heading"
      className="border-[3px] border-pencil bg-white p-5 shadow-sketch-card md:-rotate-[0.2deg]"
      style={{ borderRadius: '18px 225px 18px 255px / 255px 18px 225px 18px' }}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="font-body text-base uppercase tracking-wide text-ballpoint">
            Forensic Diagnosis X-Ray
          </p>
          <h2 id="forensic-diagnosis-heading" className="mt-1 flex items-center gap-2 font-heading text-3xl">
            <ShieldAlert size={26} strokeWidth={2.5} aria-hidden="true" />
            What our checks found
          </h2>
        </div>
        <span
          data-testid="forensic-overall"
          data-tone={diagnosis.overall.tone}
          className={`inline-flex items-center gap-2 border-2 px-3 py-1 font-heading text-lg shadow-sketch-sm ${TONE_STYLES[diagnosis.overall.tone]}`}
          style={{ borderRadius: wobblySm }}
        >
          <ToneIcon tone={diagnosis.overall.tone} />
          {diagnosis.overall.label}
        </span>
      </div>

      <p
        data-testid="forensic-summary"
        className="mt-3 border-2 border-dashed border-pencil/40 bg-paper p-3 font-body text-lg leading-relaxed"
        style={{ borderRadius: wobblySm }}
      >
        {diagnosis.summary}
      </p>

      {diagnosis.incomplete && (
        <p
          role="alert"
          data-testid="forensic-incomplete"
          className="mt-3 flex items-start gap-2 border-2 border-dashed border-marker bg-white p-3 font-body text-base text-marker"
          style={{ borderRadius: wobblySm }}
        >
          <AlertOctagon size={20} strokeWidth={2.5} aria-hidden="true" className="mt-0.5 shrink-0" />
          <span>
            <strong>INCOMPLETE:</strong> one or more checks did not finish. This message is NOT
            fully verified and was not cleared as safe &mdash; treat links and attachments with
            caution.
          </span>
        </p>
      )}

      {reportError && (
        <p
          role="alert"
          className="mt-3 border-2 border-dashed border-marker bg-white p-3 font-body text-base text-marker"
          style={{ borderRadius: wobblySm }}
        >
          {reportError}
        </p>
      )}

      <ul className="mt-4 grid gap-2">
        {diagnosis.findings.map((item) => (
          <li
            key={item.key}
            data-testid={`forensic-finding-${item.key}`}
            className={`flex items-start gap-3 border-2 border-dashed p-3 ${TONE_STYLES[item.tone]} border-opacity-70`}
            style={{ borderRadius: wobblySm }}
          >
            <span className="mt-0.5 shrink-0">
              <ToneIcon tone={item.tone} />
            </span>
            <span className="min-w-0">
              <span className="block font-heading text-lg">{item.title}</span>
              {item.detail && (
                <span className="mt-0.5 block break-words font-body text-base opacity-85">
                  {item.detail}
                </span>
              )}
            </span>
          </li>
        ))}
      </ul>

      {diagnosis.technicalModules.length > 0 && (
        <details className="mt-4 border-2 border-dashed border-pencil/40 bg-paper p-3" style={{ borderRadius: wobblySm }}>
          <summary className="flex cursor-pointer items-center gap-2 font-heading text-lg">
            <ChevronDown size={18} strokeWidth={2.5} aria-hidden="true" />
            Technical details for analysts
          </summary>
          <div className="mt-3 grid gap-3">
            {diagnosis.technicalModules.map((module) => (
              <div
                key={module.module}
                data-testid={`technical-module-${module.module}`}
                className="border-2 border-dashed border-pencil/30 bg-white/80 p-3 font-body text-sm"
                style={{ borderRadius: wobblySm }}
              >
                <p className="font-heading text-base">
                  {module.module}: {module.status}
                  {module.label ? ` (${module.label})` : ''}
                  {module.score !== null ? ` · score ${module.score.toFixed(2)}` : ''}
                  {module.model_version ? ` · ${module.model_version}` : ''}
                </p>
                {module.evidence.length > 0 && (
                  <ul className="mt-1 space-y-1">
                    {module.evidence.map((item, index) => (
                      <li key={`${item.code}-${index}`} className="break-words text-pencil/80">
                        <span className="font-heading">{item.code}</span> ({item.severity}):{' '}
                        {item.detail}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            ))}
          </div>
        </details>
      )}
    </section>
  );
}

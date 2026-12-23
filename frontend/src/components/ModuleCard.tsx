import { File, FileText, Image as ImageIcon, Link2 } from 'lucide-react';
import type { ComponentType } from 'react';
import { WobblyCard } from './WobblyCard';
import type { ModuleResult } from '../types';

const MODULE_TITLES: Record<string, string> = {
  text: 'Text analysis',
  link: 'Link analysis',
  image: 'Image analysis',
  document: 'Document analysis',
};

const MODULE_ICONS: Record<string, ComponentType<{ size?: number; strokeWidth?: number }>> = {
  text: FileText,
  link: Link2,
  image: ImageIcon,
  document: File,
};

const STATUS_STYLES: Record<string, string> = {
  ok: 'border-ballpoint text-ballpoint bg-white',
  partial: 'border-pencil text-pencil bg-postit',
  skipped: 'border-pencil/40 text-pencil/60 bg-muted',
  failed: 'border-marker text-marker bg-white border-dashed',
};

function scoreText(score: number | null): string {
  if (score === null) {
    return 'no score';
  }
  return `module score ${score.toFixed(2)}`;
}

interface ModuleCardProps {
  module: ModuleResult;
  index: number;
}

/** One analyzer's result card with label, status and dashed evidence checklist. */
export function ModuleCard({ module, index }: ModuleCardProps) {
  const Icon = MODULE_ICONS[module.module] ?? File;
  const title = MODULE_TITLES[module.module] ?? `${module.module} analysis`;
  const failed = module.status === 'failed';
  const statusClass = STATUS_STYLES[module.status] ?? STATUS_STYLES.ok;
  const decoration = index % 2 === 0 ? 'tape' : 'tack';

  return (
    <WobblyCard
      decoration={decoration}
      className={`p-5 ${failed ? 'border-marker border-dashed' : ''} ${
        index % 2 === 0 ? 'md:-rotate-1' : 'md:rotate-1'
      }`}
      data-module={module.module}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-center gap-2">
          <span
            className="flex h-10 w-10 shrink-0 items-center justify-center border-2 border-pencil bg-paper"
            style={{ borderRadius: '60% 40% 55% 45% / 45% 55% 40% 60%' }}
          >
            <Icon size={22} strokeWidth={2.5} aria-hidden="true" />
          </span>
          <h3 className="font-heading text-2xl">{title}</h3>
        </div>
        <span
          className={`inline-block shrink-0 border-2 px-2 py-0.5 font-body text-sm uppercase ${statusClass}`}
          style={{ borderRadius: '125px 10px 115px 10px / 10px 115px 10px 125px' }}
        >
          {module.status}
        </span>
      </div>

      <div className="mt-3 flex flex-wrap items-center gap-3 font-body text-base">
        <span className="border-b-2 border-dashed border-pencil/50 pb-0.5">
          Verdict: <strong className="font-heading">{module.label ?? 'unknown'}</strong>
        </span>
        <span className="text-pencil/75">{scoreText(module.score)}</span>
        {module.model_version && (
          <span className="text-pencil/60">model {module.model_version}</span>
        )}
      </div>

      <div className="mt-4 border-t-2 border-dashed border-pencil/40 pt-3">
        {module.evidence.length === 0 ? (
          <p className="font-body text-base text-pencil/65">
            {module.status === 'skipped'
              ? 'Nothing relevant to inspect for this analyzer.'
              : 'No evidence recorded.'}
          </p>
        ) : (
          <ul className="space-y-2">
            {module.evidence.map((item, itemIndex) => (
              <li
                key={`${item.code}-${itemIndex}`}
                className={`border-b-2 border-dashed pb-2 font-body text-base leading-snug ${
                  failed ? 'border-marker/50' : 'border-pencil/30'
                }`}
              >
                <span
                  className={`mr-2 inline-block border px-1.5 font-heading text-sm uppercase ${
                    failed ? 'border-marker text-marker' : 'border-pencil text-pencil'
                  }`}
                  style={{ borderRadius: '10px 60px 15px 45px / 45px 15px 60px 10px' }}
                >
                  {item.severity}
                </span>
                <code className="font-heading text-base">{item.code}</code>
                <p className="mt-1 break-words text-pencil/80">{item.detail}</p>
              </li>
            ))}
          </ul>
        )}
      </div>
    </WobblyCard>
  );
}

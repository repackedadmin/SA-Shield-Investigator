import React from 'react';

function escapeRegExp(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Counts case-insensitive occurrences of `highlight` inside `text`.
 */
export function countHighlightMatches(text: string | null | undefined, highlight?: string | null): number {
  const term = String(highlight || '').trim();
  if (!text || !term) return 0;
  const hay = String(text).toLowerCase();
  const needle = term.toLowerCase();
  let count = 0;
  let pos = 0;
  while ((pos = hay.indexOf(needle, pos)) !== -1) {
    count += 1;
    pos += needle.length;
  }
  return count;
}

interface HighlightTextProps {
  text: string | null | undefined;
  highlight?: string | null;
  /** Use higher-contrast amber highlight tuned for dark Midnight Navy surfaces */
  darkSurface?: boolean;
  className?: string;
}

/**
 * Safely splits plain text into React nodes and wraps case-insensitive search term matches
 * in a visual `<mark>` element without ever using innerHTML or dangerouslySetInnerHTML.
 */
export function HighlightText({ text, highlight, darkSurface = false, className }: HighlightTextProps) {
  const safeText = String(text ?? '');
  const term = String(highlight ?? '').trim();

  if (!safeText) return null;
  if (!term || term.length > 120) {
    return className ? <span className={className}>{safeText}</span> : <>{safeText}</>;
  }

  const regex = new RegExp(`(${escapeRegExp(term)})`, 'gi');
  const parts = safeText.split(regex);

  if (parts.length === 1) {
    return className ? <span className={className}>{safeText}</span> : <>{safeText}</>;
  }

  const lowerTerm = term.toLowerCase();
  const markClass = darkSurface
    ? 'bg-amber-400 text-slate-950 rounded-sm px-0.5 font-semibold ring-1 ring-amber-200/80'
    : 'bg-amber-200/95 text-slate-950 rounded-sm px-0.5 font-semibold ring-1 ring-amber-400/70';

  const rendered = parts.map((part, idx) =>
    part.toLowerCase() === lowerTerm ? (
      <mark key={idx} data-search-highlight="true" className={markClass}>
        {part}
      </mark>
    ) : (
      <React.Fragment key={idx}>{part}</React.Fragment>
    )
  );

  return className ? <span className={className}>{rendered}</span> : <>{rendered}</>;
}

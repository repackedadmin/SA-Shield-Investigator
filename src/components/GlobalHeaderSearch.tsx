import {
  ArrowRight,
  FolderOpen,
  GitBranch,
  Loader2,
  Search,
  ShieldAlert,
  Tag,
  X,
} from 'lucide-react';
import React, { useCallback, useEffect, useRef, useState } from 'react';
import { apiFetch } from '../lib/api';
import { ENTITY_TYPE_CATALOG, EntityTypeCode, INVESTIGATION_CLASSIFICATIONS, InvestigationClassification } from '../types/investigation';
import { HighlightText } from './HighlightText';
import { ClassificationIcon, severityTextClass } from './SAShieldLogo';
import { SensitiveValue } from './SensitiveValue';

interface GlobalSearchCaseHit {
  id: string;
  case_ref: string;
  title: string;
  summary: string;
  classification: InvestigationClassification;
  severity: string;
  status: string;
  workflow_stage: string;
  saps_cas_number?: string | null;
  updated_at: string;
}

interface GlobalSearchEntityHit {
  id: string;
  investigation_id: string;
  case_ref: string;
  case_title: string;
  entity_type: EntityTypeCode;
  label: string;
  value: string;
  confidence_level: string;
  is_sensitive: boolean;
}

interface GlobalSearchResponse {
  query: string;
  investigations: GlobalSearchCaseHit[];
  entities: GlobalSearchEntityHit[];
  totalCount: number;
}

export interface GlobalSearchNavContext {
  highlightTerm: string;
  targetEntityId?: string;
}

interface Props {
  onOpenCase: (caseRef: string, tab?: string, searchContext?: GlobalSearchNavContext) => void;
}

type FlatResultItem =
  | { kind: 'case'; data: GlobalSearchCaseHit }
  | { kind: 'entity'; data: GlobalSearchEntityHit };

export function GlobalHeaderSearch({ onOpenCase }: Props) {
  const [query, setQuery] = useState('');
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [results, setResults] = useState<GlobalSearchResponse | null>(null);
  const [activeIndex, setActiveIndex] = useState(0);
  const [error, setError] = useState<string | null>(null);

  const containerRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const abortSeqRef = useRef(0);

  // Global keyboard shortcut: Ctrl+K / Cmd+K
  useEffect(() => {
    const handleGlobalKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        inputRef.current?.focus();
        inputRef.current?.select();
        setOpen(true);
      }
    };
    window.addEventListener('keydown', handleGlobalKey);
    return () => window.removeEventListener('keydown', handleGlobalKey);
  }, []);

  // Dismiss on outside click
  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  // Debounced cross-case search
  useEffect(() => {
    const trimmed = query.trim();
    if (!trimmed) {
      setResults(null);
      setError(null);
      setLoading(false);
      setActiveIndex(0);
      return;
    }

    const seq = ++abortSeqRef.current;
    setLoading(true);
    setError(null);

    const timer = window.setTimeout(async () => {
      try {
        const res = await apiFetch<GlobalSearchResponse>(
          `/api/search/global?q=${encodeURIComponent(trimmed)}&limit=10`
        );
        if (abortSeqRef.current !== seq) return;
        setResults(res);
        setActiveIndex(0);
      } catch (err: any) {
        if (abortSeqRef.current !== seq) return;
        setError(err?.message || 'Search failed.');
      } finally {
        if (abortSeqRef.current === seq) {
          setLoading(false);
        }
      }
    }, 170);

    return () => window.clearTimeout(timer);
  }, [query]);

  const flatItems: FlatResultItem[] = [
    ...(results?.investigations || []).map((data): FlatResultItem => ({ kind: 'case', data })),
    ...(results?.entities || []).map((data): FlatResultItem => ({ kind: 'entity', data })),
  ];

  const handleSelectItem = useCallback(
    (item: FlatResultItem, explicitTab?: string) => {
      const highlightTerm = query.trim();
      if (item.kind === 'case') {
        onOpenCase(item.data.case_ref, explicitTab || 'overview', {
          highlightTerm,
        });
      } else {
        onOpenCase(item.data.case_ref, explicitTab || 'iocs', {
          highlightTerm,
          targetEntityId: item.data.id,
        });
      }
      setOpen(false);
      inputRef.current?.blur();
    },
    [onOpenCase, query]
  );

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Escape') {
      setOpen(false);
      inputRef.current?.blur();
      return;
    }
    if (!open && (e.key === 'ArrowDown' || e.key === 'Enter')) {
      setOpen(true);
      return;
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActiveIndex((prev) => (flatItems.length > 0 ? (prev + 1) % flatItems.length : 0));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveIndex((prev) => (flatItems.length > 0 ? (prev - 1 + flatItems.length) % flatItems.length : 0));
    } else if (e.key === 'Enter' && flatItems[activeIndex]) {
      e.preventDefault();
      handleSelectItem(flatItems[activeIndex]);
    }
  };

  const hasQuery = query.trim().length > 0;
  const caseHits = results?.investigations || [];
  const entityHits = results?.entities || [];

  return (
    <div ref={containerRef} className="relative flex-1 max-w-md min-w-[180px]">
      <div className="relative flex items-center">
        <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 pointer-events-none" />
        <input
          ref={inputRef}
          type="text"
          value={query}
          onFocus={() => setOpen(true)}
          onChange={(e) => {
            setQuery(e.target.value);
            setOpen(true);
          }}
          onKeyDown={handleKeyDown}
          placeholder="Global search: case ref, title, or entity..."
          aria-label="Global cross-case search"
          className="w-full pl-8 pr-16 py-1.5 text-xs bg-slate-50 border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:bg-white focus:border-cyan-600 focus:outline-none focus:ring-2 focus:ring-cyan-500/20 transition-all"
        />
        <div className="absolute right-2 flex items-center gap-1">
          {loading && <Loader2 className="w-3.5 h-3.5 text-cyan-600 animate-spin" />}
          {hasQuery && !loading && (
            <button
              type="button"
              onClick={() => {
                setQuery('');
                setResults(null);
                inputRef.current?.focus();
              }}
              aria-label="Clear global search"
              className="p-0.5 text-slate-400 hover:text-slate-700 cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
          <kbd className="hidden md:inline-flex items-center px-1.5 py-0.5 text-[10px] font-mono text-slate-500 bg-white border border-slate-200 rounded">
            Ctrl K
          </kbd>
        </div>
      </div>

      {/* Results Popover */}
      {open && (hasQuery || error) && (
        <div className="absolute left-0 right-0 mt-1.5 bg-white border border-slate-200 rounded-lg shadow-2xl z-50 overflow-hidden max-h-[70vh] flex flex-col">
          <div className="px-3 py-2 bg-slate-50 border-b border-slate-200 flex items-center justify-between text-[11px] text-slate-500">
            <span>
              {loading
                ? 'Searching across authorised investigations...'
                : error
                ? 'Search error'
                : `${results?.totalCount ?? 0} match${(results?.totalCount ?? 0) === 1 ? '' : 'es'} across cases & entities`}
            </span>
            <span className="font-mono text-[10px] text-slate-400">↑↓ navigate · Enter open</span>
          </div>

          <div className="overflow-y-auto divide-y divide-slate-100">
            {error && (
              <div className="p-3.5 text-xs text-red-700 flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            {!loading && !error && hasQuery && flatItems.length === 0 && (
              <div className="p-6 text-center text-xs text-slate-500">
                No authorised investigations or entities match{' '}
                <span className="font-semibold text-slate-800">"{query.trim()}"</span>.
              </div>
            )}

            {/* Group 1: Matching Investigations */}
            {caseHits.length > 0 && (
              <div className="py-1.5">
                <div className="px-3 py-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
                  <FolderOpen className="w-3 h-3 text-cyan-700" />
                  Investigations ({caseHits.length})
                </div>
                {caseHits.map((inv, idx) => {
                  const isActive = activeIndex === idx;
                  const cat = INVESTIGATION_CLASSIFICATIONS[inv.classification] || INVESTIGATION_CLASSIFICATIONS.OTHER;
                  return (
                    <button
                      key={inv.id}
                      type="button"
                      onMouseEnter={() => setActiveIndex(idx)}
                      onClick={() => handleSelectItem({ kind: 'case', data: inv }, 'overview')}
                      className={`w-full text-left px-3 py-2 flex items-start justify-between gap-2.5 transition-colors cursor-pointer ${
                        isActive ? 'bg-cyan-50/90' : 'hover:bg-slate-50'
                      }`}
                    >
                      <div className="flex items-start gap-2.5 min-w-0">
                        <span className="mt-0.5 shrink-0" style={{ color: cat.accent }}>
                          <ClassificationIcon classification={inv.classification} className="w-4 h-4" />
                        </span>
                        <div className="min-w-0">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="text-xs font-semibold text-slate-900 truncate">
                              <HighlightText text={inv.title} highlight={query.trim()} />
                            </span>
                            <span className="text-[11px] font-mono text-cyan-800">
                              <HighlightText text={inv.case_ref} highlight={query.trim()} />
                            </span>
                          </div>
                          {inv.summary && (
                            <div className="text-[11px] text-slate-500 truncate mt-0.5">
                              <HighlightText text={inv.summary} highlight={query.trim()} />
                            </div>
                          )}
                        </div>
                      </div>
                      <div className="flex items-center gap-2 shrink-0 pt-0.5">
                        <span className={`text-[10px] font-semibold ${severityTextClass(inv.severity)}`}>
                          {inv.severity}
                        </span>
                        <ArrowRight className="w-3.5 h-3.5 text-slate-400" />
                      </div>
                    </button>
                  );
                })}
              </div>
            )}

            {/* Group 2: Matching Cross-Case Entities & Indicators */}
            {entityHits.length > 0 && (
              <div className="py-1.5">
                <div className="px-3 py-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
                  <Tag className="w-3 h-3 text-emerald-700" />
                  Entities & Indicators ({entityHits.length})
                </div>
                {entityHits.map((ent, idx) => {
                  const flatIdx = caseHits.length + idx;
                  const isActive = activeIndex === flatIdx;
                  const meta = ENTITY_TYPE_CATALOG[ent.entity_type];
                  return (
                    <div
                      key={ent.id}
                      onMouseEnter={() => setActiveIndex(flatIdx)}
                      onClick={() => handleSelectItem({ kind: 'entity', data: ent }, 'iocs')}
                      className={`px-3 py-2 flex items-start justify-between gap-2.5 transition-colors cursor-pointer ${
                        isActive ? 'bg-cyan-50/90' : 'hover:bg-slate-50'
                      }`}
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-[10px] font-mono uppercase px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 border border-slate-200">
                            <HighlightText text={meta?.label || ent.entity_type.replace(/_/g, ' ')} highlight={query.trim()} />
                          </span>
                          <span className="text-xs font-semibold text-slate-900 truncate">
                            <HighlightText text={ent.label} highlight={query.trim()} />
                          </span>
                        </div>
                        <div className="text-[11px] font-mono text-slate-600 mt-0.5 truncate">
                          <SensitiveValue
                            value={ent.value}
                            itemKey={`global-search-ent-${ent.id}`}
                            entityType={ent.entity_type}
                            highlightTerm={query.trim()}
                            compact
                          />
                        </div>
                        <div className="text-[10px] text-slate-500 mt-0.5 truncate">
                          Case{' '}
                          <span className="font-mono text-cyan-800">
                            <HighlightText text={ent.case_ref} highlight={query.trim()} />
                          </span>{' '}
                          · <HighlightText text={ent.case_title} highlight={query.trim()} />
                        </div>
                      </div>
                      <div className="flex items-center gap-1 shrink-0 pt-1">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleSelectItem({ kind: 'entity', data: ent }, 'mapping');
                          }}
                          title="Open directly in Visual Intelligence Map"
                          className="p-1 text-slate-400 hover:text-cyan-700 hover:bg-white rounded border border-transparent hover:border-slate-200 cursor-pointer"
                        >
                          <GitBranch className="w-3.5 h-3.5" />
                        </button>
                        <ArrowRight className="w-3.5 h-3.5 text-slate-400" />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

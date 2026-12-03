import {
  ArrowRight,
  ArrowUpRight,
  FolderPlus,
  GitBranch,
  GripVertical,
  Search,
} from 'lucide-react';
import React, { useMemo, useState } from 'react';
import { apiFetch } from '../lib/api';
import {
  INVESTIGATION_CLASSIFICATIONS,
  INVESTIGATION_WORKFLOW_STAGES,
  Investigation,
  InvestigationWorkflowStage,
} from '../types/investigation';
import { ClassificationIcon, severityTextClass } from './SAShieldLogo';

interface Props {
  investigations: Investigation[];
  onSelectInvestigation: (id: string, tab?: 'detail' | 'map' | 'export') => void;
  onRefresh: () => void;
  onCreateNew?: () => void;
}

export function resolveInvestigationStage(inv: Investigation): InvestigationWorkflowStage {
  if (
    inv.workflow_stage &&
    INVESTIGATION_WORKFLOW_STAGES.some((s) => s.id === inv.workflow_stage)
  ) {
    return inv.workflow_stage;
  }
  switch (inv.status) {
    case 'CLOSED':
      return 'CLOSED';
    case 'REFERRED':
      return 'LAW_ENFORCEMENT_REFERRAL';
    case 'ACTIVE_ANALYSIS':
      return 'EVIDENCE_COLLECTION';
    default:
      return 'INITIAL_ASSESSMENT';
  }
}

function formatZarCompact(val: number): string {
  const num = Number(val || 0);
  if (num >= 1_000_000) return `R ${(num / 1_000_000).toFixed(1)}M`;
  if (num >= 1_000) return `R ${(num / 1_000).toFixed(0)}k`;
  return `R ${num.toLocaleString('en-ZA')}`;
}

export function CommandCentreKanbanBoard({
  investigations,
  onSelectInvestigation,
  onRefresh,
  onCreateNew,
}: Props) {
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [draggedId, setDraggedId] = useState<string | null>(null);
  const [dragOverStage, setDragOverStage] = useState<InvestigationWorkflowStage | null>(null);
  const [optimisticStages, setOptimisticStages] = useState<
    Record<string, InvestigationWorkflowStage>
  >({});
  const [movingId, setMovingId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return investigations.filter((inv) => {
      if (inv.archived_at) return false;
      if (severityFilter !== 'ALL' && inv.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        inv.case_ref.toLowerCase().includes(q) ||
        inv.title.toLowerCase().includes(q) ||
        (inv.saps_cas_number || '').toLowerCase().includes(q) ||
        (inv.lead_investigator_name || '').toLowerCase().includes(q)
      );
    });
  }, [investigations, search, severityFilter]);

  const byStage = useMemo(() => {
    const map: Record<InvestigationWorkflowStage, Investigation[]> = {
      INITIAL_ASSESSMENT: [],
      EVIDENCE_COLLECTION: [],
      CORRELATION: [],
      LAW_ENFORCEMENT_REFERRAL: [],
      CLOSED: [],
    };
    for (const inv of filtered) {
      const stage = optimisticStages[inv.id] ?? resolveInvestigationStage(inv);
      map[stage].push(inv);
    }
    return map;
  }, [filtered, optimisticStages]);

  async function moveInvestigationToStage(
    inv: Investigation,
    targetStage: InvestigationWorkflowStage
  ) {
    const currentStage = optimisticStages[inv.id] ?? resolveInvestigationStage(inv);
    if (currentStage === targetStage) return;

    setMovingId(inv.id);
    setNotice(null);
    setOptimisticStages((prev) => ({ ...prev, [inv.id]: targetStage }));

    try {
      await apiFetch(`/api/investigations/${inv.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ workflow_stage: targetStage }),
      });
      const stageLabel =
        INVESTIGATION_WORKFLOW_STAGES.find((s) => s.id === targetStage)?.label || targetStage;
      setNotice(`Moved ${inv.case_ref} to "${stageLabel}" (logged to audit ledger).`);
      await onRefresh();
      setOptimisticStages((prev) => {
        const next = { ...prev };
        delete next[inv.id];
        return next;
      });
    } catch (err: any) {
      setOptimisticStages((prev) => {
        const next = { ...prev };
        delete next[inv.id];
        return next;
      });
      setNotice(err?.message || 'Failed to update investigation stage.');
    } finally {
      setMovingId(null);
    }
  }

  function handleDragStart(e: React.DragEvent, invId: string) {
    setDraggedId(invId);
    e.dataTransfer.effectAllowed = 'move';
    e.dataTransfer.setData('text/plain', invId);
  }

  function handleDrop(e: React.DragEvent, stageId: InvestigationWorkflowStage) {
    e.preventDefault();
    const id = e.dataTransfer.getData('text/plain') || draggedId;
    setDraggedId(null);
    setDragOverStage(null);
    if (!id) return;
    const inv = investigations.find((x) => x.id === id);
    if (inv) {
      moveInvestigationToStage(inv, stageId);
    }
  }

  return (
    <section
      aria-label="Investigation Progress Kanban Board"
      className="bg-white border border-slate-200 rounded-lg overflow-hidden"
    >
      {/* Board Toolbar */}
      <div className="px-5 py-3.5 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-slate-900">
            Investigation Progress Pipeline ({filtered.length} active case
            {filtered.length === 1 ? '' : 's'})
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Drag and drop investigation cards across stages or use the stage selector to advance case progression. Every transition is recorded in the audit ledger.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter cases, CAS..."
              className="pl-8 pr-3 py-1.5 text-xs border border-slate-300 rounded-md bg-white text-slate-900 w-44"
            />
          </div>

          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md bg-white text-slate-800"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>
        </div>
      </div>

      {notice && (
        <div className="px-5 py-2 bg-cyan-50 border-b border-cyan-200 text-xs text-cyan-950 flex items-center justify-between gap-3">
          <span>{notice}</span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="underline text-[11px] cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* 5-Stage Horizontal Kanban Columns */}
      <div className="p-4 overflow-x-auto bg-slate-50/70">
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-3.5 min-w-[1100px] xl:min-w-0">
          {INVESTIGATION_WORKFLOW_STAGES.map((stage, stageIdx) => {
            const stageCases = byStage[stage.id];
            const stageLoss = stageCases.reduce(
              (acc, c) => acc + Number(c.verified_loss_zar || 0),
              0
            );
            const isDropTarget = dragOverStage === stage.id;
            const nextStage = INVESTIGATION_WORKFLOW_STAGES[stageIdx + 1] || null;

            return (
              <div
                key={stage.id}
                onDragOver={(e) => {
                  e.preventDefault();
                  e.dataTransfer.dropEffect = 'move';
                  if (dragOverStage !== stage.id) setDragOverStage(stage.id);
                }}
                onDragLeave={(e) => {
                  if (!e.currentTarget.contains(e.relatedTarget as Node)) {
                    setDragOverStage(null);
                  }
                }}
                onDrop={(e) => handleDrop(e, stage.id)}
                className={`flex flex-col rounded-lg border transition-colors min-h-[380px] ${
                  isDropTarget
                    ? 'bg-cyan-50/60 border-cyan-500 ring-2 ring-cyan-500/30'
                    : 'bg-slate-100/70 border-slate-200'
                }`}
              >
                {/* Stage Column Header */}
                <div
                  className="h-1 w-full rounded-t-lg"
                  style={{ backgroundColor: stage.accentHex }}
                />
                <div className="p-3 border-b border-slate-200 bg-white/90">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-xs font-semibold text-slate-900 leading-tight">
                      {stage.label}
                    </h3>
                    <span className="font-mono text-[11px] font-bold px-1.5 py-0.5 rounded bg-slate-100 text-slate-800 border border-slate-200 tabular-nums">
                      {stageCases.length}
                    </span>
                  </div>
                  <p className="text-[10px] text-slate-500 mt-1 leading-snug line-clamp-2">
                    {stage.description}
                  </p>
                  {stageLoss > 0 && (
                    <div className="text-[10px] font-mono text-slate-600 mt-1.5 tabular-nums">
                      Verified Loss: <span className="font-semibold text-slate-900">{formatZarCompact(stageLoss)}</span>
                    </div>
                  )}
                </div>

                {/* Cards Stack */}
                <div className="p-2.5 space-y-2.5 flex-1">
                  {stageCases.map((inv) => {
                    const cls =
                      INVESTIGATION_CLASSIFICATIONS[inv.classification] ||
                      INVESTIGATION_CLASSIFICATIONS.OTHER;
                    const isMoving = movingId === inv.id;
                    const progressPct = typeof inv.progress_percent === 'number' ? inv.progress_percent : null;

                    return (
                      <div
                        key={inv.id}
                        draggable
                        onDragStart={(e) => handleDragStart(e, inv.id)}
                        onDragEnd={() => {
                          setDraggedId(null);
                          setDragOverStage(null);
                        }}
                        className={`bg-white border border-slate-200 hover:border-cyan-500 rounded-md p-3 shadow-2xs space-y-2 transition-all cursor-grab active:cursor-grabbing ${
                          draggedId === inv.id ? 'opacity-45' : ''
                        } ${isMoving ? 'opacity-70' : ''}`}
                      >
                        <div className="flex items-center justify-between gap-1.5">
                          <div className="flex items-center gap-1 min-w-0">
                            <GripVertical className="w-3 h-3 text-slate-400 shrink-0" />
                            <button
                              type="button"
                              onClick={() => onSelectInvestigation(inv.id, 'detail')}
                              className="font-mono text-[11px] font-semibold text-blue-700 hover:underline truncate cursor-pointer"
                            >
                              {inv.case_ref}
                            </button>
                          </div>
                          <span
                            className={`text-[10px] uppercase tracking-wide ${severityTextClass(
                              inv.severity
                            )}`}
                          >
                            {inv.severity}
                          </span>
                        </div>

                        <button
                          type="button"
                          onClick={() => onSelectInvestigation(inv.id, 'detail')}
                          className="block text-left text-xs font-semibold text-slate-900 hover:text-blue-700 leading-snug line-clamp-2 cursor-pointer"
                        >
                          {inv.title}
                        </button>

                        <div className="flex flex-wrap items-center gap-1.5 text-[10px] text-slate-600">
                          <span className="inline-flex items-center gap-1 font-medium text-slate-700">
                            <ClassificationIcon
                              classification={inv.classification}
                              className="w-3 h-3 text-slate-500"
                            />
                            {cls.shortLabel}
                          </span>
                          <span className="text-slate-300">·</span>
                          <span className="font-mono tabular-nums">
                            {inv.entity_count ?? 0} IOC / {inv.evidence_count ?? 0} ev
                          </span>
                        </div>

                        {inv.verified_loss_zar > 0 && (
                          <div className="text-[10px] font-mono font-semibold text-red-700 tabular-nums">
                            Verified: {formatZarCompact(inv.verified_loss_zar)}
                          </div>
                        )}

                        {inv.saps_cas_number && (
                          <div className="text-[10px] font-mono text-amber-900 bg-amber-50 border border-amber-200 px-1.5 py-0.5 rounded truncate">
                            SAPS {inv.saps_cas_number}
                          </div>
                        )}

                        {progressPct !== null && (
                          <div className="space-y-0.5">
                            <div className="flex items-center justify-between text-[10px] text-slate-500 font-mono">
                              <span>Milestones</span>
                              <span>{progressPct}%</span>
                            </div>
                            <div className="h-1.5 w-full bg-slate-100 rounded-full overflow-hidden">
                              <div
                                className="h-full rounded-full transition-all"
                                style={{
                                  width: `${Math.min(100, Math.max(0, progressPct))}%`,
                                  backgroundColor: stage.accentHex,
                                }}
                              />
                            </div>
                          </div>
                        )}

                        {/* Stage Transition + Quick Open Footer */}
                        <div className="pt-2 border-t border-slate-100 flex items-center justify-between gap-1.5">
                          <select
                            aria-label={`Change stage for ${inv.case_ref}`}
                            value={stage.id}
                            disabled={isMoving}
                            onChange={(e) =>
                              moveInvestigationToStage(
                                inv,
                                e.target.value as InvestigationWorkflowStage
                              )
                            }
                            className="flex-1 min-w-0 text-[10px] px-1.5 py-1 border border-slate-200 rounded bg-slate-50 text-slate-700 cursor-pointer"
                          >
                            {INVESTIGATION_WORKFLOW_STAGES.map((st) => (
                              <option key={st.id} value={st.id}>
                                {st.shortLabel}
                              </option>
                            ))}
                          </select>

                          {nextStage && (
                            <button
                              type="button"
                              disabled={isMoving}
                              onClick={() => moveInvestigationToStage(inv, nextStage.id)}
                              title={`Advance to ${nextStage.label}`}
                              className="p-1 rounded border border-slate-200 text-slate-600 hover:bg-slate-100 hover:text-slate-900 cursor-pointer shrink-0"
                            >
                              <ArrowRight className="w-3 h-3" />
                            </button>
                          )}

                          <button
                            type="button"
                            onClick={() => onSelectInvestigation(inv.id, 'map')}
                            title="Open Visual Map"
                            className="p-1 rounded border border-slate-200 text-slate-600 hover:bg-slate-100 hover:text-slate-900 cursor-pointer shrink-0"
                          >
                            <GitBranch className="w-3 h-3" />
                          </button>

                          <button
                            type="button"
                            onClick={() => onSelectInvestigation(inv.id, 'detail')}
                            title="Open Workspace"
                            className="p-1 rounded bg-[#0B192C] text-white hover:bg-[#152D4A] cursor-pointer shrink-0"
                          >
                            <ArrowUpRight className="w-3 h-3" />
                          </button>
                        </div>
                      </div>
                    );
                  })}

                  {stageCases.length === 0 && (
                    <div className="h-28 border border-dashed border-slate-300 rounded-md flex flex-col items-center justify-center text-center p-3 text-[11px] text-slate-400 gap-1.5">
                      <span>No cases in {stage.shortLabel}</span>
                      {stage.id === 'INITIAL_ASSESSMENT' && onCreateNew && (
                        <button
                          type="button"
                          onClick={onCreateNew}
                          className="inline-flex items-center gap-1 text-[11px] font-medium text-cyan-800 hover:underline cursor-pointer"
                        >
                          <FolderPlus className="w-3 h-3" />
                          New Investigation
                        </button>
                      )}
                    </div>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}

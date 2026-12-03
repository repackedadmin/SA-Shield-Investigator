import {
  ArrowRightCircle,
  BookOpen,
  Check,
  CheckCircle2,
  Circle,
  Clock,
  Edit3,
  History,
  MinusCircle,
  Plus,
  Trash2,
  X,
} from 'lucide-react';
import React, { useState } from 'react';
import { apiFetch } from '../lib/api';
import {
  EvidenceItem,
  InvestigationEntity,
  InvestigationMilestone,
  InvestigationTask,
  InvestigatorUser,
  NotebookEntry,
  NotebookEntryType,
  SeverityLevel,
} from '../types/investigation';
import { severityTextClass } from './SAShieldLogo';

/* ==================== MILESTONES TRACKER ==================== */
export function MilestonesPanel({
  milestones,
  progress,
  onRefresh,
  onNotify,
}: {
  milestones: InvestigationMilestone[];
  progress: { progress_percent: number; completed_milestones: number; applicable_milestones: number };
  onRefresh: () => void;
  onNotify: (msg: string) => void;
}) {
  const [naModalId, setNaModalId] = useState<string | null>(null);
  const [naReason, setNaReason] = useState('');

  async function updateMilestone(id: string, status: 'PENDING' | 'COMPLETED' | 'NOT_APPLICABLE', justification = '') {
    try {
      await apiFetch(`/api/milestones/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status, justification }),
      });
      setNaModalId(null);
      setNaReason('');
      onNotify(`Milestone updated (${status.replace('_', ' ')}).`);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  return (
    <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-xs font-semibold text-slate-900">Investigation Progress Milestones</h3>
          <p className="text-[11px] text-slate-500">
            Progress is calculated from completed applicable milestones. Irrelevant steps may be marked N/A with justification.
          </p>
        </div>
        <div className="text-right font-mono tabular-nums text-xs">
          <span className="font-semibold text-slate-900">{progress.progress_percent}%</span>
          <span className="text-slate-500 ml-1.5">
            ({progress.completed_milestones}/{progress.applicable_milestones} applicable)
          </span>
        </div>
      </div>

      <div className="h-2 bg-slate-100 rounded-full overflow-hidden">
        <div
          className={`h-full transition-all ${
            progress.progress_percent >= 100
              ? 'bg-emerald-600'
              : progress.progress_percent >= 50
              ? 'bg-cyan-600'
              : 'bg-amber-500'
          }`}
          style={{ width: `${progress.progress_percent}%` }}
        />
      </div>

      <div className="divide-y divide-slate-100 border border-slate-200 rounded-md">
        {milestones.map((m) => (
          <div key={m.id} className="px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-start gap-2.5 min-w-0">
              <button
                type="button"
                onClick={() => updateMilestone(m.id, m.status === 'COMPLETED' ? 'PENDING' : 'COMPLETED')}
                className="mt-0.5 cursor-pointer shrink-0"
                title={m.status === 'COMPLETED' ? 'Mark pending' : 'Mark completed'}
              >
                {m.status === 'COMPLETED' ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                ) : m.status === 'NOT_APPLICABLE' ? (
                  <MinusCircle className="w-4 h-4 text-slate-400" />
                ) : (
                  <Circle className="w-4 h-4 text-slate-300 hover:text-cyan-600" />
                )}
              </button>
              <div className="min-w-0">
                <div
                  className={`font-medium ${
                    m.status === 'COMPLETED'
                      ? 'text-slate-900'
                      : m.status === 'NOT_APPLICABLE'
                      ? 'text-slate-400 line-through'
                      : 'text-slate-700'
                  }`}
                >
                  <span className="font-mono text-slate-400 mr-1.5">{String(m.step_order).padStart(2, '0')}.</span>
                  {m.title}
                </div>
                {m.status === 'NOT_APPLICABLE' && m.justification && (
                  <div className="text-[11px] text-slate-500 mt-0.5">N/A Justification: {m.justification}</div>
                )}
                {m.status === 'COMPLETED' && m.completed_at && (
                  <div className="text-[11px] font-mono text-emerald-700 mt-0.5">
                    Completed {m.completed_at.slice(0, 10)} {m.completed_by_name ? `by ${m.completed_by_name}` : ''}
                  </div>
                )}
              </div>
            </div>

            <div className="flex items-center gap-1.5 shrink-0">
              {m.status !== 'NOT_APPLICABLE' ? (
                <button
                  type="button"
                  onClick={() => {
                    setNaModalId(m.id);
                    setNaReason(m.justification || '');
                  }}
                  className="text-[11px] text-slate-500 hover:text-slate-800 px-2 py-0.5 border border-slate-200 rounded cursor-pointer"
                >
                  Mark N/A
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => updateMilestone(m.id, 'PENDING', '')}
                  className="text-[11px] text-cyan-800 hover:underline px-2 py-0.5 cursor-pointer"
                >
                  Re-enable
                </button>
              )}
            </div>
          </div>
        ))}
      </div>

      {naModalId && (
        <div className="p-3 bg-amber-50 border border-amber-200 rounded-md space-y-2 text-xs">
          <div className="font-semibold text-amber-950">Justification for Marking Milestone Not Applicable</div>
          <input
            value={naReason}
            onChange={(e) => setNaReason(e.target.value)}
            placeholder="e.g. No external law enforcement referral required for internal test..."
            className="w-full px-2.5 py-1.5 bg-white border border-amber-300 rounded"
          />
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setNaModalId(null)} className="px-2.5 py-1 border border-slate-300 bg-white rounded cursor-pointer">
              Cancel
            </button>
            <button
              type="button"
              disabled={!naReason.trim()}
              onClick={() => updateMilestone(naModalId, 'NOT_APPLICABLE', naReason.trim())}
              className="px-3 py-1 bg-[#0B192C] text-white rounded disabled:opacity-40 cursor-pointer"
            >
              Confirm N/A
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

/* ==================== INVESTIGATOR NOTEBOOK TAB ==================== */
const NOTEBOOK_TYPE_LABELS: Record<NotebookEntryType, { label: string; tone: string }> = {
  NOTE: { label: 'Investigator Note', tone: 'text-slate-700' },
  OBSERVATION: { label: 'Verified Observation', tone: 'text-emerald-700 font-semibold' },
  TECHNICAL: { label: 'Technical Observation', tone: 'text-cyan-800 font-semibold' },
  HYPOTHESIS: { label: 'Working Hypothesis (Unconfirmed)', tone: 'text-amber-700 font-semibold' },
  QUESTION: { label: 'Outstanding Question', tone: 'text-red-700 font-semibold' },
};

export function InvestigatorNotebookTab({
  investigationId,
  entries,
  evidence,
  entities,
  onRefresh,
  onNotify,
}: {
  investigationId: string;
  entries: NotebookEntry[];
  evidence: EvidenceItem[];
  entities: InvestigationEntity[];
  onRefresh: () => void;
  onNotify: (msg: string) => void;
}) {
  const [filterType, setFilterType] = useState<string>('ALL');
  const [entryType, setEntryType] = useState<NotebookEntryType>('OBSERVATION');
  const [title, setTitle] = useState('');
  const [content, setContent] = useState('');
  const [selectedEvIds, setSelectedEvIds] = useState<string[]>([]);
  const [selectedIndIds, setSelectedIndIds] = useState<string[]>([]);
  const [attachmentName, setAttachmentName] = useState('');

  const [editingId, setEditingId] = useState<string | null>(null);
  const [editTitle, setEditTitle] = useState('');
  const [editContent, setEditContent] = useState('');
  const [expandedRevId, setExpandedRevId] = useState<string | null>(null);

  const visibleEntries = entries.filter((e) => filterType === 'ALL' || e.entry_type === filterType);

  async function handleCreateEntry(e: React.FormEvent) {
    e.preventDefault();
    if (!title.trim() || !content.trim()) return;
    try {
      await apiFetch(`/api/investigations/${investigationId}/notebook`, {
        method: 'POST',
        body: JSON.stringify({
          entry_type: entryType,
          title: title.trim(),
          content: content.trim(),
          evidence_ids: selectedEvIds,
          indicator_ids: selectedIndIds,
          attachment_name: attachmentName.trim() || null,
        }),
      });
      setTitle('');
      setContent('');
      setSelectedEvIds([]);
      setSelectedIndIds([]);
      setAttachmentName('');
      onNotify(`Added ${NOTEBOOK_TYPE_LABELS[entryType].label} to investigator notebook.`);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  async function handleSaveRevision(entryId: string) {
    try {
      await apiFetch(`/api/notebook/${entryId}`, {
        method: 'PATCH',
        body: JSON.stringify({ title: editTitle.trim(), content: editContent.trim() }),
      });
      setEditingId(null);
      onNotify('Saved notebook revision; previous text preserved in revision history.');
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  async function handleConvertToFinding(entry: NotebookEntry) {
    try {
      const res = await apiFetch<{ finding_ref: string }>(`/api/notebook/${entry.id}/convert-to-finding`, {
        method: 'POST',
        body: JSON.stringify({
          classification:
            entry.entry_type === 'TECHNICAL'
              ? 'TECHNICAL_ASSESSMENT'
              : entry.entry_type === 'HYPOTHESIS'
              ? 'ALLEGATION'
              : 'VERIFIED_OBSERVATION',
          confidence_level: entry.entry_type === 'HYPOTHESIS' ? 'MEDIUM' : 'HIGH',
        }),
      });
      onNotify(`Converted notebook entry into formal investigation finding ${res.finding_ref}.`);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  async function handleDeleteEntry(id: string) {
    try {
      await apiFetch(`/api/notebook/${id}`, { method: 'DELETE' });
      onNotify('Deleted notebook entry.');
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  return (
    <div className="space-y-5">
      {/* New Notebook Entry Form */}
      <form onSubmit={handleCreateEntry} className="bg-white border border-slate-200 rounded-lg p-4 space-y-3 text-xs">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <BookOpen className="w-4 h-4 text-cyan-700" />
            <h3 className="text-sm font-semibold text-slate-900">New Investigative Journal Entry</h3>
          </div>
          <span className="text-[11px] text-slate-500">
            Hypotheses are clearly separated from formal findings until verified and converted.
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label className="block font-semibold text-slate-700 mb-1">Entry Classification</label>
            <select
              value={entryType}
              onChange={(e) => setEntryType(e.target.value as NotebookEntryType)}
              className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white"
            >
              <option value="OBSERVATION">Verified Observation</option>
              <option value="TECHNICAL">Technical Observation</option>
              <option value="HYPOTHESIS">Working Hypothesis (Unconfirmed)</option>
              <option value="QUESTION">Outstanding Question</option>
              <option value="NOTE">General Investigator Note</option>
            </select>
          </div>
          <div className="md:col-span-2">
            <label className="block font-semibold text-slate-700 mb-1">Entry Title *</label>
            <input
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Concise analytical headline..."
              className="w-full px-3 py-1.5 border border-slate-300 rounded"
            />
          </div>
        </div>

        <div>
          <label className="block font-semibold text-slate-700 mb-1">Detailed Notes / Observations / Reasoning *</label>
          <textarea
            required
            rows={3}
            value={content}
            onChange={(e) => setContent(e.target.value)}
            placeholder="Record timestamped investigative notes, analytical hypotheses, technical observations, or unanswered questions..."
            className="w-full px-3 py-2 border border-slate-300 rounded"
          />
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label className="block font-semibold text-slate-700 mb-1">Link Evidence References ({selectedEvIds.length})</label>
            <div className="border border-slate-200 rounded p-2 max-h-24 overflow-y-auto space-y-1 bg-slate-50">
              {evidence.map((ev) => (
                <label key={ev.id} className="flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={selectedEvIds.includes(ev.id)}
                    onChange={(e) =>
                      setSelectedEvIds((prev) => (e.target.checked ? [...prev, ev.id] : prev.filter((x) => x !== ev.id)))
                    }
                  />
                  <span className="truncate font-mono text-[11px]">{ev.evidence_ref}</span>
                </label>
              ))}
              {evidence.length === 0 && <span className="text-slate-400">No evidence items yet.</span>}
            </div>
          </div>

          <div>
            <label className="block font-semibold text-slate-700 mb-1">Link Indicators ({selectedIndIds.length})</label>
            <div className="border border-slate-200 rounded p-2 max-h-24 overflow-y-auto space-y-1 bg-slate-50">
              {entities.slice(0, 12).map((ent) => (
                <label key={ent.id} className="flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={selectedIndIds.includes(ent.id)}
                    onChange={(e) =>
                      setSelectedIndIds((prev) => (e.target.checked ? [...prev, ent.id] : prev.filter((x) => x !== ent.id)))
                    }
                  />
                  <span className="truncate text-[11px]">{ent.label}</span>
                </label>
              ))}
            </div>
          </div>

          <div className="flex flex-col justify-between">
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Attachment Ref (Optional)</label>
              <input
                value={attachmentName}
                onChange={(e) => setAttachmentName(e.target.value)}
                placeholder="e.g. header_trace.txt"
                className="w-full px-2.5 py-1.5 border border-slate-300 rounded font-mono"
              />
            </div>
            <button
              type="submit"
              className="mt-2 inline-flex items-center justify-center gap-1.5 px-4 py-2 font-medium text-white bg-[#0B192C] hover:bg-[#152D4A] rounded-md cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              Save Journal Entry
            </button>
          </div>
        </div>
      </form>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg text-xs">
          {[
            { id: 'ALL', label: `All (${entries.length})` },
            { id: 'OBSERVATION', label: 'Observations' },
            { id: 'TECHNICAL', label: 'Technical' },
            { id: 'HYPOTHESIS', label: 'Hypotheses' },
            { id: 'QUESTION', label: 'Questions' },
            { id: 'NOTE', label: 'Notes' },
          ].map((tab) => (
            <button
              key={tab.id}
              onClick={() => setFilterType(tab.id)}
              className={`px-2.5 py-1 rounded-md font-medium whitespace-nowrap cursor-pointer ${
                filterType === tab.id ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Journal Entries List */}
      <div className="space-y-3">
        {visibleEntries.length === 0 ? (
          <div className="bg-white border border-slate-200 rounded-lg p-8 text-center text-xs text-slate-500">
            No notebook entries match the current filter. Record an observation, hypothesis, or technical note above.
          </div>
        ) : (
          visibleEntries.map((entry) => {
            const typeMeta = NOTEBOOK_TYPE_LABELS[entry.entry_type] || NOTEBOOK_TYPE_LABELS.NOTE;
            const isEditing = editingId === entry.id;
            const showRevs = expandedRevId === entry.id;
            return (
              <article key={entry.id} className="bg-white border border-slate-200 rounded-lg p-4 space-y-2.5 text-xs">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2 text-[11px]">
                      <span className={typeMeta.tone}>{typeMeta.label}</span>
                      <span className="text-slate-300">·</span>
                      <span className="text-slate-600">{entry.created_by_name || entry.created_by}</span>
                      <span className="text-slate-300">·</span>
                      <span className="font-mono text-slate-500 tabular-nums">
                        {entry.updated_at.slice(0, 16).replace('T', ' ')}
                      </span>
                      {entry.converted_finding_id && (
                        <>
                          <span className="text-slate-300">·</span>
                          <span className="text-emerald-700 font-semibold">Converted to Formal Finding</span>
                        </>
                      )}
                    </div>
                    {!isEditing && <h4 className="text-sm font-semibold text-slate-900">{entry.title}</h4>}
                  </div>

                  <div className="flex items-center gap-1.5 shrink-0">
                    {!entry.converted_finding_id && (
                      <button
                        type="button"
                        onClick={() => handleConvertToFinding(entry)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-emerald-800 bg-emerald-50 border border-emerald-200 hover:bg-emerald-100 rounded cursor-pointer"
                      >
                        <ArrowRightCircle className="w-3.5 h-3.5" />
                        Convert to Finding
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => {
                        setEditingId(entry.id);
                        setEditTitle(entry.title);
                        setEditContent(entry.content);
                      }}
                      className="p-1 text-slate-500 hover:text-slate-900 rounded cursor-pointer"
                      title="Edit entry (preserves revision history)"
                    >
                      <Edit3 className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDeleteEntry(entry.id)}
                      className="p-1 text-slate-400 hover:text-red-600 rounded cursor-pointer"
                      title="Delete entry"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>

                {isEditing ? (
                  <div className="space-y-2 pt-1">
                    <input
                      value={editTitle}
                      onChange={(e) => setEditTitle(e.target.value)}
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded font-semibold"
                    />
                    <textarea
                      rows={3}
                      value={editContent}
                      onChange={(e) => setEditContent(e.target.value)}
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                    />
                    <div className="flex justify-end gap-2">
                      <button type="button" onClick={() => setEditingId(null)} className="px-2.5 py-1 border border-slate-300 rounded cursor-pointer">
                        Cancel
                      </button>
                      <button type="button" onClick={() => handleSaveRevision(entry.id)} className="px-3 py-1 bg-[#0B192C] text-white rounded cursor-pointer">
                        Save Revision
                      </button>
                    </div>
                  </div>
                ) : (
                  <p className="text-slate-700 leading-relaxed whitespace-pre-wrap">{entry.content}</p>
                )}

                <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-100 text-[11px] text-slate-500">
                  <div className="flex flex-wrap items-center gap-3 font-mono">
                    {entry.evidence_ids.length > 0 && (
                      <span>
                        Evidence:{' '}
                        {entry.evidence_ids
                          .map((id) => evidence.find((e) => e.id === id)?.evidence_ref || id)
                          .join(', ')}
                      </span>
                    )}
                    {entry.indicator_ids.length > 0 && (
                      <span>
                        Indicators:{' '}
                        {entry.indicator_ids
                          .map((id) => entities.find((e) => e.id === id)?.label || id)
                          .join(', ')}
                      </span>
                    )}
                    {entry.attachment_name && <span>Attachment: {entry.attachment_name}</span>}
                  </div>

                  {entry.revisions && entry.revisions.length > 0 && (
                    <button
                      type="button"
                      onClick={() => setExpandedRevId(showRevs ? null : entry.id)}
                      className="inline-flex items-center gap-1 text-cyan-800 hover:underline cursor-pointer"
                    >
                      <History className="w-3 h-3" />
                      {showRevs ? 'Hide' : 'View'} Revision History ({entry.revisions.length})
                    </button>
                  )}
                </div>

                {showRevs && entry.revisions && entry.revisions.length > 0 && (
                  <div className="p-3 bg-slate-50 border border-slate-200 rounded space-y-2">
                    <div className="font-semibold text-slate-700 text-[11px]">Prior Revisions</div>
                    {entry.revisions.map((rev) => (
                      <div key={rev.id} className="border-t border-slate-200 pt-2 first:border-0 first:pt-0">
                        <div className="font-mono text-[10px] text-slate-500">
                          Rev #{rev.revision_number} · {rev.edited_at.slice(0, 16).replace('T', ' ')} · {rev.edited_by_name || rev.edited_by}
                        </div>
                        <div className="font-semibold text-slate-800">{rev.title}</div>
                        <div className="text-slate-600 mt-0.5">{rev.content}</div>
                      </div>
                    ))}
                  </div>
                )}
              </article>
            );
          })
        )}
      </div>
    </div>
  );
}

/* ==================== INVESTIGATION TASKS TAB ==================== */
export function InvestigationTasksTab({
  investigationId,
  tasks,
  users,
  onRefresh,
  onNotify,
}: {
  investigationId: string;
  tasks: InvestigationTask[];
  users: InvestigatorUser[];
  onRefresh: () => void;
  onNotify: (msg: string) => void;
}) {
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [priority, setPriority] = useState<SeverityLevel>('HIGH');
  const [assignedTo, setAssignedTo] = useState(users[0]?.id || 'usr-lead');
  const [dueDate, setDueDate] = useState('');

  async function handleAddTask(e: React.FormEvent) {
    e.preventDefault();
    if (!title.trim()) return;
    try {
      await apiFetch(`/api/investigations/${investigationId}/tasks`, {
        method: 'POST',
        body: JSON.stringify({
          title: title.trim(),
          description: description.trim(),
          priority,
          assigned_to: assignedTo,
          due_date: dueDate || null,
        }),
      });
      setTitle('');
      setDescription('');
      setDueDate('');
      onNotify('Investigation task added.');
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  async function handleStatusChange(taskId: string, status: InvestigationTask['status']) {
    try {
      await apiFetch(`/api/tasks/${taskId}`, {
        method: 'PATCH',
        body: JSON.stringify({ status }),
      });
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  async function handleDeleteTask(taskId: string) {
    try {
      await apiFetch(`/api/tasks/${taskId}`, { method: 'DELETE' });
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  const completedCount = tasks.filter((t) => t.status === 'COMPLETED').length;

  return (
    <div className="space-y-4 text-xs">
      <form onSubmit={handleAddTask} className="bg-white border border-slate-200 rounded-lg p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-900">Add Investigation Task</h3>
          <span className="font-mono text-slate-500 tabular-nums">
            {completedCount}/{tasks.length} completed
          </span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <input
            required
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Task title (e.g. Escalate abuse ticket, verify subpoena return)..."
            className="px-3 py-1.5 border border-slate-300 rounded"
          />
          <input
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Action details or acceptance requirement..."
            className="px-3 py-1.5 border border-slate-300 rounded"
          />
        </div>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          <select value={priority} onChange={(e) => setPriority(e.target.value as SeverityLevel)} className="px-2.5 py-1.5 border border-slate-300 rounded bg-white">
            <option value="CRITICAL">Critical Priority</option>
            <option value="HIGH">High Priority</option>
            <option value="MEDIUM">Medium Priority</option>
            <option value="LOW">Low Priority</option>
          </select>
          <select value={assignedTo} onChange={(e) => setAssignedTo(e.target.value)} className="px-2.5 py-1.5 border border-slate-300 rounded bg-white">
            {users.map((u) => (
              <option key={u.id} value={u.id}>{u.full_name}</option>
            ))}
          </select>
          <input type="date" value={dueDate} onChange={(e) => setDueDate(e.target.value)} className="px-2.5 py-1.5 border border-slate-300 rounded font-mono" />
          <button type="submit" className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 font-medium text-white bg-[#0B192C] hover:bg-[#152D4A] rounded-md cursor-pointer">
            <Plus className="w-3.5 h-3.5" />
            Add Task
          </button>
        </div>
      </form>

      <div className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-200">
        {tasks.length === 0 ? (
          <div className="p-8 text-center text-slate-500">No tasks assigned to this investigation yet.</div>
        ) : (
          tasks.map((t) => (
            <div key={t.id} className="p-3.5 flex flex-wrap items-center justify-between gap-3 hover:bg-slate-50">
              <div className="flex items-start gap-2.5 min-w-0 flex-1">
                <button
                  type="button"
                  onClick={() => handleStatusChange(t.id, t.status === 'COMPLETED' ? 'TODO' : 'COMPLETED')}
                  className="mt-0.5 cursor-pointer shrink-0"
                >
                  {t.status === 'COMPLETED' ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                  ) : (
                    <Circle className="w-4 h-4 text-slate-300 hover:text-cyan-600" />
                  )}
                </button>
                <div className="min-w-0">
                  <div className={`font-semibold ${t.status === 'COMPLETED' ? 'text-slate-400 line-through' : 'text-slate-900'}`}>
                    {t.title}
                  </div>
                  {t.description && <p className="text-slate-600 mt-0.5">{t.description}</p>}
                  <div className="text-[11px] text-slate-500 mt-1 flex flex-wrap items-center gap-2 font-mono">
                    <span className={severityTextClass(t.priority)}>{t.priority}</span>
                    <span>·</span>
                    <span className="font-sans">Assignee: {t.assigned_to_name || t.assigned_to}</span>
                    {t.due_date && (
                      <>
                        <span>·</span>
                        <span className="inline-flex items-center gap-1">
                          <Clock className="w-3 h-3" /> Due {t.due_date}
                        </span>
                      </>
                    )}
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <select
                  value={t.status}
                  onChange={(e) => handleStatusChange(t.id, e.target.value as InvestigationTask['status'])}
                  className="px-2 py-1 border border-slate-300 rounded bg-white text-xs"
                >
                  <option value="TODO">To Do</option>
                  <option value="IN_PROGRESS">In Progress</option>
                  <option value="BLOCKED">Blocked</option>
                  <option value="COMPLETED">Completed</option>
                </select>
                <button type="button" onClick={() => handleDeleteTask(t.id)} className="p-1 text-slate-400 hover:text-red-600 cursor-pointer">
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

import {
  ArrowUpRight,
  BookOpen,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Circle,
  Download,
  Edit3,
  FileArchive,
  GitBranch,
  Link2,
  ListChecks,
  Pin,
  PinOff,
  Plus,
  Search,
  Star,
  StickyNote,
  Trash2,
  X,
} from 'lucide-react';
import React, { useMemo, useState } from 'react';
import { apiDownload, apiFetch } from '../lib/api';
import {
  BookmarkTargetType,
  ENTITY_TYPE_CATALOG,
  EvidenceItem,
  InvestigationBookmark,
  InvestigationEntity,
  InvestigationQuickNote,
  InvestigationTask,
  QuickNoteCategory,
  SeverityLevel,
} from '../types/investigation';
import { EntityIcon } from './EntityIcon';
import { HighlightText } from './HighlightText';
import { SensitiveValue } from './SensitiveValue';

function formatShortTime(iso?: string | null) {
  if (!iso) return '—';
  return iso.slice(0, 16).replace('T', ' ') + ' UTC';
}

const QUICK_NOTE_CATEGORIES: { code: QuickNoteCategory; label: string; colorClass: string }[] = [
  { code: 'OBSERVATION', label: 'Observation', colorClass: 'text-cyan-900 bg-cyan-50 border-cyan-200' },
  { code: 'HYPOTHESIS', label: 'Hypothesis', colorClass: 'text-amber-900 bg-amber-50 border-amber-200' },
  { code: 'LEAD', label: 'Lead', colorClass: 'text-emerald-900 bg-emerald-50 border-emerald-200' },
  { code: 'FOLLOW_UP', label: 'Follow-Up', colorClass: 'text-rose-900 bg-rose-50 border-rose-200' },
];

function categoryStyle(cat: QuickNoteCategory) {
  return QUICK_NOTE_CATEGORIES.find((c) => c.code === cat) || QUICK_NOTE_CATEGORIES[0];
}

/* ============================================================================
 * 1. BOOKMARKS TAB VIEW (Left-hand navigation persistent "Bookmarks" tab)
 * ============================================================================ */

interface BookmarksTabProps {
  bookmarks: InvestigationBookmark[];
  entities: InvestigationEntity[];
  evidence: EvidenceItem[];
  onToggleBookmark: (targetType: BookmarkTargetType, targetId: string) => Promise<void>;
  onUpdateBookmarkNote: (bookmarkId: string, note: string) => Promise<void>;
  onInspectEntity: (entity: InvestigationEntity) => void;
  onInspectEvidence: (ev: EvidenceItem) => void;
  onOpenMapping: () => void;
  onOpenEvidenceVault: () => void;
}

export function BookmarksTabView({
  bookmarks,
  entities,
  evidence,
  onToggleBookmark,
  onUpdateBookmarkNote,
  onInspectEntity,
  onInspectEvidence,
  onOpenMapping,
  onOpenEvidenceVault,
}: BookmarksTabProps) {
  const [filterType, setFilterType] = useState<'ALL' | 'entity' | 'evidence'>('ALL');
  const [query, setQuery] = useState('');
  const [editingId, setEditingId] = useState<string | null>(null);
  const [noteDraft, setNoteDraft] = useState('');
  const [savingNote, setSavingNote] = useState(false);

  const entityMap = useMemo(() => new Map(entities.map((e) => [e.id, e])), [entities]);
  const evidenceMap = useMemo(() => new Map(evidence.map((ev) => [ev.id, ev])), [evidence]);

  const enrichedBookmarks = useMemo(() => {
    return bookmarks
      .map((bm) => {
        if (bm.target_type === 'entity') {
          const ent = entityMap.get(bm.target_id);
          if (!ent) return null;
          return { bm, kind: 'entity' as const, entity: ent };
        }
        const ev = evidenceMap.get(bm.target_id);
        if (!ev) return null;
        return { bm, kind: 'evidence' as const, ev };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);
  }, [bookmarks, entityMap, evidenceMap]);

  const entityCount = enrichedBookmarks.filter((x) => x.kind === 'entity').length;
  const evidenceCount = enrichedBookmarks.filter((x) => x.kind === 'evidence').length;

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return enrichedBookmarks.filter((item) => {
      if (filterType !== 'ALL' && item.kind !== filterType) return false;
      if (!q) return true;
      if (item.bm.note.toLowerCase().includes(q)) return true;
      if (item.kind === 'entity') {
        return (
          item.entity.label.toLowerCase().includes(q) ||
          item.entity.value.toLowerCase().includes(q) ||
          item.entity.entity_type.toLowerCase().includes(q)
        );
      }
      return (
        item.ev.title.toLowerCase().includes(q) ||
        item.ev.evidence_ref.toLowerCase().includes(q) ||
        item.ev.file_name.toLowerCase().includes(q) ||
        (item.ev.folder_name || '').toLowerCase().includes(q)
      );
    });
  }, [enrichedBookmarks, filterType, query]);

  async function handleSaveNote(bookmarkId: string) {
    setSavingNote(true);
    try {
      await onUpdateBookmarkNote(bookmarkId, noteDraft);
      setEditingId(null);
      setNoteDraft('');
    } finally {
      setSavingNote(false);
    }
  }

  return (
    <div className="space-y-4">
      {/* Header Banner */}
      <div className="bg-[#0B192C] text-white rounded-lg p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <Star className="w-4 h-4 text-amber-400 fill-amber-400" />
            <h2 className="text-sm font-semibold tracking-tight">Entity & Evidence Bookmarks</h2>
          </div>
          <p className="text-xs text-slate-300 mt-1">
            Starred nodes, indicators, and sealed evidence items pinned for rapid investigation access.
          </p>
        </div>
        <div className="flex items-center gap-4 text-xs font-mono tabular-nums">
          <div className="text-right">
            <div className="text-[10px] uppercase tracking-wider text-slate-400">Starred Nodes</div>
            <div className="text-base font-semibold text-cyan-300">{entityCount}</div>
          </div>
          <div className="h-7 w-px bg-slate-700" />
          <div className="text-right">
            <div className="text-[10px] uppercase tracking-wider text-slate-400">Starred Evidence</div>
            <div className="text-base font-semibold text-amber-300">{evidenceCount}</div>
          </div>
        </div>
      </div>

      {/* Filter & Search Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2.5 bg-white border border-slate-200 rounded-lg p-2.5 text-xs">
        <div className="flex items-center gap-1">
          {[
            { id: 'ALL' as const, label: `All (${enrichedBookmarks.length})` },
            { id: 'entity' as const, label: `Nodes & Entities (${entityCount})` },
            { id: 'evidence' as const, label: `Evidence Items (${evidenceCount})` },
          ].map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFilterType(tab.id)}
              className={`px-2.5 py-1.5 rounded font-medium cursor-pointer transition-colors ${
                filterType === tab.id
                  ? 'bg-[#0B192C] text-white'
                  : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
        <div className="relative flex-1 min-w-[200px] max-w-xs">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter bookmarks or annotations..."
            className="w-full pl-8 pr-3 py-1.5 border border-slate-200 rounded text-xs focus:outline-none focus:border-cyan-600"
          />
        </div>
      </div>

      {/* Empty State */}
      {filtered.length === 0 ? (
        <div className="bg-white border border-dashed border-slate-300 rounded-lg p-8 text-center space-y-2">
          <Star className="w-7 h-7 text-slate-300 mx-auto" />
          <div className="text-sm font-semibold text-slate-800">
            {enrichedBookmarks.length === 0
              ? 'No starred entities or evidence items yet'
              : 'No bookmarks match your current filter'}
          </div>
          <p className="text-xs text-slate-500 max-w-md mx-auto">
            {enrichedBookmarks.length === 0
              ? 'Click the star icon on any node in the Investigation Tree, Visual Intelligence Map, Indicators table, Entity Inspector, or Evidence Vault to pin it here for quick access.'
              : 'Try clearing the search term or switching between Nodes and Evidence filters.'}
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
          {filtered.map((item) => {
            const isEditing = editingId === item.bm.id;
            if (item.kind === 'entity') {
              const ent = item.entity;
              const meta = ENTITY_TYPE_CATALOG[ent.entity_type] || ENTITY_TYPE_CATALOG.digital_evidence;
              return (
                <div
                  key={item.bm.id}
                  className="bg-white border border-slate-200 hover:border-cyan-500 rounded-lg p-3.5 text-xs flex flex-col justify-between gap-2.5 transition-colors"
                >
                  <div className="space-y-2">
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-start gap-2.5 min-w-0">
                        <div
                          className="w-8 h-8 rounded-md flex items-center justify-center shrink-0 border border-slate-200"
                          style={{ backgroundColor: meta.bgTint, color: meta.color }}
                        >
                          <EntityIcon type={ent.entity_type} className="w-4 h-4" />
                        </div>
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5 flex-wrap">
                            <span className="text-[10px] font-semibold uppercase tracking-wider text-cyan-800">
                              Node · {meta.label}
                            </span>
                            <span className="text-slate-300">·</span>
                            <span className="text-[10px] font-mono text-slate-500">{ent.verification_status}</span>
                          </div>
                          <button
                            type="button"
                            onClick={() => onInspectEntity(ent)}
                            className="text-left font-semibold text-sm text-slate-900 hover:text-cyan-800 truncate block max-w-full cursor-pointer"
                          >
                            {ent.label}
                          </button>
                          <div className="font-mono text-[11px] text-slate-600 break-all mt-0.5">
                            <SensitiveValue value={ent.value} itemKey={`bm-ent-${ent.id}`} entityType={ent.entity_type} />
                          </div>
                        </div>
                      </div>

                      <button
                        type="button"
                        onClick={() => onToggleBookmark('entity', ent.id)}
                        title="Remove bookmark"
                        className="p-1.5 rounded text-amber-500 hover:bg-amber-50 shrink-0 cursor-pointer"
                      >
                        <Star className="w-4 h-4 fill-amber-400" />
                      </button>
                    </div>

                    {/* Bookmark annotation */}
                    {isEditing ? (
                      <div className="flex items-center gap-1.5">
                        <input
                          value={noteDraft}
                          onChange={(e) => setNoteDraft(e.target.value)}
                          placeholder="Add short bookmark reminder..."
                          maxLength={300}
                          autoFocus
                          className="flex-1 px-2 py-1 border border-cyan-500 rounded text-[11px]"
                        />
                        <button
                          type="button"
                          disabled={savingNote}
                          onClick={() => handleSaveNote(item.bm.id)}
                          className="px-2 py-1 bg-[#0B192C] text-white rounded text-[11px] hover:bg-[#152D4A] cursor-pointer"
                        >
                          Save
                        </button>
                        <button
                          type="button"
                          onClick={() => setEditingId(null)}
                          className="p-1 text-slate-400 hover:text-slate-700 cursor-pointer"
                        >
                          <X className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    ) : item.bm.note ? (
                      <div className="px-2.5 py-1.5 bg-amber-50/70 border border-amber-200/80 rounded text-[11px] text-amber-950 flex items-start justify-between gap-2">
                        <span>{item.bm.note}</span>
                        <button
                          type="button"
                          onClick={() => {
                            setEditingId(item.bm.id);
                            setNoteDraft(item.bm.note);
                          }}
                          className="text-amber-700 hover:text-amber-950 shrink-0 cursor-pointer"
                          title="Edit bookmark note"
                        >
                          <Edit3 className="w-3 h-3" />
                        </button>
                      </div>
                    ) : null}
                  </div>

                  <div className="flex items-center justify-between gap-2 pt-2 border-t border-slate-100 text-[11px]">
                    <span className="text-slate-400 font-mono text-[10px]">
                      Starred {formatShortTime(item.bm.created_at)}
                    </span>
                    <div className="flex items-center gap-1.5">
                      {!isEditing && !item.bm.note && (
                        <button
                          type="button"
                          onClick={() => {
                            setEditingId(item.bm.id);
                            setNoteDraft('');
                          }}
                          className="px-2 py-1 rounded border border-slate-200 text-slate-600 hover:bg-slate-50 cursor-pointer"
                        >
                          Add Note
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => {
                          onInspectEntity(ent);
                          onOpenMapping();
                        }}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 text-slate-700 hover:bg-slate-50 cursor-pointer"
                      >
                        <GitBranch className="w-3 h-3 text-cyan-700" />
                        Map
                      </button>
                      <button
                        type="button"
                        onClick={() => onInspectEntity(ent)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#0B192C] text-white hover:bg-[#152D4A] font-medium cursor-pointer"
                      >
                        Inspect
                        <ArrowUpRight className="w-3 h-3 text-cyan-400" />
                      </button>
                    </div>
                  </div>
                </div>
              );
            }

            // Evidence Bookmark Card
            const ev = item.ev;
            return (
              <div
                key={item.bm.id}
                className="bg-white border border-slate-200 hover:border-cyan-500 rounded-lg p-3.5 text-xs flex flex-col justify-between gap-2.5 transition-colors"
              >
                <div className="space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-start gap-2.5 min-w-0">
                      <div className="w-8 h-8 rounded-md flex items-center justify-center shrink-0 border border-slate-200 bg-slate-50 text-cyan-800">
                        <FileArchive className="w-4 h-4" />
                      </div>
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <span className="text-[10px] font-semibold uppercase tracking-wider text-amber-800">
                            Evidence · {ev.evidence_ref}
                          </span>
                          <span className="text-slate-300">·</span>
                          <span className="text-[10px] text-slate-500">{ev.folder_name || 'General'}</span>
                        </div>
                        <button
                          type="button"
                          onClick={() => onInspectEvidence(ev)}
                          className="text-left font-semibold text-sm text-slate-900 hover:text-cyan-800 truncate block max-w-full cursor-pointer"
                        >
                          {ev.title}
                        </button>
                        <div className="font-mono text-[10px] text-slate-500 truncate mt-0.5">
                          {ev.file_name} · SHA-256: {ev.sha256_hash.slice(0, 16)}…
                        </div>
                      </div>
                    </div>

                    <button
                      type="button"
                      onClick={() => onToggleBookmark('evidence', ev.id)}
                      title="Remove bookmark"
                      className="p-1.5 rounded text-amber-500 hover:bg-amber-50 shrink-0 cursor-pointer"
                    >
                      <Star className="w-4 h-4 fill-amber-400" />
                    </button>
                  </div>

                  {isEditing ? (
                    <div className="flex items-center gap-1.5">
                      <input
                        value={noteDraft}
                        onChange={(e) => setNoteDraft(e.target.value)}
                        placeholder="Add short bookmark reminder..."
                        maxLength={300}
                        autoFocus
                        className="flex-1 px-2 py-1 border border-cyan-500 rounded text-[11px]"
                      />
                      <button
                        type="button"
                        disabled={savingNote}
                        onClick={() => handleSaveNote(item.bm.id)}
                        className="px-2 py-1 bg-[#0B192C] text-white rounded text-[11px] hover:bg-[#152D4A] cursor-pointer"
                      >
                        Save
                      </button>
                      <button
                        type="button"
                        onClick={() => setEditingId(null)}
                        className="p-1 text-slate-400 hover:text-slate-700 cursor-pointer"
                      >
                        <X className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  ) : item.bm.note ? (
                    <div className="px-2.5 py-1.5 bg-amber-50/70 border border-amber-200/80 rounded text-[11px] text-amber-950 flex items-start justify-between gap-2">
                      <span>{item.bm.note}</span>
                      <button
                        type="button"
                        onClick={() => {
                          setEditingId(item.bm.id);
                          setNoteDraft(item.bm.note);
                        }}
                        className="text-amber-700 hover:text-amber-950 shrink-0 cursor-pointer"
                        title="Edit bookmark note"
                      >
                        <Edit3 className="w-3 h-3" />
                      </button>
                    </div>
                  ) : null}
                </div>

                <div className="flex items-center justify-between gap-2 pt-2 border-t border-slate-100 text-[11px]">
                  <span className="text-slate-400 font-mono text-[10px]">
                    Starred {formatShortTime(item.bm.created_at)}
                  </span>
                  <div className="flex items-center gap-1.5">
                    {!isEditing && !item.bm.note && (
                      <button
                        type="button"
                        onClick={() => {
                          setEditingId(item.bm.id);
                          setNoteDraft('');
                        }}
                        className="px-2 py-1 rounded border border-slate-200 text-slate-600 hover:bg-slate-50 cursor-pointer"
                      >
                        Add Note
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => apiDownload(`/api/evidence/${ev.id}/download`, ev.file_name)}
                      className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 text-slate-700 hover:bg-slate-50 cursor-pointer"
                      title="Download evidence file"
                    >
                      <Download className="w-3 h-3" />
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        onInspectEvidence(ev);
                        onOpenEvidenceVault();
                      }}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#0B192C] text-white hover:bg-[#152D4A] font-medium cursor-pointer"
                    >
                      Inspect
                      <ArrowUpRight className="w-3 h-3 text-cyan-400" />
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

/* ============================================================================
 * 2. QUICK NOTES SECTION (Docked inside Investigation Workspace Right Panel)
 * ============================================================================ */

interface QuickNotesPanelProps {
  investigationId: string;
  quickNotes: InvestigationQuickNote[];
  entities: InvestigationEntity[];
  evidence: EvidenceItem[];
  selectedEntity?: InvestigationEntity | null;
  selectedEvidence?: EvidenceItem | null;
  highlightTerm?: string | null;
  onRefresh: () => void;
  onNotify: (msg: string) => void;
  onOpenFullNotebook: () => void;
  onInspectEntity: (entity: InvestigationEntity) => void;
  onInspectEvidence: (ev: EvidenceItem) => void;
}

export function QuickNotesRightPanelSection({
  investigationId,
  quickNotes,
  entities,
  evidence,
  selectedEntity,
  selectedEvidence,
  highlightTerm,
  onRefresh,
  onNotify,
  onOpenFullNotebook,
  onInspectEntity,
  onInspectEvidence,
}: QuickNotesPanelProps) {
  const [expanded, setExpanded] = useState(true);
  const [category, setCategory] = useState<QuickNoteCategory>('OBSERVATION');
  const [content, setContent] = useState('');
  const [linkCurrentItem, setLinkCurrentItem] = useState(true);
  const [submitting, setSubmitting] = useState(false);

  const [editingNoteId, setEditingNoteId] = useState<string | null>(null);
  const [editDraft, setEditDraft] = useState('');
  const [editCategory, setEditCategory] = useState<QuickNoteCategory>('OBSERVATION');
  const [busyId, setBusyId] = useState<string | null>(null);

  const entityMap = useMemo(() => new Map(entities.map((e) => [e.id, e])), [entities]);
  const evidenceMap = useMemo(() => new Map(evidence.map((ev) => [ev.id, ev])), [evidence]);

  async function handleCreateQuickNote(e?: React.FormEvent) {
    if (e) e.preventDefault();
    if (!content.trim() || submitting) return;
    setSubmitting(true);
    try {
      await apiFetch(`/api/investigations/${investigationId}/quick-notes`, {
        method: 'POST',
        body: JSON.stringify({
          category,
          content: content.trim(),
          linked_entity_id: linkCurrentItem && selectedEntity ? selectedEntity.id : null,
          linked_evidence_id: linkCurrentItem && selectedEvidence ? selectedEvidence.id : null,
        }),
      });
      setContent('');
      onNotify('Quick note saved.');
      onRefresh();
    } catch (err: any) {
      onNotify(err.message || 'Failed to save quick note.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleTogglePin(note: InvestigationQuickNote) {
    setBusyId(note.id);
    try {
      await apiFetch(`/api/quick-notes/${note.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ is_pinned: !note.is_pinned }),
      });
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setBusyId(null);
    }
  }

  async function handleSaveEdit(noteId: string) {
    if (!editDraft.trim()) return;
    setBusyId(noteId);
    try {
      await apiFetch(`/api/quick-notes/${noteId}`, {
        method: 'PATCH',
        body: JSON.stringify({ content: editDraft.trim(), category: editCategory }),
      });
      setEditingNoteId(null);
      setEditDraft('');
      onNotify('Quick note updated.');
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setBusyId(null);
    }
  }

  async function handlePromote(note: InvestigationQuickNote) {
    setBusyId(note.id);
    try {
      await apiFetch(`/api/quick-notes/${note.id}/promote-to-notebook`, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      onNotify('Promoted quick note to formal Investigator Notebook.');
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setBusyId(null);
    }
  }

  async function handleDelete(noteId: string) {
    setBusyId(noteId);
    try {
      await apiFetch(`/api/quick-notes/${noteId}`, { method: 'DELETE' });
      onNotify('Quick note removed.');
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setBusyId(null);
    }
  }

  const contextItemLabel = selectedEntity
    ? `Node: ${selectedEntity.label}`
    : selectedEvidence
      ? `Evidence: ${selectedEvidence.evidence_ref}`
      : null;

  return (
    <div className="pt-3 border-t border-slate-200 space-y-2.5">
      {/* Header */}
      <div className="flex items-center justify-between gap-2">
        <button
          type="button"
          onClick={() => setExpanded((v) => !v)}
          className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-700 uppercase tracking-wider hover:text-slate-950 cursor-pointer"
        >
          {expanded ? <ChevronDown className="w-3.5 h-3.5 text-slate-400" /> : <ChevronRight className="w-3.5 h-3.5 text-slate-400" />}
          <StickyNote className="w-3.5 h-3.5 text-cyan-700" />
          <span>Quick Notes</span>
          <span className="font-mono text-[10px] text-slate-400 tabular-nums">({quickNotes.length})</span>
        </button>
        <button
          type="button"
          onClick={onOpenFullNotebook}
          className="inline-flex items-center gap-1 text-[10px] font-medium text-cyan-800 hover:underline cursor-pointer"
          title="Open full Investigator Notebook"
        >
          <BookOpen className="w-3 h-3" />
          Notebook
        </button>
      </div>

      {expanded && (
        <div className="space-y-2.5">
          {/* Instant Composer */}
          <form onSubmit={handleCreateQuickNote} className="bg-slate-50 border border-slate-200 rounded-md p-2.5 space-y-2">
            <div className="grid grid-cols-4 gap-1">
              {QUICK_NOTE_CATEGORIES.map((c) => {
                const active = category === c.code;
                return (
                  <button
                    key={c.code}
                    type="button"
                    onClick={() => setCategory(c.code)}
                    className={`px-1 py-1 rounded text-[10px] font-medium border text-center truncate cursor-pointer transition-colors ${
                      active
                        ? 'bg-[#0B192C] text-white border-[#0B192C]'
                        : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-100'
                    }`}
                  >
                    {c.label}
                  </button>
                );
              })}
            </div>

            <textarea
              rows={2}
              value={content}
              onChange={(e) => setContent(e.target.value)}
              onKeyDown={(e) => {
                if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                  e.preventDefault();
                  handleCreateQuickNote();
                }
              }}
              placeholder="Jot immediate observation or hypothesis… (Ctrl+Enter)"
              className="w-full px-2 py-1.5 text-[11px] bg-white border border-slate-300 rounded resize-y focus:outline-none focus:border-cyan-600"
            />

            {contextItemLabel && (
              <label className="flex items-center gap-1.5 text-[10px] text-slate-600 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={linkCurrentItem}
                  onChange={(e) => setLinkCurrentItem(e.target.checked)}
                />
                <Link2 className="w-3 h-3 text-cyan-700 shrink-0" />
                <span className="truncate">Link to {contextItemLabel}</span>
              </label>
            )}

            <button
              type="submit"
              disabled={!content.trim() || submitting}
              className="w-full inline-flex items-center justify-center gap-1.5 py-1.5 bg-[#0B192C] hover:bg-[#152D4A] disabled:opacity-40 text-white rounded text-[11px] font-medium cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5 text-cyan-400" />
              {submitting ? 'Saving...' : 'Save Quick Note'}
            </button>
          </form>

          {/* Saved Notes Feed */}
          {quickNotes.length === 0 ? (
            <div className="text-[11px] text-slate-400 text-center py-3 border border-dashed border-slate-200 rounded-md">
              Capture rapid hypotheses or observations here without leaving your active view.
            </div>
          ) : (
            <div className="space-y-2 max-h-[340px] overflow-y-auto pr-0.5">
              {quickNotes.map((note) => {
                const style = categoryStyle(note.category);
                const linkedEnt = note.linked_entity_id ? entityMap.get(note.linked_entity_id) : null;
                const linkedEv = note.linked_evidence_id ? evidenceMap.get(note.linked_evidence_id) : null;
                const isEditing = editingNoteId === note.id;
                const isBusy = busyId === note.id;

                return (
                  <div
                    key={note.id}
                    className={`rounded-md border p-2.5 space-y-1.5 text-[11px] ${
                      note.is_pinned ? 'bg-amber-50/40 border-amber-300' : 'bg-white border-slate-200'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-1.5">
                      <span className={`px-1.5 py-0.5 rounded border text-[9px] font-semibold uppercase tracking-wide ${style.colorClass}`}>
                        {style.label}
                      </span>
                      <div className="flex items-center gap-1">
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => handleTogglePin(note)}
                          title={note.is_pinned ? 'Unpin note' : 'Pin to top'}
                          className={`p-1 rounded cursor-pointer ${
                            note.is_pinned ? 'text-amber-600 hover:bg-amber-100' : 'text-slate-400 hover:text-slate-700 hover:bg-slate-100'
                          }`}
                        >
                          {note.is_pinned ? <PinOff className="w-3 h-3" /> : <Pin className="w-3 h-3" />}
                        </button>
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => {
                            setEditingNoteId(note.id);
                            setEditDraft(note.content);
                            setEditCategory(note.category);
                          }}
                          title="Edit quick note"
                          className="p-1 rounded text-slate-400 hover:text-slate-700 hover:bg-slate-100 cursor-pointer"
                        >
                          <Edit3 className="w-3 h-3" />
                        </button>
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => handleDelete(note.id)}
                          title="Delete quick note"
                          className="p-1 rounded text-slate-400 hover:text-red-600 hover:bg-red-50 cursor-pointer"
                        >
                          <Trash2 className="w-3 h-3" />
                        </button>
                      </div>
                    </div>

                    {isEditing ? (
                      <div className="space-y-1.5">
                        <select
                          value={editCategory}
                          onChange={(e) => setEditCategory(e.target.value as QuickNoteCategory)}
                          className="w-full px-1.5 py-1 border border-slate-300 rounded text-[11px] bg-white"
                        >
                          {QUICK_NOTE_CATEGORIES.map((c) => (
                            <option key={c.code} value={c.code}>
                              {c.label}
                            </option>
                          ))}
                        </select>
                        <textarea
                          rows={3}
                          value={editDraft}
                          onChange={(e) => setEditDraft(e.target.value)}
                          className="w-full px-2 py-1 border border-cyan-500 rounded text-[11px] bg-white"
                        />
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={isBusy || !editDraft.trim()}
                            onClick={() => handleSaveEdit(note.id)}
                            className="flex-1 py-1 bg-[#0B192C] text-white rounded text-[10px] font-medium cursor-pointer"
                          >
                            Save
                          </button>
                          <button
                            type="button"
                            onClick={() => setEditingNoteId(null)}
                            className="px-2 py-1 border border-slate-200 rounded text-[10px] text-slate-600 cursor-pointer"
                          >
                            Cancel
                          </button>
                        </div>
                      </div>
                    ) : (
                      <p className="text-slate-800 whitespace-pre-wrap leading-relaxed break-words">
                        <HighlightText text={note.content} highlight={highlightTerm} />
                      </p>
                    )}

                    {(linkedEnt || linkedEv) && (
                      <div className="flex flex-wrap gap-1 pt-0.5">
                        {linkedEnt && (
                          <button
                            type="button"
                            onClick={() => onInspectEntity(linkedEnt)}
                            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-slate-100 hover:bg-cyan-50 border border-slate-200 text-[10px] text-slate-700 hover:text-cyan-900 max-w-full cursor-pointer"
                          >
                            <EntityIcon type={linkedEnt.entity_type} className="w-2.5 h-2.5 shrink-0 text-cyan-700" />
                            <span className="truncate">{linkedEnt.label}</span>
                          </button>
                        )}
                        {linkedEv && (
                          <button
                            type="button"
                            onClick={() => onInspectEvidence(linkedEv)}
                            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-slate-100 hover:bg-cyan-50 border border-slate-200 text-[10px] text-slate-700 hover:text-cyan-900 max-w-full cursor-pointer"
                          >
                            <FileArchive className="w-2.5 h-2.5 shrink-0 text-amber-700" />
                            <span className="truncate">{linkedEv.evidence_ref}</span>
                          </button>
                        )}
                      </div>
                    )}

                    <div className="flex items-center justify-between gap-2 pt-1 border-t border-slate-100 text-[10px] text-slate-400">
                      <span className="font-mono truncate">{formatShortTime(note.created_at)}</span>
                      {note.promoted_notebook_id ? (
                        <button
                          type="button"
                          onClick={onOpenFullNotebook}
                          className="inline-flex items-center gap-0.5 text-emerald-700 font-medium hover:underline shrink-0 cursor-pointer"
                        >
                          <Check className="w-3 h-3" />
                          In Notebook
                        </button>
                      ) : (
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => handlePromote(note)}
                          className="inline-flex items-center gap-0.5 text-cyan-800 hover:underline font-medium shrink-0 cursor-pointer"
                          title="Promote this quick note to a formal Investigator Notebook entry"
                        >
                          <BookOpen className="w-2.5 h-2.5" />
                          Promote
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/* ============================================================================
 * 3. QUICK TASKS CHECKLIST (Docked inside Investigation Workspace Right Panel)
 * ============================================================================ */

const QUICK_TASK_PRESETS: { title: string; priority: SeverityLevel }[] = [
  { title: 'Evidence verification', priority: 'HIGH' },
  { title: 'Contact ISP', priority: 'HIGH' },
  { title: 'Legal drafting', priority: 'MEDIUM' },
  { title: 'Bank / FIC notice', priority: 'CRITICAL' },
  { title: 'Victim follow-up', priority: 'MEDIUM' },
];

const TASK_PRIORITY_BADGE: Record<SeverityLevel, string> = {
  CRITICAL: 'text-red-700 bg-red-50 border-red-200',
  HIGH: 'text-amber-800 bg-amber-50 border-amber-200',
  MEDIUM: 'text-cyan-800 bg-cyan-50 border-cyan-200',
  LOW: 'text-slate-600 bg-slate-100 border-slate-200',
};

interface QuickTasksPanelProps {
  investigationId: string;
  tasks: InvestigationTask[];
  activeUserId?: string;
  highlightTerm?: string | null;
  onRefresh: () => void;
  onNotify: (msg: string) => void;
  onOpenFullTasks: () => void;
}

export function QuickTasksRightPanelSection({
  investigationId,
  tasks,
  activeUserId,
  highlightTerm,
  onRefresh,
  onNotify,
  onOpenFullTasks,
}: QuickTasksPanelProps) {
  const [expanded, setExpanded] = useState(true);
  const [title, setTitle] = useState('');
  const [priority, setPriority] = useState<SeverityLevel>('HIGH');
  const [filterMode, setFilterMode] = useState<'ALL' | 'OPEN' | 'DONE'>('ALL');
  const [submitting, setSubmitting] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editDraft, setEditDraft] = useState('');

  const completedCount = tasks.filter((t) => t.status === 'COMPLETED').length;
  const openCount = tasks.length - completedCount;
  const completionPct = tasks.length > 0 ? Math.round((completedCount / tasks.length) * 100) : 0;

  const existingOpenTitlesLower = useMemo(
    () => new Set(tasks.filter((t) => t.status !== 'COMPLETED').map((t) => t.title.trim().toLowerCase())),
    [tasks]
  );

  const visibleTasks = useMemo(() => {
    return tasks.filter((t) => {
      if (filterMode === 'OPEN') return t.status !== 'COMPLETED';
      if (filterMode === 'DONE') return t.status === 'COMPLETED';
      return true;
    });
  }, [tasks, filterMode]);

  async function createTask(taskTitle: string, taskPriority: SeverityLevel) {
    const cleanTitle = taskTitle.trim();
    if (!cleanTitle || submitting) return;
    setSubmitting(true);
    try {
      await apiFetch(`/api/investigations/${investigationId}/tasks`, {
        method: 'POST',
        body: JSON.stringify({
          title: cleanTitle,
          priority: taskPriority,
          assigned_to: activeUserId || undefined,
        }),
      });
      setTitle('');
      onNotify(`Added task "${cleanTitle}".`);
      onRefresh();
    } catch (err: any) {
      onNotify(err?.message || 'Unable to add quick task.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleFormSubmit(e: React.FormEvent) {
    e.preventDefault();
    await createTask(title, priority);
  }

  async function handleToggleComplete(task: InvestigationTask) {
    setBusyId(task.id);
    const nextStatus = task.status === 'COMPLETED' ? 'TODO' : 'COMPLETED';
    try {
      await apiFetch(`/api/tasks/${task.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status: nextStatus }),
      });
      onRefresh();
    } catch (err: any) {
      onNotify(err?.message || 'Unable to update task status.');
    } finally {
      setBusyId(null);
    }
  }

  async function handleSaveEdit(taskId: string) {
    const cleaned = editDraft.trim();
    if (!cleaned) return;
    setBusyId(taskId);
    try {
      await apiFetch(`/api/tasks/${taskId}`, {
        method: 'PATCH',
        body: JSON.stringify({ title: cleaned }),
      });
      setEditingId(null);
      setEditDraft('');
      onNotify('Quick task updated.');
      onRefresh();
    } catch (err: any) {
      onNotify(err?.message || 'Unable to update task.');
    } finally {
      setBusyId(null);
    }
  }

  async function handleDelete(task: InvestigationTask) {
    setBusyId(task.id);
    try {
      await apiFetch(`/api/tasks/${task.id}`, { method: 'DELETE' });
      onNotify(`Removed task "${task.title}".`);
      onRefresh();
    } catch (err: any) {
      onNotify(err?.message || 'Unable to remove task.');
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="pt-3 border-t border-slate-200 space-y-2.5">
      {/* Collapsible Header */}
      <div className="flex items-center justify-between gap-2">
        <button
          type="button"
          onClick={() => setExpanded((v) => !v)}
          className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-700 uppercase tracking-wider hover:text-slate-950 cursor-pointer"
        >
          {expanded ? <ChevronDown className="w-3.5 h-3.5 text-slate-400" /> : <ChevronRight className="w-3.5 h-3.5 text-slate-400" />}
          <ListChecks className="w-3.5 h-3.5 text-emerald-700" />
          <span>Quick Tasks</span>
          <span className="font-mono text-[10px] text-slate-500 tabular-nums">
            ({completedCount}/{tasks.length})
          </span>
        </button>
        <button
          type="button"
          onClick={onOpenFullTasks}
          className="inline-flex items-center gap-1 text-[10px] font-medium text-cyan-800 hover:underline cursor-pointer"
          title="Open full Investigation Tasks manager"
        >
          All Tasks
          <ArrowUpRight className="w-3 h-3" />
        </button>
      </div>

      {expanded && (
        <div className="space-y-2.5">
          {/* Progress Bar */}
          {tasks.length > 0 && (
            <div className="space-y-1">
              <div className="h-1.5 bg-slate-100 rounded-full overflow-hidden">
                <div
                  className={`h-full transition-all duration-200 ${
                    completionPct >= 100 ? 'bg-emerald-600' : 'bg-cyan-600'
                  }`}
                  style={{ width: `${completionPct}%` }}
                />
              </div>
              <div className="flex items-center justify-between text-[10px] text-slate-500 font-mono tabular-nums">
                <span>{openCount} open</span>
                <span>{completionPct}% complete</span>
              </div>
            </div>
          )}

          {/* One-Click Investigator Sub-Task Presets */}
          <div className="space-y-1">
            <div className="text-[10px] font-medium text-slate-500">Quick-add standard sub-tasks:</div>
            <div className="flex flex-wrap gap-1">
              {QUICK_TASK_PRESETS.map((preset) => {
                const alreadyOpen = existingOpenTitlesLower.has(preset.title.toLowerCase());
                return (
                  <button
                    key={preset.title}
                    type="button"
                    disabled={submitting || alreadyOpen}
                    onClick={() => createTask(preset.title, preset.priority)}
                    title={alreadyOpen ? 'Already on active checklist' : `Add "${preset.title}" to checklist`}
                    className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded border text-[10px] transition-colors ${
                      alreadyOpen
                        ? 'bg-emerald-50 border-emerald-200 text-emerald-700 cursor-default'
                        : 'bg-white border-slate-200 text-slate-700 hover:border-cyan-500 hover:bg-cyan-50/50 cursor-pointer'
                    }`}
                  >
                    {alreadyOpen ? <Check className="w-2.5 h-2.5" /> : <Plus className="w-2.5 h-2.5 text-cyan-700" />}
                    <span>{preset.title}</span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Instant Custom Sub-Task Composer */}
          <form onSubmit={handleFormSubmit} className="bg-slate-50 border border-slate-200 rounded-md p-2 space-y-1.5">
            <div className="flex items-center gap-1.5">
              <input
                type="text"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                maxLength={200}
                placeholder="Add custom sub-task..."
                aria-label="New quick task title"
                className="flex-1 min-w-0 px-2 py-1 text-[11px] bg-white border border-slate-300 rounded focus:outline-none focus:border-cyan-600"
              />
              <select
                value={priority}
                onChange={(e) => setPriority(e.target.value as SeverityLevel)}
                aria-label="Quick task priority"
                className="px-1.5 py-1 text-[10px] font-semibold bg-white border border-slate-300 rounded text-slate-700"
              >
                <option value="CRITICAL">Crit</option>
                <option value="HIGH">High</option>
                <option value="MEDIUM">Med</option>
                <option value="LOW">Low</option>
              </select>
              <button
                type="submit"
                disabled={!title.trim() || submitting}
                className="px-2 py-1 bg-[#0B192C] hover:bg-[#152D4A] disabled:opacity-40 text-white rounded text-[11px] font-medium inline-flex items-center gap-0.5 cursor-pointer shrink-0"
              >
                <Plus className="w-3 h-3 text-cyan-400" />
                Add
              </button>
            </div>
          </form>

          {/* Filter Strip */}
          {tasks.length > 0 && (
            <div className="flex items-center gap-1 text-[10px]">
              {(
                [
                  { id: 'ALL', label: `All (${tasks.length})` },
                  { id: 'OPEN', label: `Open (${openCount})` },
                  { id: 'DONE', label: `Done (${completedCount})` },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setFilterMode(tab.id)}
                  className={`px-2 py-0.5 rounded font-medium cursor-pointer transition-colors ${
                    filterMode === tab.id
                      ? 'bg-[#0B192C] text-white'
                      : 'text-slate-600 hover:bg-slate-100'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          )}

          {/* Checklist Items */}
          {visibleTasks.length === 0 ? (
            <div className="text-[11px] text-slate-400 text-center py-3 border border-dashed border-slate-200 rounded-md">
              {tasks.length === 0
                ? 'Track sub-tasks like Evidence verification, Contact ISP, or Legal drafting alongside your case notes.'
                : 'No tasks in this filter view.'}
            </div>
          ) : (
            <div className="space-y-1.5 max-h-[260px] overflow-y-auto pr-0.5">
              {visibleTasks.map((task) => {
                const isDone = task.status === 'COMPLETED';
                const isBusy = busyId === task.id;
                const isEditing = editingId === task.id;
                const badgeCls = TASK_PRIORITY_BADGE[task.priority] || TASK_PRIORITY_BADGE.MEDIUM;

                return (
                  <div
                    key={task.id}
                    className={`rounded-md border px-2 py-1.5 text-[11px] flex items-start gap-2 transition-colors ${
                      isDone ? 'bg-slate-50/80 border-slate-200/80' : 'bg-white border-slate-200 hover:border-cyan-400'
                    }`}
                  >
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => handleToggleComplete(task)}
                      aria-label={isDone ? `Mark "${task.title}" incomplete` : `Mark "${task.title}" complete`}
                      className="mt-0.5 shrink-0 cursor-pointer disabled:opacity-40"
                    >
                      {isDone ? (
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
                      ) : (
                        <Circle className="w-3.5 h-3.5 text-slate-300 hover:text-cyan-600" />
                      )}
                    </button>

                    <div className="min-w-0 flex-1">
                      {isEditing ? (
                        <div className="flex items-center gap-1">
                          <input
                            value={editDraft}
                            onChange={(e) => setEditDraft(e.target.value)}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter') {
                                e.preventDefault();
                                handleSaveEdit(task.id);
                              } else if (e.key === 'Escape') {
                                setEditingId(null);
                              }
                            }}
                            autoFocus
                            maxLength={200}
                            className="flex-1 min-w-0 px-1.5 py-0.5 text-[11px] border border-cyan-500 rounded bg-white"
                          />
                          <button
                            type="button"
                            disabled={isBusy || !editDraft.trim()}
                            onClick={() => handleSaveEdit(task.id)}
                            className="px-1.5 py-0.5 bg-[#0B192C] text-white rounded text-[10px] cursor-pointer"
                          >
                            Save
                          </button>
                        </div>
                      ) : (
                        <div
                          className={`font-medium leading-snug break-words ${
                            isDone ? 'line-through text-slate-400' : 'text-slate-800'
                          }`}
                        >
                          <HighlightText text={task.title} highlight={highlightTerm} />
                        </div>
                      )}

                      <div className="flex items-center gap-1.5 mt-1 flex-wrap">
                        <span className={`px-1 py-0.2 rounded border text-[9px] font-semibold uppercase ${badgeCls}`}>
                          {task.priority}
                        </span>
                        {task.status === 'IN_PROGRESS' && (
                          <span className="text-[9px] font-mono text-cyan-700">In Progress</span>
                        )}
                        {task.status === 'BLOCKED' && (
                          <span className="text-[9px] font-mono text-red-700 font-semibold">Blocked</span>
                        )}
                        {task.due_date && (
                          <span className="text-[9px] font-mono text-slate-400">Due {task.due_date.slice(0, 10)}</span>
                        )}
                      </div>
                    </div>

                    {!isEditing && (
                      <div className="flex items-center gap-0.5 shrink-0">
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => {
                            setEditingId(task.id);
                            setEditDraft(task.title);
                          }}
                          title="Edit task title"
                          className="p-0.5 rounded text-slate-400 hover:text-slate-700 hover:bg-slate-100 cursor-pointer"
                        >
                          <Edit3 className="w-3 h-3" />
                        </button>
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => handleDelete(task)}
                          title="Delete task"
                          className="p-0.5 rounded text-slate-400 hover:text-red-600 hover:bg-red-50 cursor-pointer"
                        >
                          <Trash2 className="w-3 h-3" />
                        </button>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

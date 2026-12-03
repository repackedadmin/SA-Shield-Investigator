import {
  Archive,
  ArchiveRestore,
  ArrowUpRight,
  ChevronLeft,
  ChevronRight,
  Clock,
  Columns3,
  Download,
  Edit3,
  FileText,
  Filter,
  FolderOpen,
  GitBranch,
  LayoutGrid,
  Link2,
  List,
  Lock,
  MoreVertical,
  Plus,
  Scale,
  Search,
  ShieldAlert,
  ShieldCheck,
  Table2,
  Tag,
  Trash2,
  UserCheck,
  X,
} from 'lucide-react';
import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { apiFetch, getApiHeaders } from '../lib/api';
import { useToast } from '../lib/toastContext';
import {
  INVESTIGATION_CLASSIFICATIONS,
  Investigation,
  InvestigationClassification,
  InvestigatorUser,
  PriorityLevel,
  SeverityLevel,
} from '../types/investigation';
import { EntityActivitySparkline } from './EntityActivitySparkline';
import { NewInvestigationWizard } from './NewInvestigationWizard';
import {
  ClassificationIcon,
  formatCaseStatus,
  severityTextClass,
  statusTextClass,
} from './SAShieldLogo';

type LibraryViewMode = 'grid' | 'list' | 'table' | 'kanban';

interface Props {
  users: InvestigatorUser[];
  activeUser: InvestigatorUser | null;
  refreshKey: number;
  onOpenInvestigation: (inv: { id: string; case_ref: string }, initialTab?: string) => void;
  onGlobalRefresh: () => void;
}

const KANBAN_COLUMNS: { status: Investigation['status']; label: string; accent: string }[] = [
  { status: 'OPEN', label: 'Open / Triage', accent: 'border-slate-300' },
  { status: 'ACTIVE_ANALYSIS', label: 'Under Investigation', accent: 'border-cyan-500' },
  { status: 'REFERRED', label: 'Referred to Authorities', accent: 'border-amber-500' },
  { status: 'CLOSED', label: 'Closed', accent: 'border-emerald-600' },
];

function formatApprovalLabel(status?: string): string {
  switch (status) {
    case 'APPROVED':
      return 'Approved';
    case 'EXPORTED':
      return 'Exported';
    case 'PENDING_APPROVAL':
      return 'Pending review';
    case 'DRAFT':
      return 'Draft report';
    case 'REJECTED':
      return 'Revision required';
    default:
      return 'Not started';
  }
}

export function InvestigationLibrary({
  users,
  activeUser,
  refreshKey,
  onOpenInvestigation,
  onGlobalRefresh,
}: Props) {
  const { showToast, updateToast } = useToast();
  const [viewMode, setViewMode] = useState<LibraryViewMode>('grid');
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [loading, setLoading] = useState(true);
  const [banner, setBanner] = useState<string | null>(null);

  // Filters, Search, Sort & Pagination
  const [search, setSearch] = useState('');
  const [classFilter, setClassFilter] = useState<string>('ALL');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');
  const [investigatorFilter, setInvestigatorFilter] = useState<string>('ALL');
  const [createdAfter, setCreatedAfter] = useState('');
  const [activityWindowDays, setActivityWindowDays] = useState<string>('ALL');
  const [outstandingTakedownsOnly, setOutstandingTakedownsOnly] = useState(false);
  const [archivedMode, setArchivedMode] = useState<'ACTIVE' | 'ARCHIVED' | 'ALL'>('ACTIVE');
  const [sortBy, setSortBy] = useState<'RECENT' | 'PRIORITY' | 'CREATED' | 'PROGRESS'>('RECENT');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(6);

  // Modals & Context Menu
  const [showWizard, setShowWizard] = useState(false);
  const [openMenuId, setOpenMenuId] = useState<string | null>(null);
  const [editModalInv, setEditModalInv] = useState<Investigation | null>(null);
  const [editForm, setEditForm] = useState({
    title: '',
    summary: '',
    classification: 'PHISHING' as InvestigationClassification,
    severity: 'HIGH' as SeverityLevel,
    priority: 'P2' as PriorityLevel,
    status: 'OPEN' as Investigation['status'],
    lead_investigator_id: 'usr-lead',
  });
  const [linkModalInv, setLinkModalInv] = useState<Investigation | null>(null);
  const [linkTargetId, setLinkTargetId] = useState('');
  const [linkNotes, setLinkNotes] = useState('');
  const [deleteModalInv, setDeleteModalInv] = useState<Investigation | null>(null);
  const [deleteReason, setDeleteReason] = useState('');
  const [deleteResult, setDeleteResult] = useState<{ message: string; blocks?: string[] } | null>(null);

  // Multi-select & Bulk Operations State
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const [bulkAssigneeId, setBulkAssigneeId] = useState<string>(users[0]?.id || 'usr-lead');
  const [bulkTagInput, setBulkTagInput] = useState<string>('');
  const [bulkBusy, setBulkBusy] = useState<boolean>(false);

  // Bulk SAPS Referral PDF Package Modal State
  const [showSapsPdfModal, setShowSapsPdfModal] = useState(false);
  const [sapsStation, setSapsStation] = useState('SAPS Commercial Crime / Cybercrime Unit');
  const [sapsRecipientUnit, setSapsRecipientUnit] = useState('South African Police Service (SAPS) / DPCI (Hawks)');
  const [sapsPurpose, setSapsPurpose] = useState(
    'Consolidated multi-case criminal investigation referral & SHA-256 digital evidence package'
  );
  const [sapsRedactionProfileId, setSapsRedactionProfileId] = useState('red-saps');
  const [sapsBlurPii, setSapsBlurPii] = useState(false);
  const [sapsProfiles, setSapsProfiles] = useState<{ id: string; name: string; redaction_mode?: string }[]>([]);
  const [sapsExporting, setSapsExporting] = useState(false);

  // Merge Cases Modal State
  const [showMergeModal, setShowMergeModal] = useState(false);
  const [parentInvestigationId, setParentInvestigationId] = useState('');
  const [mergeTitle, setMergeTitle] = useState('');
  const [merging, setMerging] = useState(false);

  // Recent Searches State (persisted in localStorage)
  const [recentSearches, setRecentSearches] = useState<string[]>(() => {
    try {
      const raw = localStorage.getItem('sa_shield_recent_searches');
      const parsed = raw ? JSON.parse(raw) : [];
      return Array.isArray(parsed) ? parsed.filter((x) => typeof x === 'string').slice(0, 8) : [];
    } catch {
      return [];
    }
  });
  const [showRecentSearches, setShowRecentSearches] = useState(false);

  const saveRecentSearch = useCallback((query: string) => {
    const clean = query.trim();
    if (clean.length < 2) return;
    setRecentSearches((prev) => {
      const next = [clean, ...prev.filter((item) => item.toLowerCase() !== clean.toLowerCase())].slice(0, 8);
      try {
        localStorage.setItem('sa_shield_recent_searches', JSON.stringify(next));
      } catch {}
      return next;
    });
  }, []);

  const removeRecentSearch = useCallback((query: string) => {
    setRecentSearches((prev) => {
      const next = prev.filter((item) => item !== query);
      try {
        localStorage.setItem('sa_shield_recent_searches', JSON.stringify(next));
      } catch {}
      return next;
    });
  }, []);

  const clearRecentSearches = useCallback(() => {
    setRecentSearches([]);
    try {
      localStorage.removeItem('sa_shield_recent_searches');
    } catch {}
  }, []);

  const loadLibrary = useCallback(async () => {
    setLoading(true);
    try {
      const qs = new URLSearchParams();
      if (search.trim()) qs.set('search', search.trim());
      if (classFilter !== 'ALL') qs.set('classification', classFilter);
      if (severityFilter !== 'ALL') qs.set('severity', severityFilter);
      if (statusFilter !== 'ALL') qs.set('status', statusFilter);
      if (investigatorFilter !== 'ALL') qs.set('investigatorId', investigatorFilter);
      if (outstandingTakedownsOnly) qs.set('hasOutstandingTakedowns', 'true');
      qs.set('archived', archivedMode);
      qs.set('sort', sortBy);

      const res = await apiFetch<{ investigations: Investigation[] }>(`/api/investigations?${qs.toString()}`);
      setInvestigations(res.investigations || []);
    } catch (err: any) {
      setBanner(err?.message || 'Unable to load investigations.');
    } finally {
      setLoading(false);
    }
  }, [
    search,
    classFilter,
    severityFilter,
    statusFilter,
    investigatorFilter,
    outstandingTakedownsOnly,
    archivedMode,
    sortBy,
  ]);

  useEffect(() => {
    loadLibrary();
  }, [loadLibrary, refreshKey]);

  // Client-side date filters (Creation date & Last activity window)
  const filteredCases = useMemo(() => {
    const nowMs = Date.now();
    return investigations.filter((inv) => {
      if (createdAfter && inv.created_at.slice(0, 10) < createdAfter) return false;
      if (activityWindowDays !== 'ALL') {
        const days = Number(activityWindowDays);
        const diffDays = (nowMs - new Date(inv.updated_at).getTime()) / (1000 * 60 * 60 * 24);
        if (diffDays > days) return false;
      }
      return true;
    });
  }, [investigations, createdAfter, activityWindowDays]);

  useEffect(() => {
    setPage(1);
  }, [search, classFilter, severityFilter, statusFilter, investigatorFilter, createdAfter, activityWindowDays, outstandingTakedownsOnly, archivedMode, sortBy]);

  const totalPages = Math.max(1, Math.ceil(filteredCases.length / pageSize));
  const paginatedCases = useMemo(() => {
    if (viewMode === 'kanban') return filteredCases;
    const start = (page - 1) * pageSize;
    return filteredCases.slice(start, start + pageSize);
  }, [filteredCases, page, pageSize, viewMode]);

  useEffect(() => {
    const valid = new Set(investigations.map((i) => i.id));
    setSelectedIds((prev) => {
      if (prev.size === 0) return prev;
      let changed = false;
      const next = new Set<string>();
      for (const id of prev) {
        if (valid.has(id)) next.add(id);
        else changed = true;
      }
      return changed ? next : prev;
    });
  }, [investigations]);

  useEffect(() => {
    if (users.length > 0 && !users.some((u) => u.id === bulkAssigneeId)) {
      setBulkAssigneeId(users[0].id);
    }
  }, [users, bulkAssigneeId]);

  const selectedInvestigations = useMemo(
    () => investigations.filter((i) => selectedIds.has(i.id)),
    [investigations, selectedIds]
  );

  const allVisibleSelected =
    paginatedCases.length > 0 && paginatedCases.every((inv) => selectedIds.has(inv.id));

  const allSelectedAreArchived =
    selectedInvestigations.length > 0 && selectedInvestigations.every((i) => Boolean(i.archived_at));

  function toggleSelectId(id: string) {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleSelectAllVisible() {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (allVisibleSelected) {
        paginatedCases.forEach((inv) => next.delete(inv.id));
      } else {
        paginatedCases.forEach((inv) => next.add(inv.id));
      }
      return next;
    });
  }

  function clearSelection() {
    setSelectedIds(new Set());
  }

  async function handleBulkAction(action: 'archive' | 'restore' | 'assign' | 'add_tags' | 'remove_tags') {
    if (selectedIds.size === 0) return;
    const parsedTags = bulkTagInput
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);
    if ((action === 'add_tags' || action === 'remove_tags') && parsedTags.length === 0) {
      setBanner('Enter one or more comma-separated tags before applying bulk tag operations.');
      return;
    }
    setBulkBusy(true);
    try {
      const res = await apiFetch<{ updatedCount: number; caseRefs: string[] }>('/api/investigations/bulk', {
        method: 'POST',
        body: JSON.stringify({
          action,
          ids: Array.from(selectedIds),
          lead_investigator_id: action === 'assign' ? bulkAssigneeId : undefined,
          tags: action === 'add_tags' || action === 'remove_tags' ? parsedTags : undefined,
        }),
      });
      const assigneeName = users.find((u) => u.id === bulkAssigneeId)?.full_name || bulkAssigneeId;
      if (action === 'archive') {
        setBanner(`Archived ${res.updatedCount} selected investigation${res.updatedCount === 1 ? '' : 's'}.`);
      } else if (action === 'restore') {
        setBanner(`Restored ${res.updatedCount} selected investigation${res.updatedCount === 1 ? '' : 's'} from archive.`);
      } else if (action === 'add_tags') {
        setBanner(`Added tag${parsedTags.length === 1 ? '' : 's'} (${parsedTags.join(', ')}) to ${res.updatedCount} investigation${res.updatedCount === 1 ? '' : 's'}.`);
        setBulkTagInput('');
      } else if (action === 'remove_tags') {
        setBanner(`Removed tag${parsedTags.length === 1 ? '' : 's'} (${parsedTags.join(', ')}) from ${res.updatedCount} investigation${res.updatedCount === 1 ? '' : 's'}.`);
        setBulkTagInput('');
      } else {
        setBanner(`Assigned ${res.updatedCount} selected investigation${res.updatedCount === 1 ? '' : 's'} to ${assigneeName}.`);
      }
      if (action !== 'add_tags' && action !== 'remove_tags') {
        setSelectedIds(new Set());
      }
      await loadLibrary();
      onGlobalRefresh();
    } catch (err: any) {
      setBanner(err?.message || 'Bulk operation failed.');
    } finally {
      setBulkBusy(false);
    }
  }

  async function handleBulkExport(format: 'csv' | 'json') {
    if (selectedIds.size === 0) return;
    setBulkBusy(true);
    try {
      const res = await fetch('/api/investigations/bulk-export', {
        method: 'POST',
        headers: getApiHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ ids: Array.from(selectedIds), format }),
      });
      if (!res.ok) {
        let msg = `Export failed (${res.status})`;
        try {
          const body = await res.json();
          if (body?.error) msg = body.error;
        } catch {}
        throw new Error(msg);
      }
      const blob = await res.blob();
      const cd = res.headers.get('content-disposition');
      let filename = `SA_Shield_Investigations_Metadata.${format}`;
      const match = cd?.match(/filename="?([^"]+)"?/i);
      if (match?.[1]) filename = match[1];
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setBanner(
        `Exported POPIA-safe ${format.toUpperCase()} metadata for ${selectedIds.size} selected investigation${selectedIds.size === 1 ? '' : 's'}.`
      );
      showToast({
        variant: 'success',
        title: `Bulk ${format.toUpperCase()} Metadata Exported`,
        message: `Saved POPIA-safe metadata for ${selectedIds.size} investigation${selectedIds.size === 1 ? '' : 's'}.`,
        fileMeta: {
          filename,
          caseCount: selectedIds.size,
          fileSizeBytes: blob.size,
          localDirectoryLabel: 'your local Downloads directory',
        },
      });
    } catch (err: any) {
      const msg = err?.message || 'Bulk metadata export failed.';
      setBanner(msg);
      showToast({
        variant: 'error',
        title: 'Bulk Metadata Export Failed',
        message: msg,
      });
    } finally {
      setBulkBusy(false);
    }
  }

  async function openSapsPdfModal() {
    if (selectedIds.size === 0) return;
    setShowSapsPdfModal(true);
    try {
      const res = await apiFetch<{ profiles: { id: string; name: string; redaction_mode?: string }[] }>('/api/redaction-profiles');
      if (Array.isArray(res.profiles) && res.profiles.length > 0) {
        setSapsProfiles(res.profiles);
      }
    } catch {
      // Fall back gracefully to default SAPS profile option
    }
  }

  async function handleExportBulkSapsPdf(e: React.FormEvent) {
    e.preventDefault();
    if (selectedIds.size === 0) return;
    const count = selectedIds.size;
    setSapsExporting(true);
    const toastId = showToast({
      variant: 'loading',
      title: 'Generating Bulk PDF Evidence Package',
      message: `Compiling ${count} investigation${count === 1 ? '' : 's'} with SHA-256 integrity seal for ${sapsStation}...`,
    });

    try {
      const res = await fetch('/api/investigations/bulk-saps-pdf', {
        method: 'POST',
        headers: getApiHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          ids: Array.from(selectedIds),
          saps_station: sapsStation,
          recipient_unit: sapsRecipientUnit,
          disclosure_purpose: sapsPurpose,
          redaction_profile_id: sapsRedactionProfileId,
          blur_personal_info: sapsBlurPii,
        }),
      });
      if (!res.ok) {
        let msg = `SAPS PDF export failed (${res.status})`;
        try {
          const body = await res.json();
          if (body?.error) msg = body.error;
        } catch {}
        throw new Error(msg);
      }
      const blob = await res.blob();
      const cd = res.headers.get('content-disposition');
      const pkgSha = res.headers.get('x-package-sha256') || '';
      const pkgRef = res.headers.get('x-package-ref') || '';
      const savedHeaderFilename = res.headers.get('x-saved-filename') || '';
      const savedPath = res.headers.get('x-saved-path') || '';
      const headerCaseCount = Number(res.headers.get('x-case-count') || count);
      const headerBytes = Number(res.headers.get('x-file-size-bytes') || blob.size);

      let filename = savedHeaderFilename || `SA_Shield_SAPS_Referral_Package.pdf`;
      const match = cd?.match(/filename="?([^"]+)"?/i);
      if (match?.[1]) filename = match[1];

      let localDirectoryLabel = 'your local Downloads directory';
      const savePicker = (window as any).showSaveFilePicker;
      let savedViaPicker = false;
      if (typeof savePicker === 'function' && window.self === window.top) {
        try {
          const handle = await savePicker({
            suggestedName: filename,
            types: [{ description: 'PDF Document', accept: { 'application/pdf': ['.pdf'] } }],
          });
          const writable = await handle.createWritable();
          await writable.write(blob);
          await writable.close();
          if (handle?.name) filename = handle.name;
          localDirectoryLabel = 'your selected local directory';
          savedViaPicker = true;
        } catch (pickerErr: any) {
          if (pickerErr?.name === 'AbortError') {
            updateToast(toastId, {
              variant: 'warning',
              title: 'Local Save Cancelled',
              message: 'You cancelled the local folder picker. The forensic archive copy remains recorded on disk.',
              durationMs: 6000,
            });
            setSapsExporting(false);
            return;
          }
          // Fall back to standard browser download if File System Access API is restricted
        }
      }

      if (!savedViaPicker) {
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
      }

      setShowSapsPdfModal(false);
      setBanner(
        `Generated & saved SAPS Referral PDF Package${pkgRef ? ` (${pkgRef})` : ''} bundling ${headerCaseCount} investigation${headerCaseCount === 1 ? '' : 's'}${pkgSha ? ` · SHA-256 ${pkgSha.slice(0, 12)}...` : ''}.`
      );
      updateToast(toastId, {
        variant: 'success',
        title: 'Bulk PDF Evidence Package Saved',
        message: `Successfully generated and saved the consolidated SAPS referral dossier for ${headerCaseCount} investigation${headerCaseCount === 1 ? '' : 's'}.`,
        durationMs: 11000,
        fileMeta: {
          filename,
          packageRef: pkgRef || undefined,
          sha256: pkgSha || undefined,
          caseCount: headerCaseCount,
          fileSizeBytes: headerBytes || blob.size,
          localDirectoryLabel,
          archivePath: savedPath || undefined,
        },
      });
    } catch (err: any) {
      const msg = err?.message || 'Unable to generate SAPS referral PDF package.';
      setBanner(msg);
      updateToast(toastId, {
        variant: 'error',
        title: 'Bulk PDF Export Failed',
        message: msg,
        durationMs: 10000,
      });
    } finally {
      setSapsExporting(false);
    }
  }

  // Management Actions
  function openEditModal(inv: Investigation) {
    setEditModalInv(inv);
    setEditForm({
      title: inv.title,
      summary: inv.summary,
      classification: inv.classification || 'PHISHING',
      severity: inv.severity || 'HIGH',
      priority: inv.priority || 'P2',
      status: inv.status,
      lead_investigator_id: inv.lead_investigator_id,
    });
    setOpenMenuId(null);
  }

  async function handleSaveEdit(e: React.FormEvent) {
    e.preventDefault();
    if (!editModalInv) return;
    try {
      await apiFetch(`/api/investigations/${editModalInv.id}`, {
        method: 'PATCH',
        body: JSON.stringify(editForm),
      });
      setBanner(`Updated investigation ${editModalInv.case_ref} ("${editForm.title}").`);
      setEditModalInv(null);
      await loadLibrary();
      onGlobalRefresh();
    } catch (err: any) {
      setBanner(err.message);
    }
  }

  async function handleQuickPatch(inv: Investigation, patch: Record<string, any>, msg: string) {
    setOpenMenuId(null);
    try {
      await apiFetch(`/api/investigations/${inv.id}`, {
        method: 'PATCH',
        body: JSON.stringify(patch),
      });
      setBanner(msg);
      await loadLibrary();
      onGlobalRefresh();
    } catch (err: any) {
      setBanner(err.message);
    }
  }

  async function handleLinkCases(e: React.FormEvent) {
    e.preventDefault();
    if (!linkModalInv || !linkTargetId) return;
    try {
      await apiFetch(`/api/investigations/${linkModalInv.id}/link`, {
        method: 'POST',
        body: JSON.stringify({ target_investigation_id: linkTargetId, notes: linkNotes }),
      });
      setBanner(`Linked ${linkModalInv.case_ref} to related investigation.`);
      setLinkModalInv(null);
      setLinkTargetId('');
      setLinkNotes('');
      await loadLibrary();
      onGlobalRefresh();
    } catch (err: any) {
      setBanner(err.message);
    }
  }

  async function handleRequestDeletion(e: React.FormEvent) {
    e.preventDefault();
    if (!deleteModalInv || !deleteReason.trim()) return;
    try {
      const res = await apiFetch<{ message: string; blocks?: string[] }>(
        `/api/investigations/${deleteModalInv.id}/request-deletion`,
        {
          method: 'POST',
          body: JSON.stringify({ reason: deleteReason.trim() }),
        }
      );
      setDeleteResult(res);
      await loadLibrary();
    } catch (err: any) {
      setBanner(err.message);
    }
  }

  function renderContextMenu(inv: Investigation) {
    if (openMenuId !== inv.id) return null;
    const isArchived = Boolean(inv.archived_at);
    return (
      <div
        onClick={(e) => e.stopPropagation()}
        className="absolute right-2 top-10 z-40 w-56 bg-white border border-slate-200 rounded-md shadow-xl py-1 text-xs text-slate-700"
      >
        <button
          onClick={() => {
            setOpenMenuId(null);
            onOpenInvestigation(inv);
          }}
          className="w-full text-left px-3 py-1.5 hover:bg-slate-100 flex items-center gap-2 font-medium text-slate-900 cursor-pointer"
        >
          <FolderOpen className="w-3.5 h-3.5 text-cyan-700" />
          Open Investigation
        </button>
        <button
          onClick={() => openEditModal(inv)}
          className="w-full text-left px-3 py-1.5 hover:bg-slate-100 flex items-center gap-2 cursor-pointer"
        >
          <Edit3 className="w-3.5 h-3.5 text-slate-500" />
          Edit / Rename / Reassign
        </button>
        <div className="border-t border-slate-100 my-1" />
        <div className="px-3 py-1 text-[11px] font-semibold text-slate-400">Quick Status</div>
        <div className="px-2 pb-1 grid grid-cols-2 gap-1">
          {(['OPEN', 'ACTIVE_ANALYSIS', 'REFERRED', 'CLOSED'] as Investigation['status'][]).map((st) => (
            <button
              key={st}
              onClick={() => handleQuickPatch(inv, { status: st }, `Status updated to ${formatCaseStatus(st)} on ${inv.case_ref}.`)}
              className={`px-2 py-1 text-[11px] rounded text-left cursor-pointer ${
                inv.status === st ? 'bg-[#0B192C] text-white' : 'hover:bg-slate-100 text-slate-600'
              }`}
            >
              {st === 'ACTIVE_ANALYSIS' ? 'Investigating' : st === 'REFERRED' ? 'Referred' : st === 'CLOSED' ? 'Closed' : 'Open'}
            </button>
          ))}
        </div>
        <div className="border-t border-slate-100 my-1" />
        <button
          onClick={() => {
            setLinkModalInv(inv);
            setOpenMenuId(null);
          }}
          className="w-full text-left px-3 py-1.5 hover:bg-slate-100 flex items-center gap-2 cursor-pointer"
        >
          <Link2 className="w-3.5 h-3.5 text-slate-500" />
          Link Related Investigation
        </button>
        <button
          onClick={() => {
            setOpenMenuId(null);
            onOpenInvestigation(inv, 'reports');
          }}
          className="w-full text-left px-3 py-1.5 hover:bg-slate-100 flex items-center gap-2 cursor-pointer"
        >
          <FileText className="w-3.5 h-3.5 text-slate-500" />
          Generate Report &amp; Export
        </button>
        <div className="border-t border-slate-100 my-1" />
        {isArchived ? (
          <button
            onClick={() => handleQuickPatch(inv, { archived: false }, `Restored ${inv.case_ref} to active library.`)}
            className="w-full text-left px-3 py-1.5 hover:bg-emerald-50 text-emerald-700 flex items-center gap-2 cursor-pointer"
          >
            <ArchiveRestore className="w-3.5 h-3.5" />
            Restore Investigation
          </button>
        ) : (
          <button
            onClick={() => handleQuickPatch(inv, { archived: true }, `Archived ${inv.case_ref}.`)}
            className="w-full text-left px-3 py-1.5 hover:bg-slate-100 flex items-center gap-2 cursor-pointer"
          >
            <Archive className="w-3.5 h-3.5 text-slate-500" />
            Archive Investigation
          </button>
        )}
        <button
          onClick={() => {
            setDeleteModalInv(inv);
            setDeleteReason('');
            setDeleteResult(null);
            setOpenMenuId(null);
          }}
          className="w-full text-left px-3 py-1.5 hover:bg-red-50 text-red-700 flex items-center gap-2 cursor-pointer"
        >
          <Trash2 className="w-3.5 h-3.5" />
          Request Controlled Deletion
        </button>
      </div>
    );
  }

  return (
    <div className="p-6 max-w-[1440px] mx-auto space-y-5" onClick={() => setOpenMenuId(null)}>
      {/* Institutional Library Header */}
      <div className="bg-[#0B192C] text-white rounded-lg p-5 border border-slate-800 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-xl font-semibold tracking-tight text-white">Investigation Library</h1>
          <p className="text-xs text-slate-300 max-w-2xl">
            Isolated digital fraud and cybercrime case workspaces. Each investigation maintains its own tree, relationship graph, SHA-256 evidence vault, findings, notebook, tasks, takedowns, and SAPS referral packages.
          </p>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          <div className="text-right font-mono tabular-nums text-xs text-slate-300 hidden sm:block pr-3 border-r border-slate-700">
            <div className="text-white font-semibold">{filteredCases.length} Investigations</div>
            <div className="text-[11px] text-cyan-300">
              {filteredCases.filter((i) => i.severity === 'CRITICAL').length} Critical ·{' '}
              {filteredCases.filter((i) => (i.outstanding_takedown_count || 0) > 0).length} Pending Takedowns
            </div>
          </div>
          <button
            onClick={() => setShowWizard(true)}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-[#0B192C] bg-cyan-400 hover:bg-cyan-300 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            New Investigation
          </button>
        </div>
      </div>

      {banner && (
        <div className="px-4 py-2.5 bg-white border border-cyan-300 rounded-md text-xs text-slate-800 flex items-center justify-between">
          <span>{banner}</span>
          <button onClick={() => setBanner(null)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Search, Filter & Display Mode Toolbar */}
      <div className="bg-white border border-slate-200 rounded-lg p-3.5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          {/* Search input with Recent Searches Popover */}
          <div className="relative flex-1 min-w-[260px] max-w-md" onClick={(e) => e.stopPropagation()}>
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              value={search}
              onFocus={() => setShowRecentSearches(true)}
              onBlur={() => {
                if (search.trim().length >= 2) saveRecentSearch(search);
                window.setTimeout(() => setShowRecentSearches(false), 160);
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && search.trim()) {
                  saveRecentSearch(search);
                  setShowRecentSearches(false);
                } else if (e.key === 'Escape') {
                  setShowRecentSearches(false);
                }
              }}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search by name, SAS-2026 ref, tag, or authorised indicator..."
              className="w-full pl-8 pr-7 py-1.5 text-xs border border-slate-300 rounded-md bg-white text-slate-900"
            />
            {search && (
              <button
                type="button"
                onClick={() => setSearch('')}
                aria-label="Clear search"
                className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
            {showRecentSearches && recentSearches.length > 0 && (
              <div className="absolute left-0 right-0 top-full mt-1 z-40 bg-white border border-slate-200 rounded-md shadow-lg py-1.5 text-xs">
                <div className="px-3 py-1 flex items-center justify-between text-[11px] text-slate-500 border-b border-slate-100">
                  <span className="font-semibold inline-flex items-center gap-1">
                    <Clock className="w-3 h-3" />
                    Recent Searches
                  </span>
                  <button
                    type="button"
                    onMouseDown={(e) => {
                      e.preventDefault();
                      clearRecentSearches();
                    }}
                    className="text-slate-400 hover:text-red-700 cursor-pointer"
                  >
                    Clear all
                  </button>
                </div>
                <div className="max-h-48 overflow-y-auto">
                  {recentSearches.map((item) => (
                    <div
                      key={item}
                      className="flex items-center justify-between px-3 py-1.5 hover:bg-slate-50 group/recent"
                    >
                      <button
                        type="button"
                        onMouseDown={(e) => {
                          e.preventDefault();
                          setSearch(item);
                          saveRecentSearch(item);
                          setShowRecentSearches(false);
                        }}
                        className="flex-1 text-left text-slate-700 hover:text-slate-950 truncate cursor-pointer"
                      >
                        {item}
                      </button>
                      <button
                        type="button"
                        onMouseDown={(e) => {
                          e.preventDefault();
                          removeRecentSearch(item);
                        }}
                        aria-label={`Remove ${item}`}
                        className="ml-2 text-slate-300 hover:text-slate-600 cursor-pointer"
                      >
                        <X className="w-3 h-3" />
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* 4 Display Mode Switcher */}
          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg">
            {[
              { id: 'grid', label: 'Card Grid', icon: LayoutGrid },
              { id: 'list', label: 'Compact List', icon: List },
              { id: 'table', label: 'Detailed Table', icon: Table2 },
              { id: 'kanban', label: 'Kanban Board', icon: Columns3 },
            ].map((m) => {
              const Icon = m.icon;
              const active = viewMode === m.id;
              return (
                <button
                  key={m.id}
                  onClick={() => setViewMode(m.id as LibraryViewMode)}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md whitespace-nowrap transition-colors cursor-pointer ${
                    active ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  {m.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* Multi-dimensional Filters */}
        <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-100 text-xs">
          <Filter className="w-3.5 h-3.5 text-slate-400 shrink-0" />
          <select
            value={classFilter}
            onChange={(e) => setClassFilter(e.target.value)}
            className="px-2 py-1 border border-slate-300 rounded bg-white text-slate-700"
          >
            <option value="ALL">All Classifications</option>
            {Object.values(INVESTIGATION_CLASSIFICATIONS).map((c) => (
              <option key={c.code} value={c.code}>
                {c.shortLabel}
              </option>
            ))}
          </select>

          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="px-2 py-1 border border-slate-300 rounded bg-white text-slate-700"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>

          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="px-2 py-1 border border-slate-300 rounded bg-white text-slate-700"
          >
            <option value="ALL">All Statuses</option>
            <option value="OPEN">Open</option>
            <option value="ACTIVE_ANALYSIS">Under investigation</option>
            <option value="REFERRED">Referred to authorities</option>
            <option value="CLOSED">Closed</option>
          </select>

          <select
            value={investigatorFilter}
            onChange={(e) => setInvestigatorFilter(e.target.value)}
            className="px-2 py-1 border border-slate-300 rounded bg-white text-slate-700"
          >
            <option value="ALL">All Investigators</option>
            {users.map((u) => (
              <option key={u.id} value={u.id}>
                {u.full_name}
              </option>
            ))}
          </select>

          <div className="inline-flex items-center gap-1 text-slate-500">
            <span>Created after:</span>
            <input
              type="date"
              value={createdAfter}
              onChange={(e) => setCreatedAfter(e.target.value)}
              className="px-2 py-1 border border-slate-300 rounded bg-white text-slate-700 font-mono"
            />
          </div>

          <select
            value={activityWindowDays}
            onChange={(e) => setActivityWindowDays(e.target.value)}
            className="px-2 py-1 border border-slate-300 rounded bg-white text-slate-700"
          >
            <option value="ALL">Any Activity Date</option>
            <option value="7">Active Last 7 Days</option>
            <option value="30">Active Last 30 Days</option>
            <option value="90">Active Last 90 Days</option>
          </select>

          <select
            value={archivedMode}
            onChange={(e) => setArchivedMode(e.target.value as any)}
            className="px-2 py-1 border border-slate-300 rounded bg-white text-slate-700"
          >
            <option value="ACTIVE">Active Cases</option>
            <option value="ARCHIVED">Archived Only</option>
            <option value="ALL">Active &amp; Archived</option>
          </select>

          <label className="inline-flex items-center gap-1.5 px-2 py-1 text-slate-700 cursor-pointer">
            <input
              type="checkbox"
              checked={outstandingTakedownsOnly}
              onChange={(e) => setOutstandingTakedownsOnly(e.target.checked)}
            />
            Outstanding Takedowns
          </label>

          {viewMode !== 'kanban' && paginatedCases.length > 0 && (
            <label className="inline-flex items-center gap-1.5 px-2 py-1 text-slate-700 cursor-pointer border-l border-slate-200 pl-3">
              <input
                type="checkbox"
                checked={allVisibleSelected}
                onChange={toggleSelectAllVisible}
                className="rounded border-slate-300 text-cyan-700 cursor-pointer"
              />
              <span>Select visible ({paginatedCases.length})</span>
            </label>
          )}

          <div className="ml-auto flex items-center gap-1.5">
            <span className="text-slate-500">Sort:</span>
            <select
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as any)}
              className="px-2 py-1 border border-slate-300 rounded bg-white text-slate-800 font-medium"
            >
              <option value="RECENT">Recent Activity</option>
              <option value="PRIORITY">Priority &amp; Severity</option>
              <option value="CREATED">Newest Created</option>
              <option value="PROGRESS">Milestone Progress</option>
            </select>
          </div>
        </div>
      </div>

      {/* Loading / Empty State / Views */}
      {loading ? (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {[1, 2, 3].map((n) => (
            <div key={n} className="bg-white border border-slate-200 rounded-lg p-5 h-64 animate-pulse space-y-3">
              <div className="h-4 bg-slate-200 rounded w-2/3" />
              <div className="h-3 bg-slate-100 rounded w-1/3" />
              <div className="h-12 bg-slate-100 rounded w-full" />
            </div>
          ))}
        </div>
      ) : filteredCases.length === 0 ? (
        <div className="bg-white border border-slate-200 rounded-lg p-12 text-center space-y-3">
          <div className="w-11 h-11 rounded-lg bg-[#0B192C] text-cyan-400 flex items-center justify-center mx-auto">
            <FolderOpen className="w-5 h-5" />
          </div>
          <h2 className="text-base font-semibold text-slate-900">
            {investigations.length === 0 ? 'No Investigations Registered Yet' : 'No Investigations Match Active Filters'}
          </h2>
          <p className="text-xs text-slate-500 max-w-md mx-auto">
            {investigations.length === 0
              ? 'This SA Shield Investigator workspace is in clean empty-state configuration. Start your first case to automatically generate its case reference, investigation tree, evidence vault, and relationship graph.'
              : 'Adjust your search query, classification, severity, or archived filter to view investigations.'}
          </p>
          <button
            onClick={() => setShowWizard(true)}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-[#0B192C] hover:bg-[#152D4A] rounded-md cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            Create First Investigation
          </button>
        </div>
      ) : (
        <>
          {/* 1. CARD GRID VIEW (Default) */}
          {viewMode === 'grid' && (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
              {paginatedCases.map((inv) => {
                const cat = INVESTIGATION_CLASSIFICATIONS[inv.classification] || INVESTIGATION_CLASSIFICATIONS.OTHER;
                const progress = inv.progress_percent ?? 0;
                const isSelected = selectedIds.has(inv.id);
                return (
                  <article
                    key={inv.id}
                    onClick={() => onOpenInvestigation(inv)}
                    className={`group relative bg-white rounded-lg p-5 flex flex-col justify-between gap-4 transition-colors cursor-pointer border ${
                      isSelected
                        ? 'border-cyan-600 ring-1 ring-cyan-500/40 bg-cyan-50/20'
                        : 'border-slate-200 hover:border-cyan-600'
                    }`}
                  >
                    <div className="space-y-3">
                      {/* Card Header: Multi-select Checkbox + Category Icon + Case Name + Context Menu */}
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex items-start gap-2.5 min-w-0">
                          <label
                            onClick={(e) => e.stopPropagation()}
                            className="pt-1 shrink-0 cursor-pointer"
                            title={isSelected ? 'Deselect investigation' : 'Select investigation for bulk actions'}
                          >
                            <input
                              type="checkbox"
                              checked={isSelected}
                              onChange={() => toggleSelectId(inv.id)}
                              aria-label={`Select ${inv.title}`}
                              className="w-4 h-4 rounded border-slate-300 text-cyan-700 focus:ring-cyan-600 cursor-pointer"
                            />
                          </label>
                          <div
                            className="w-9 h-9 rounded-md flex items-center justify-center shrink-0 border border-slate-200 bg-slate-50"
                            style={{ color: cat.accent }}
                            title={cat.label}
                          >
                            <ClassificationIcon classification={inv.classification} className="w-4 h-4" />
                          </div>
                          <div className="min-w-0">
                            <h2 className="text-sm font-semibold text-slate-900 leading-snug truncate">
                              {inv.title}
                            </h2>
                            <div className="text-[11px] font-mono text-cyan-800 font-medium flex items-center gap-1.5 mt-0.5">
                              <span>{inv.case_ref}</span>
                              {inv.access_level === 'RESTRICTED' && (
                                <span className="inline-flex items-center gap-0.5 text-red-700 font-sans font-semibold">
                                  · <Lock className="w-3 h-3" /> Restricted
                                </span>
                              )}
                              {inv.archived_at && <span className="text-slate-500 font-sans">· Archived</span>}
                            </div>
                          </div>
                        </div>

                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setOpenMenuId(openMenuId === inv.id ? null : inv.id);
                          }}
                          className="p-1 text-slate-400 hover:text-slate-700 rounded hover:bg-slate-100 cursor-pointer shrink-0"
                          aria-label="Investigation actions"
                        >
                          <MoreVertical className="w-4 h-4" />
                        </button>
                      </div>

                      {renderContextMenu(inv)}

                      {/* Unboxed Metadata Line (Zero-Pill Discipline, Color + Readable Text) */}
                      <div className="text-xs flex flex-wrap items-center gap-x-2 gap-y-1 text-slate-600">
                        <span>{cat.shortLabel}</span>
                        <span aria-hidden="true" className="text-slate-300">·</span>
                        <span className={severityTextClass(inv.severity)}>Severity: {inv.severity}</span>
                        <span aria-hidden="true" className="text-slate-300">·</span>
                        <span className={statusTextClass(inv.status)}>{formatCaseStatus(inv.status)}</span>
                      </div>

                      {/* Short Description (Never Victim PII) */}
                      <p className="text-xs text-slate-600 line-clamp-2 leading-relaxed">{inv.summary}</p>

                      {inv.tags && inv.tags.length > 0 && (
                        <div className="text-[11px] font-mono text-cyan-900 flex flex-wrap items-center gap-x-2 gap-y-0.5">
                          <Tag className="w-3 h-3 text-slate-400 shrink-0" />
                          {inv.tags.map((t, idx) => (
                            <React.Fragment key={t}>
                              {idx > 0 && <span className="text-slate-300">·</span>}
                              <span>#{t}</span>
                            </React.Fragment>
                          ))}
                        </div>
                      )}

                      {/* DB-Derived Case Statistics Grid */}
                      <div className="grid grid-cols-2 gap-x-4 gap-y-1.5 pt-2 border-t border-slate-100 text-xs tabular-nums">
                        <div className="flex items-center justify-between">
                          <span className="text-slate-500">Evidence</span>
                          <span className="font-mono font-semibold text-slate-900">{inv.evidence_count ?? 0} items</span>
                        </div>
                        <div className="flex items-center justify-between">
                          <span className="text-slate-500">Indicators</span>
                          <span className="font-mono font-semibold text-slate-900">{inv.indicator_count ?? 0}</span>
                        </div>
                        <div className="flex items-center justify-between">
                          <span className="text-slate-500">Related cases</span>
                          <span className="font-mono font-semibold text-slate-900">{inv.related_cases_count ?? 0}</span>
                        </div>
                        <div className="flex items-center justify-between">
                          <span className="text-slate-500">Takedowns</span>
                          <span className="font-mono font-semibold text-slate-900">{inv.takedown_count ?? 0}</span>
                        </div>
                      </div>

                      {/* Entity Additions Activity Pulse Sparkline */}
                      <div className="flex items-center justify-between gap-2 pt-2 border-t border-slate-100">
                        <span className="text-[11px] text-slate-500 whitespace-nowrap">
                          Entity pulse ({inv.entity_activity_window === 'span' ? 'history' : '14d'})
                        </span>
                        <EntityActivitySparkline
                          points={inv.entity_activity_timeline}
                          totalCount={inv.entity_count ?? 0}
                          recent7dCount={inv.entity_activity_recent_7d ?? 0}
                          windowLabel={inv.entity_activity_window}
                          width={104}
                          height={24}
                        />
                      </div>

                      {/* Milestone-Derived Progress Bar */}
                      <div className="space-y-1">
                        <div className="flex items-center justify-between text-[11px] tabular-nums">
                          <span className="text-slate-500">
                            Progress ({inv.completed_milestones ?? 0}/{inv.applicable_milestones ?? 12} milestones)
                          </span>
                          <span className="font-mono font-semibold text-slate-900">{progress}%</span>
                        </div>
                        <div className="h-1.5 bg-slate-100 rounded-full overflow-hidden">
                          <div
                            className={`h-full transition-all ${
                              progress >= 100 ? 'bg-emerald-600' : progress >= 50 ? 'bg-cyan-600' : 'bg-amber-500'
                            }`}
                            style={{ width: `${progress}%` }}
                          />
                        </div>
                      </div>
                    </div>

                    {/* Footer: Investigator, Hover Quick Actions, Dates & Open CTA */}
                    <div className="pt-3 border-t border-slate-100 space-y-2.5">
                      <div className="flex items-center justify-between text-[11px] text-slate-500">
                        <span className="truncate">Lead: {inv.lead_investigator_name || inv.lead_investigator_id}</span>
                        <span className="font-mono shrink-0">Report: {formatApprovalLabel(inv.report_approval_status)}</span>
                      </div>

                      {/* Hover / Focus Quick Action Buttons */}
                      <div
                        onClick={(e) => e.stopPropagation()}
                        className="flex flex-wrap items-center gap-1.5 opacity-90 sm:opacity-0 sm:group-hover:opacity-100 sm:group-focus-within:opacity-100 transition-opacity"
                      >
                        <button
                          type="button"
                          onClick={() => openEditModal(inv)}
                          className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-slate-700 bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded whitespace-nowrap cursor-pointer"
                        >
                          <Edit3 className="w-3 h-3 text-slate-500" />
                          Edit Details
                        </button>
                        <button
                          type="button"
                          onClick={() => onOpenInvestigation(inv, 'live_report')}
                          className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-cyan-950 bg-cyan-50 hover:bg-cyan-100 border border-cyan-300 rounded whitespace-nowrap cursor-pointer"
                        >
                          <FileText className="w-3 h-3 text-cyan-700" />
                          Open Report
                        </button>
                        <button
                          type="button"
                          onClick={() => onOpenInvestigation(inv, 'report_studio')}
                          className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-slate-700 bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded whitespace-nowrap cursor-pointer"
                        >
                          <FileText className="w-3 h-3 text-slate-500" />
                          PDF Studio
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            handleQuickPatch(
                              inv,
                              { archived: !inv.archived_at },
                              inv.archived_at
                                ? `Restored ${inv.case_ref} from archive.`
                                : `Archived ${inv.case_ref}.`
                            )
                          }
                          className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-slate-700 bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded whitespace-nowrap cursor-pointer"
                        >
                          {inv.archived_at ? (
                            <>
                              <ArchiveRestore className="w-3 h-3 text-emerald-700" />
                              Restore
                            </>
                          ) : (
                            <>
                              <Archive className="w-3 h-3 text-slate-500" />
                              Archive
                            </>
                          )}
                        </button>
                      </div>

                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-mono text-slate-400 tabular-nums">
                          Created {inv.created_at.slice(0, 10)} · Updated {inv.updated_at.slice(0, 10)}
                        </span>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onOpenInvestigation(inv);
                          }}
                          className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-white bg-[#0B192C] hover:bg-[#152D4A] rounded-md whitespace-nowrap shrink-0 cursor-pointer"
                        >
                          Open Investigation
                          <ArrowUpRight className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                  </article>
                );
              })}
            </div>
          )}

          {/* 2. COMPACT LIST VIEW */}
          {viewMode === 'list' && (
            <div className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-200">
              {paginatedCases.map((inv) => {
                const cat = INVESTIGATION_CLASSIFICATIONS[inv.classification] || INVESTIGATION_CLASSIFICATIONS.OTHER;
                const isSelected = selectedIds.has(inv.id);
                return (
                  <div
                    key={inv.id}
                    onClick={() => onOpenInvestigation(inv)}
                    className={`group relative px-4 py-3 flex flex-wrap items-center justify-between gap-4 cursor-pointer transition-colors ${
                      isSelected ? 'bg-cyan-50/40' : 'hover:bg-slate-50'
                    }`}
                  >
                    <div className="flex items-center gap-3 min-w-0 flex-1">
                      <label onClick={(e) => e.stopPropagation()} className="shrink-0 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={isSelected}
                          onChange={() => toggleSelectId(inv.id)}
                          aria-label={`Select ${inv.title}`}
                          className="w-4 h-4 rounded border-slate-300 text-cyan-700 focus:ring-cyan-600 cursor-pointer"
                        />
                      </label>
                      <span style={{ color: cat.accent }} className="shrink-0">
                        <ClassificationIcon classification={inv.classification} className="w-4 h-4" />
                      </span>
                      <div className="min-w-0">
                        <div className="flex items-center gap-2 text-xs">
                          <span className="font-semibold text-slate-900 truncate">{inv.title}</span>
                          <span className="font-mono text-cyan-800 shrink-0">{inv.case_ref}</span>
                          <span className={`shrink-0 ${severityTextClass(inv.severity)}`}>{inv.severity}</span>
                          <span className={`shrink-0 ${statusTextClass(inv.status)}`}>· {formatCaseStatus(inv.status)}</span>
                        </div>
                        <div className="text-[11px] text-slate-500 truncate mt-0.5">{inv.summary}</div>
                      </div>
                    </div>

                    <div className="flex items-center gap-3 text-xs font-mono tabular-nums text-slate-600 shrink-0">
                      <div
                        onClick={(e) => e.stopPropagation()}
                        className="hidden lg:flex items-center gap-1 opacity-0 group-hover:opacity-100 group-focus-within:opacity-100 transition-opacity font-sans"
                      >
                        <button
                          type="button"
                          onClick={() => openEditModal(inv)}
                          className="px-2 py-0.5 text-[11px] text-slate-700 border border-slate-200 bg-white hover:bg-slate-100 rounded cursor-pointer"
                        >
                          Edit
                        </button>
                        <button
                          type="button"
                          onClick={() => onOpenInvestigation(inv, 'live_report')}
                          className="px-2 py-0.5 text-[11px] text-cyan-950 border border-cyan-300 bg-cyan-50 hover:bg-cyan-100 rounded cursor-pointer"
                        >
                          Open Report
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            handleQuickPatch(
                              inv,
                              { archived: !inv.archived_at },
                              inv.archived_at ? `Restored ${inv.case_ref}.` : `Archived ${inv.case_ref}.`
                            )
                          }
                          className="px-2 py-0.5 text-[11px] text-slate-700 border border-slate-200 bg-white hover:bg-slate-100 rounded cursor-pointer"
                        >
                          {inv.archived_at ? 'Restore' : 'Archive'}
                        </button>
                      </div>
                      <div className="hidden md:flex items-center pr-2 border-r border-slate-200">
                        <EntityActivitySparkline
                          points={inv.entity_activity_timeline}
                          totalCount={inv.entity_count ?? 0}
                          recent7dCount={inv.entity_activity_recent_7d ?? 0}
                          windowLabel={inv.entity_activity_window}
                          width={88}
                          height={22}
                          compact
                        />
                      </div>
                      <span>{inv.evidence_count ?? 0} ev</span>
                      <span>{inv.indicator_count ?? 0} IoCs</span>
                      <span>{inv.takedown_count ?? 0} td</span>
                      <span className="font-semibold text-slate-900">{inv.progress_percent ?? 0}%</span>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          setOpenMenuId(openMenuId === inv.id ? null : inv.id);
                        }}
                        className="p-1 text-slate-400 hover:text-slate-700 cursor-pointer"
                      >
                        <MoreVertical className="w-4 h-4" />
                      </button>
                    </div>
                    {renderContextMenu(inv)}
                  </div>
                );
              })}
            </div>
          )}

          {/* 3. DETAILED TABLE VIEW */}
          {viewMode === 'table' && (
            <div className="bg-white border border-slate-200 rounded-lg overflow-x-auto">
              <table className="w-full text-xs text-left border-collapse">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                  <tr>
                    <th className="py-2.5 pl-4 pr-2 w-8">
                      <input
                        type="checkbox"
                        checked={allVisibleSelected}
                        onChange={toggleSelectAllVisible}
                        aria-label="Select all visible investigations"
                        className="w-4 h-4 rounded border-slate-300 text-cyan-700 cursor-pointer"
                      />
                    </th>
                    <th className="py-2.5 px-3 font-semibold">Case Reference &amp; Name</th>
                    <th className="py-2.5 px-3 font-semibold">Classification</th>
                    <th className="py-2.5 px-3 font-semibold">Severity / Priority</th>
                    <th className="py-2.5 px-3 font-semibold">Status</th>
                    <th className="py-2.5 px-3 font-semibold">Investigator</th>
                    <th className="py-2.5 px-3 font-semibold">Entity Activity</th>
                    <th className="py-2.5 px-3 font-semibold text-right">Ev / IoC / Rel / TD</th>
                    <th className="py-2.5 px-3 font-semibold text-right">Progress</th>
                    <th className="py-2.5 px-3 font-semibold">Report</th>
                    <th className="py-2.5 px-3 font-semibold">Updated</th>
                    <th className="py-2.5 px-3 font-semibold text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {paginatedCases.map((inv) => {
                    const cat = INVESTIGATION_CLASSIFICATIONS[inv.classification] || INVESTIGATION_CLASSIFICATIONS.OTHER;
                    const isSelected = selectedIds.has(inv.id);
                    return (
                      <tr
                        key={inv.id}
                        onClick={() => onOpenInvestigation(inv)}
                        className={`cursor-pointer ${isSelected ? 'bg-cyan-50/40' : 'hover:bg-slate-50'}`}
                      >
                        <td className="py-2.5 pl-4 pr-2" onClick={(e) => e.stopPropagation()}>
                          <input
                            type="checkbox"
                            checked={isSelected}
                            onChange={() => toggleSelectId(inv.id)}
                            aria-label={`Select ${inv.title}`}
                            className="w-4 h-4 rounded border-slate-300 text-cyan-700 cursor-pointer"
                          />
                        </td>
                        <td className="py-2.5 px-3">
                          <div className="font-semibold text-slate-900">{inv.title}</div>
                          <div className="font-mono text-[11px] text-cyan-800">{inv.case_ref}</div>
                        </td>
                        <td className="py-2.5 px-3 text-slate-700 whitespace-nowrap">{cat.shortLabel}</td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <span className={severityTextClass(inv.severity)}>{inv.severity}</span>
                          <span className="text-slate-400 font-mono ml-1.5">{inv.priority}</span>
                        </td>
                        <td className={`py-2.5 px-3 whitespace-nowrap ${statusTextClass(inv.status)}`}>
                          {formatCaseStatus(inv.status)}
                        </td>
                        <td className="py-2.5 px-3 text-slate-700 whitespace-nowrap">
                          {inv.lead_investigator_name || inv.lead_investigator_id}
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <EntityActivitySparkline
                            points={inv.entity_activity_timeline}
                            totalCount={inv.entity_count ?? 0}
                            recent7dCount={inv.entity_activity_recent_7d ?? 0}
                            windowLabel={inv.entity_activity_window}
                            width={92}
                            height={22}
                            compact
                          />
                        </td>
                        <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-700 whitespace-nowrap">
                          {inv.evidence_count ?? 0} / {inv.indicator_count ?? 0} / {inv.related_cases_count ?? 0} / {inv.takedown_count ?? 0}
                        </td>
                        <td className="py-2.5 px-3 text-right font-mono tabular-nums font-semibold text-slate-900">
                          {inv.progress_percent ?? 0}%
                        </td>
                        <td className="py-2.5 px-3 text-slate-600 whitespace-nowrap">
                          {formatApprovalLabel(inv.report_approval_status)}
                        </td>
                        <td className="py-2.5 px-3 font-mono tabular-nums text-slate-500 whitespace-nowrap">
                          {inv.updated_at.slice(0, 10)}
                        </td>
                        <td className="py-2.5 px-3 text-right relative">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              setOpenMenuId(openMenuId === inv.id ? null : inv.id);
                            }}
                            className="p-1 text-slate-500 hover:text-slate-900 cursor-pointer"
                          >
                            <MoreVertical className="w-4 h-4" />
                          </button>
                          {renderContextMenu(inv)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {/* 4. KANBAN INVESTIGATION BOARD */}
          {viewMode === 'kanban' && (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4 items-start">
              {KANBAN_COLUMNS.map((col) => {
                const colItems = filteredCases.filter((i) => i.status === col.status);
                return (
                  <div key={col.status} className="bg-slate-100/80 border border-slate-200 rounded-lg p-3 space-y-3">
                    <div className={`pb-2 border-b-2 ${col.accent} flex items-center justify-between`}>
                      <span className="text-xs font-semibold text-slate-900">{col.label}</span>
                      <span className="text-xs font-mono tabular-nums text-slate-600">{colItems.length}</span>
                    </div>
                    <div className="space-y-2.5">
                      {colItems.map((inv) => {
                        const cat = INVESTIGATION_CLASSIFICATIONS[inv.classification] || INVESTIGATION_CLASSIFICATIONS.OTHER;
                        const isSelected = selectedIds.has(inv.id);
                        return (
                          <div
                            key={inv.id}
                            onClick={() => onOpenInvestigation(inv)}
                            className={`bg-white border rounded-md p-3.5 space-y-2 cursor-pointer transition-colors ${
                              isSelected ? 'border-cyan-600 ring-2 ring-cyan-500/20' : 'border-slate-200 hover:border-cyan-600'
                            }`}
                          >
                            <div className="flex items-start justify-between gap-2">
                              <div className="flex items-start gap-2 min-w-0">
                                <input
                                  type="checkbox"
                                  checked={isSelected}
                                  onClick={(e) => e.stopPropagation()}
                                  onChange={() => toggleSelectId(inv.id)}
                                  aria-label={`Select ${inv.case_ref} for bulk operations`}
                                  className="mt-0.5 rounded border-slate-300 text-cyan-700 focus:ring-cyan-500 cursor-pointer shrink-0"
                                />
                                <div className="min-w-0">
                                  <div className="text-xs font-semibold text-slate-900 truncate">{inv.title}</div>
                                  <div className="text-[11px] font-mono text-cyan-800">{inv.case_ref}</div>
                                </div>
                              </div>
                              <span className={`text-[11px] shrink-0 ${severityTextClass(inv.severity)}`}>{inv.severity}</span>
                            </div>
                            <div className="text-[11px] text-slate-500 flex items-center gap-1.5">
                              <span style={{ color: cat.accent }}>
                                <ClassificationIcon classification={inv.classification} className="w-3.5 h-3.5" />
                              </span>
                              <span>{cat.shortLabel}</span>
                              <span>·</span>
                              <span className="font-mono tabular-nums">{inv.progress_percent ?? 0}%</span>
                            </div>
                            <div className="flex items-center justify-between pt-2 border-t border-slate-100 text-[11px] gap-2">
                              <div className="flex items-center gap-2 min-w-0">
                                <EntityActivitySparkline
                                  points={inv.entity_activity_timeline}
                                  totalCount={inv.entity_count ?? 0}
                                  recent7dCount={inv.entity_activity_recent_7d ?? 0}
                                  windowLabel={inv.entity_activity_window}
                                  width={64}
                                  height={18}
                                  showMetric={false}
                                  compact
                                />
                                <span className="font-mono text-slate-500 whitespace-nowrap">
                                  {inv.evidence_count ?? 0} ev · {inv.indicator_count ?? 0} IoCs
                                </span>
                              </div>
                              <select
                                value={inv.status}
                                onClick={(e) => e.stopPropagation()}
                                onChange={(e) =>
                                  handleQuickPatch(
                                    inv,
                                    { status: e.target.value },
                                    `Moved ${inv.case_ref} to ${formatCaseStatus(e.target.value)}.`
                                  )
                                }
                                className="px-1.5 py-0.5 border border-slate-200 rounded bg-slate-50 text-[11px] text-slate-700"
                              >
                                <option value="OPEN">Open</option>
                                <option value="ACTIVE_ANALYSIS">Investigating</option>
                                <option value="REFERRED">Referred</option>
                                <option value="CLOSED">Closed</option>
                              </select>
                            </div>
                          </div>
                        );
                      })}
                      {colItems.length === 0 && (
                        <div className="text-center py-6 text-[11px] text-slate-400">No cases in this stage.</div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {/* Pagination Footer (Grid, List, Table) */}
          {viewMode !== 'kanban' && (
            <div className="flex flex-wrap items-center justify-between gap-3 pt-2 text-xs text-slate-600">
              <div className="flex items-center gap-2 font-mono tabular-nums">
                <span>
                  Showing {(page - 1) * pageSize + 1}–{Math.min(page * pageSize, filteredCases.length)} of {filteredCases.length}
                </span>
                <select
                  value={pageSize}
                  onChange={(e) => {
                    setPageSize(Number(e.target.value));
                    setPage(1);
                  }}
                  className="px-2 py-1 border border-slate-300 rounded bg-white text-xs"
                >
                  <option value={6}>6 / page</option>
                  <option value={12}>12 / page</option>
                  <option value={24}>24 / page</option>
                </select>
              </div>
              <div className="flex items-center gap-1.5">
                <button
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="inline-flex items-center gap-1 px-2.5 py-1 border border-slate-300 rounded bg-white hover:bg-slate-50 disabled:opacity-40 cursor-pointer"
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                  Prev
                </button>
                <span className="px-2 font-mono tabular-nums">
                  Page {page} of {totalPages}
                </span>
                <button
                  disabled={page >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  className="inline-flex items-center gap-1 px-2.5 py-1 border border-slate-300 rounded bg-white hover:bg-slate-50 disabled:opacity-40 cursor-pointer"
                >
                  Next
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          )}
        </>
      )}

      {/* 5-Step Create New Investigation Wizard */}
      {showWizard && (
        <NewInvestigationWizard
          users={users}
          activeUser={activeUser}
          onClose={() => setShowWizard(false)}
          onCreated={(created) => {
            setShowWizard(false);
            onGlobalRefresh();
            onOpenInvestigation(created);
          }}
        />
      )}

      {/* Edit / Rename / Reassign Investigation Modal */}
      {editModalInv && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4" onClick={(e) => e.stopPropagation()}>
          <form onSubmit={handleSaveEdit} className="bg-white border border-slate-200 rounded-lg w-full max-w-lg p-6 space-y-4 shadow-xl text-xs">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">Edit Investigation Details</h3>
                <p className="text-[11px] font-mono text-slate-500">
                  {editModalInv.case_ref} · Immutable ID {editModalInv.id} preserved on rename
                </p>
              </div>
              <button type="button" onClick={() => setEditModalInv(null)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Investigation Name</label>
              <input
                required
                value={editForm.title}
                onChange={(e) => setEditForm({ ...editForm, title: e.target.value })}
                className="w-full px-3 py-2 border border-slate-300 rounded-md"
              />
            </div>
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Short Description</label>
              <textarea
                rows={2}
                value={editForm.summary}
                onChange={(e) => setEditForm({ ...editForm, summary: e.target.value })}
                className="w-full px-3 py-2 border border-slate-300 rounded-md"
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Classification</label>
                <select
                  value={editForm.classification}
                  onChange={(e) => setEditForm({ ...editForm, classification: e.target.value as InvestigationClassification })}
                  className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
                >
                  {Object.values(INVESTIGATION_CLASSIFICATIONS).map((c) => (
                    <option key={c.code} value={c.code}>{c.shortLabel}</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Assigned Investigator</label>
                <select
                  value={editForm.lead_investigator_id}
                  onChange={(e) => setEditForm({ ...editForm, lead_investigator_id: e.target.value })}
                  className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
                >
                  {users.map((u) => (
                    <option key={u.id} value={u.id}>{u.full_name}</option>
                  ))}
                </select>
              </div>
            </div>
            <div className="grid grid-cols-3 gap-3">
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Severity</label>
                <select
                  value={editForm.severity}
                  onChange={(e) => setEditForm({ ...editForm, severity: e.target.value as SeverityLevel })}
                  className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
                >
                  <option value="CRITICAL">Critical</option>
                  <option value="HIGH">High</option>
                  <option value="MEDIUM">Medium</option>
                  <option value="LOW">Low</option>
                </select>
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Priority</label>
                <select
                  value={editForm.priority}
                  onChange={(e) => setEditForm({ ...editForm, priority: e.target.value as PriorityLevel })}
                  className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
                >
                  <option value="P1">P1</option>
                  <option value="P2">P2</option>
                  <option value="P3">P3</option>
                  <option value="P4">P4</option>
                </select>
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Status</label>
                <select
                  value={editForm.status}
                  onChange={(e) => setEditForm({ ...editForm, status: e.target.value as Investigation['status'] })}
                  className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
                >
                  <option value="OPEN">Open</option>
                  <option value="ACTIVE_ANALYSIS">Under investigation</option>
                  <option value="REFERRED">Referred</option>
                  <option value="CLOSED">Closed</option>
                </select>
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2 border-t border-slate-200">
              <button type="button" onClick={() => setEditModalInv(null)} className="px-3.5 py-1.5 border border-slate-300 rounded-md cursor-pointer">
                Cancel
              </button>
              <button type="submit" className="px-4 py-1.5 font-medium text-white bg-[#0B192C] rounded-md cursor-pointer">
                Save Changes
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Link Related Investigation Modal */}
      {linkModalInv && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4" onClick={(e) => e.stopPropagation()}>
          <form onSubmit={handleLinkCases} className="bg-white border border-slate-200 rounded-lg w-full max-w-md p-6 space-y-4 shadow-xl text-xs">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <h3 className="text-sm font-semibold text-slate-900">Link Related Investigation</h3>
              <button type="button" onClick={() => setLinkModalInv(null)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <p className="text-slate-600">
              Source case: <span className="font-semibold text-slate-900">{linkModalInv.title}</span> ({linkModalInv.case_ref})
            </p>
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Target Authorised Investigation *</label>
              <select
                required
                value={linkTargetId}
                onChange={(e) => setLinkTargetId(e.target.value)}
                className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
              >
                <option value="">Select investigation...</option>
                {investigations
                  .filter((i) => i.id !== linkModalInv.id)
                  .map((i) => (
                    <option key={i.id} value={i.id}>
                      {i.case_ref} — {i.title}
                    </option>
                  ))}
              </select>
            </div>
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Analytical Rationale</label>
              <textarea
                rows={2}
                value={linkNotes}
                onChange={(e) => setLinkNotes(e.target.value)}
                placeholder="Document shared indicator or modus operandi basis (without assuming common criminal ownership)..."
                className="w-full px-3 py-2 border border-slate-300 rounded-md"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2 border-t border-slate-200">
              <button type="button" onClick={() => setLinkModalInv(null)} className="px-3.5 py-1.5 border border-slate-300 rounded-md cursor-pointer">
                Cancel
              </button>
              <button type="submit" className="px-4 py-1.5 font-medium text-white bg-[#0B192C] rounded-md cursor-pointer">
                Link Investigations
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Controlled Deletion Governance Modal */}
      {deleteModalInv && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4" onClick={(e) => e.stopPropagation()}>
          <form onSubmit={handleRequestDeletion} className="bg-white border border-slate-200 rounded-lg w-full max-w-md p-6 space-y-4 shadow-xl text-xs">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <div className="flex items-center gap-2 text-red-700 font-semibold text-sm">
                <ShieldAlert className="w-4 h-4" />
                Request Controlled Deletion
              </div>
              <button type="button" onClick={() => setDeleteModalInv(null)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <p className="text-slate-600 leading-relaxed">
              Permanent deletion of <span className="font-mono font-semibold text-slate-900">{deleteModalInv.case_ref}</span> is subject to SA Shield evidentiary preservation rules, retention dates ({deleteModalInv.retention_until || 'standard 24-month policy'}), and active legal holds.
            </p>
            {deleteResult ? (
              <div className="p-3.5 bg-amber-50 border border-amber-200 rounded-md space-y-2 text-amber-950">
                <div className="font-semibold">{deleteResult.message}</div>
                {deleteResult.blocks && deleteResult.blocks.length > 0 && (
                  <ul className="list-disc pl-4 space-y-1 text-[11px]">
                    {deleteResult.blocks.map((b, i) => (
                      <li key={i}>{b}</li>
                    ))}
                  </ul>
                )}
                <div className="pt-2 flex justify-end">
                  <button
                    type="button"
                    onClick={() => setDeleteModalInv(null)}
                    className="px-3.5 py-1.5 bg-[#0B192C] text-white rounded-md cursor-pointer"
                  >
                    Close
                  </button>
                </div>
              </div>
            ) : (
              <>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Governance Justification *</label>
                  <textarea
                    required
                    rows={3}
                    value={deleteReason}
                    onChange={(e) => setDeleteReason(e.target.value)}
                    placeholder="State formal reason for controlled deletion request (logged to SHA-256 audit chain)..."
                    className="w-full px-3 py-2 border border-slate-300 rounded-md"
                  />
                </div>
                <div className="flex justify-end gap-2 pt-2 border-t border-slate-200">
                  <button type="button" onClick={() => setDeleteModalInv(null)} className="px-3.5 py-1.5 border border-slate-300 rounded-md cursor-pointer">
                    Cancel
                  </button>
                  <button type="submit" className="px-4 py-1.5 font-medium text-white bg-red-700 hover:bg-red-800 rounded-md cursor-pointer">
                    Submit Governance Request
                  </button>
                </div>
              </>
            )}
          </form>
        </div>
      )}

      {/* Persistent Bulk Operations Action Bar */}
      {selectedIds.size > 0 && (
        <div className="fixed bottom-4 left-1/2 -translate-x-1/2 lg:left-[calc(50%+7.5rem)] z-40 w-[min(94vw,980px)] bg-[#0B192C] text-slate-100 border border-cyan-500/40 rounded-lg shadow-2xl px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex items-center gap-3">
            <span className="font-mono font-semibold text-cyan-300 tabular-nums">
              {selectedIds.size} selected
            </span>
            <span className="text-slate-600">·</span>
            <button
              type="button"
              onClick={toggleSelectAllVisible}
              className="text-slate-300 hover:text-white underline cursor-pointer whitespace-nowrap"
            >
              {allVisibleSelected ? 'Deselect visible' : `Select all visible (${paginatedCases.length})`}
            </button>
            <button
              type="button"
              onClick={clearSelection}
              className="text-slate-400 hover:text-white cursor-pointer whitespace-nowrap"
            >
              Clear
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Archive / Restore Selected */}
            <button
              type="button"
              disabled={bulkBusy}
              onClick={() => handleBulkAction(allSelectedAreArchived ? 'restore' : 'archive')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 font-medium whitespace-nowrap disabled:opacity-50 cursor-pointer"
            >
              {allSelectedAreArchived ? (
                <>
                  <ArchiveRestore className="w-3.5 h-3.5 text-emerald-400" />
                  Restore Selected
                </>
              ) : (
                <>
                  <Archive className="w-3.5 h-3.5 text-amber-400" />
                  Archive Selected
                </>
              )}
            </button>

            {/* Assign Selected to Investigator */}
            <div className="inline-flex items-center gap-1 bg-slate-900 border border-slate-700 rounded p-0.5">
              <select
                value={bulkAssigneeId}
                onChange={(e) => setBulkAssigneeId(e.target.value)}
                aria-label="Assign selected investigations to investigator"
                className="bg-transparent text-slate-100 text-xs px-2 py-1 focus:outline-none"
              >
                {users.map((u) => (
                  <option key={u.id} value={u.id} className="text-slate-900">
                    {u.full_name}
                  </option>
                ))}
              </select>
              <button
                type="button"
                disabled={bulkBusy}
                onClick={() => handleBulkAction('assign')}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold whitespace-nowrap disabled:opacity-50 cursor-pointer"
              >
                <UserCheck className="w-3.5 h-3.5" />
                Assign Selected
              </button>
            </div>

            {selectedIds.size >= 2 && (
              <button
                type="button"
                onClick={() => {
                  setParentInvestigationId(Array.from(selectedIds)[0]);
                  setMergeTitle('');
                  setShowMergeModal(true);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-white font-medium whitespace-nowrap cursor-pointer"
              >
                <GitBranch className="w-3.5 h-3.5" />
                Merge Cases ({selectedIds.size})
              </button>
            )}

            {/* Bulk Tagging (Add / Remove Labels) */}
            <div className="inline-flex items-center gap-1 bg-slate-900 border border-slate-700 rounded p-0.5">
              <Tag className="w-3.5 h-3.5 text-cyan-400 ml-1.5 shrink-0" />
              <input
                type="text"
                value={bulkTagInput}
                onChange={(e) => setBulkTagInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault();
                    handleBulkAction('add_tags');
                  }
                }}
                placeholder="tag1, tag2..."
                aria-label="Bulk tags comma separated"
                className="bg-transparent text-slate-100 placeholder:text-slate-500 text-xs px-1.5 py-1 w-28 focus:outline-none"
              />
              <button
                type="button"
                disabled={bulkBusy || !bulkTagInput.trim()}
                onClick={() => handleBulkAction('add_tags')}
                className="px-2 py-1 rounded bg-slate-800 hover:bg-cyan-500/20 text-cyan-300 font-medium whitespace-nowrap disabled:opacity-40 cursor-pointer"
                title="Add tags to selected investigations"
              >
                + Tag
              </button>
              <button
                type="button"
                disabled={bulkBusy || !bulkTagInput.trim()}
                onClick={() => handleBulkAction('remove_tags')}
                className="px-2 py-1 rounded bg-slate-800 hover:bg-red-500/20 text-red-300 font-medium whitespace-nowrap disabled:opacity-40 cursor-pointer"
                title="Remove tags from selected investigations"
              >
                − Tag
              </button>
            </div>

            {/* Export Consolidated SAPS Referral PDF Package */}
            <button
              type="button"
              disabled={bulkBusy || sapsExporting}
              onClick={openSapsPdfModal}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-white font-semibold whitespace-nowrap disabled:opacity-50 cursor-pointer shadow-sm"
            >
              <Scale className="w-3.5 h-3.5" />
              Export SAPS PDF Package
            </button>

            {/* Bulk Export Metadata */}
            <button
              type="button"
              disabled={bulkBusy}
              onClick={() => handleBulkExport('csv')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 font-medium whitespace-nowrap disabled:opacity-50 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" />
              CSV
            </button>
            <button
              type="button"
              disabled={bulkBusy}
              onClick={() => handleBulkExport('json')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 font-medium whitespace-nowrap disabled:opacity-50 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" />
              JSON
            </button>
          </div>
        </div>
      )}

      {/* Consolidated SAPS Referral PDF Package Export Modal */}
      {showSapsPdfModal && (
        <div
          className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4"
          onClick={() => !sapsExporting && setShowSapsPdfModal(false)}
        >
          <form
            onSubmit={handleExportBulkSapsPdf}
            onClick={(e) => e.stopPropagation()}
            className="bg-white border border-slate-200 rounded-lg w-full max-w-lg p-6 space-y-4 shadow-2xl text-xs"
          >
            <div className="flex items-start justify-between border-b border-slate-200 pb-3">
              <div className="flex items-start gap-2.5">
                <div className="p-2 rounded-md bg-emerald-50 border border-emerald-200 text-emerald-700 shrink-0">
                  <Scale className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-slate-900">
                    Export Comprehensive SAPS Referral PDF Package
                  </h3>
                  <p className="text-[11px] text-slate-500 mt-0.5">
                    Compiles {selectedInvestigations.length} selected investigation{selectedInvestigations.length === 1 ? '' : 's'} into a single courtroom-ready PDF dossier with cross-case shared indicators and SHA-256 evidence registers.
                  </p>
                </div>
              </div>
              <button
                type="button"
                disabled={sapsExporting}
                onClick={() => setShowSapsPdfModal(false)}
                className="text-slate-400 hover:text-slate-700 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Selected Cases Preview */}
            <div className="bg-slate-50 border border-slate-200 rounded-md p-3 space-y-1.5 max-h-28 overflow-y-auto">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                Bundled Investigations ({selectedInvestigations.length})
              </div>
              <div className="flex flex-wrap gap-1.5">
                {selectedInvestigations.map((inv) => (
                  <span
                    key={inv.id}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-white border border-slate-200 font-mono text-[10px] text-slate-800"
                  >
                    <span className="text-cyan-800 font-semibold">{inv.case_ref}</span>
                    <span className="text-slate-400">·</span>
                    <span className="truncate max-w-[140px]">{inv.title}</span>
                  </span>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block font-semibold text-slate-700 mb-1">SAPS Station / Unit</label>
                <input
                  required
                  value={sapsStation}
                  onChange={(e) => setSapsStation(e.target.value)}
                  className="w-full px-3 py-2 border border-slate-300 rounded-md"
                />
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Recipient Authority</label>
                <input
                  required
                  value={sapsRecipientUnit}
                  onChange={(e) => setSapsRecipientUnit(e.target.value)}
                  className="w-full px-3 py-2 border border-slate-300 rounded-md"
                />
              </div>
            </div>

            <div>
              <label className="block font-semibold text-slate-700 mb-1">Disclosure Purpose</label>
              <input
                required
                value={sapsPurpose}
                onChange={(e) => setSapsPurpose(e.target.value)}
                className="w-full px-3 py-2 border border-slate-300 rounded-md"
              />
            </div>

            <div>
              <label className="block font-semibold text-slate-700 mb-1">POPIA Redaction Profile</label>
              <select
                value={sapsRedactionProfileId}
                onChange={(e) => setSapsRedactionProfileId(e.target.value)}
                className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
              >
                {sapsProfiles.length > 0 ? (
                  sapsProfiles.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} {p.redaction_mode ? `(${p.redaction_mode})` : ''}
                    </option>
                  ))
                ) : (
                  <option value="red-saps">SAPS / Hawks Law Enforcement Referral</option>
                )}
              </select>
            </div>

            <label className="flex items-start gap-2.5 p-3 rounded-md bg-cyan-50/70 border border-cyan-200 cursor-pointer">
              <input
                type="checkbox"
                checked={sapsBlurPii}
                onChange={(e) => setSapsBlurPii(e.target.checked)}
                className="mt-0.5 rounded border-cyan-400 text-cyan-700 focus:ring-cyan-500"
              />
              <div>
                <div className="font-semibold text-cyan-950 flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5 text-cyan-700" />
                  Obscure Personal Information (POPIA Redaction)
                </div>
                <p className="text-[11px] text-cyan-900/80 mt-0.5">
                  Strips victim names, phone numbers, email addresses, and personal IDs from narratives and entity tables inside the exported PDF.
                </p>
              </div>
            </label>

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-200">
              <button
                type="button"
                disabled={sapsExporting}
                onClick={() => setShowSapsPdfModal(false)}
                className="px-3.5 py-1.5 border border-slate-300 rounded-md text-slate-700 hover:bg-slate-50 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={sapsExporting}
                className="inline-flex items-center gap-1.5 px-4 py-1.5 font-semibold text-white bg-emerald-700 hover:bg-emerald-800 rounded-md disabled:opacity-50 cursor-pointer"
              >
                <FileText className="w-3.5 h-3.5" />
                {sapsExporting ? 'Compiling SAPS PDF...' : 'Download SAPS PDF Package'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Merge Investigations Modal */}
      {showMergeModal && (
        <div className="fixed inset-0 z-50 bg-slate-900/55 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg max-w-lg w-full p-6 space-y-4 shadow-xl">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <h3 className="text-base font-semibold text-slate-900 flex items-center gap-2">
                <GitBranch className="w-4 h-4 text-cyan-700" />
                Merge {selectedIds.size} Investigations into Parent Case
              </h3>
              <button
                onClick={() => setShowMergeModal(false)}
                className="text-slate-400 hover:text-slate-700 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form
              onSubmit={async (e) => {
                e.preventDefault();
                setMerging(true);
                try {
                  await apiFetch('/api/investigations/merge', {
                    method: 'POST',
                    body: JSON.stringify({
                      parent_investigation_id: parentInvestigationId,
                      investigation_ids: Array.from(selectedIds),
                      merge_title: mergeTitle,
                    }),
                  });
                  setShowMergeModal(false);
                  clearSelection();
                  setBanner(`Successfully merged ${selectedIds.size} investigations into parent case.`);
                  onGlobalRefresh();
                } catch (err: any) {
                  setBanner(err.message || 'Failed to merge investigations.');
                } finally {
                  setMerging(false);
                }
              }}
              className="space-y-4 text-xs"
            >
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Target Parent Case</label>
                <select
                  value={parentInvestigationId}
                  onChange={(e) => setParentInvestigationId(e.target.value)}
                  className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white text-slate-900 font-mono text-xs"
                >
                  {Array.from(selectedIds).map((id) => {
                    const inv = investigations.find((i) => i.id === id);
                    return (
                      <option key={id} value={id}>
                        {inv?.case_ref} — {inv?.title}
                      </option>
                    );
                  })}
                </select>
                <p className="text-[11px] text-slate-500 mt-1">
                  All entities, evidence items, findings, timeline events, and notes from the other selected cases will be migrated to this parent case.
                </p>
              </div>

              <div>
                <label className="block font-semibold text-slate-700 mb-1">Updated Parent Title (Optional)</label>
                <input
                  type="text"
                  placeholder="Leave blank to keep parent title, or enter consolidated title"
                  value={mergeTitle}
                  onChange={(e) => setMergeTitle(e.target.value)}
                  className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white text-slate-900"
                />
              </div>

              <div className="flex justify-end gap-2 pt-3 border-t border-slate-200">
                <button
                  type="button"
                  disabled={merging}
                  onClick={() => setShowMergeModal(false)}
                  className="px-3.5 py-1.5 border border-slate-300 rounded-md text-slate-700 hover:bg-slate-50 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={merging}
                  className="px-4 py-1.5 font-semibold text-white bg-[#0B192C] hover:bg-[#13294B] rounded-md disabled:opacity-50 cursor-pointer"
                >
                  {merging ? 'Merging Cases...' : 'Confirm & Merge Cases'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

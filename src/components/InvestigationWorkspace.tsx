import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  BookOpen,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Crosshair,
  Download,
  Edit3,
  FileArchive,
  FileCheck,
  FileText,
  FileUp,
  Flag,
  FolderTree,
  GitBranch,
  Globe,
  History,
  Landmark,
  Link2,
  ListChecks,
  Lock,
  Mail,
  MessageSquare,
  PanelLeftClose,
  PanelLeftOpen,
  PanelRightClose,
  PanelRightOpen,
  Plus,
  Save,
  Scale,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Star,
  Terminal,
  X,
} from 'lucide-react';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { apiDownload, apiFetch, getApiHeaders } from '../lib/api';
import {
  BookmarkTargetType,
  ConfidenceLevel,
  ENTITY_TYPE_CATALOG,
  EmailAnalysisRecord,
  EnrichmentRecord,
  EntityRelationship,
  EntityTypeCode,
  EvidenceAITagSuggestion,
  EvidenceItem,
  ExportJob,
  INVESTIGATION_CLASSIFICATIONS,
  Investigation,
  InvestigationBookmark,
  InvestigationClassification,
  InvestigationEntity,
  InvestigationFinding,
  InvestigationMilestone,
  InvestigationQuickNote,
  InvestigationTask,
  InvestigatorUser,
  LawEnforcementReferral,
  MessagingAnalysisRecord,
  NotebookEntry,
  RelatedInvestigationSummary,
  ReportSnapshotSummary,
  TakedownRequest,
  TimelineEvent,
  VerificationStatus,
  WatchlistItem,
} from '../types/investigation';
import { EmailAnalyserTab, MessagingAnalyserTab } from './EmailMessagingAnalysers';
import { EnrichmentPanel } from './EnrichmentPanel';
import { EntityIcon } from './EntityIcon';
import { EntityIntelligenceInspector } from './EntityIntelligenceInspector';
import { EvidenceCaptureWorkspace } from './EvidenceCaptureWorkspace';
import { InteractiveCaseReportView } from './InteractiveCaseReportView';
import { InvestigationTimelineView } from './InvestigationTimelineView';
import {
  GuidedTakedownTab,
  ReportStudioTab,
  SapsReferralWizardTab,
} from './ReportStudioAndWizards';
import {
  ClassificationIcon,
  formatCaseStatus,
  severityDarkTextClass,
  severityTextClass,
  statusTextClass,
} from './SAShieldLogo';
import { HighlightText, countHighlightMatches } from './HighlightText';
import { BlurrableField, SensitiveText, SensitiveValue } from './SensitiveValue';
import { WorkspaceExportCentre } from './WorkspaceExportCentre';
import {
  InvestigationTasksTab,
  InvestigatorNotebookTab,
  MilestonesPanel,
} from './WorkspaceNotebookTasks';
import { OsintAnalystNotebookTab } from './OsintAnalystNotebookTab';
import {
  BookmarksTabView,
  QuickNotesRightPanelSection,
  QuickTasksRightPanelSection,
} from './WorkspaceBookmarksAndQuickNotes';

const MappingWorkspace = React.lazy(() =>
  import('./MappingWorkspace').then((m) => ({ default: m.MappingWorkspace }))
);

export type WorkspaceTabId =
  | 'overview'
  | 'bookmarks'
  | 'live_report'
  | 'incident'
  | 'tree'
  | 'mapping'
  | 'evidence'
  | 'email'
  | 'messaging'
  | 'infrastructure'
  | 'financial'
  | 'iocs'
  | 'timeline'
  | 'notebook'
  | 'osint_notebook'
  | 'findings'
  | 'tasks'
  | 'related'
  | 'takedowns'
  | 'referrals'
  | 'report_studio'
  | 'exports'
  | 'audit';

interface WorkspacePayload {
  investigation: Investigation;
  entities: InvestigationEntity[];
  relationships: EntityRelationship[];
  evidence: EvidenceItem[];
  findings: InvestigationFinding[];
  timeline: TimelineEvent[];
  takedowns: TakedownRequest[];
  referrals: LawEnforcementReferral[];
  exports: ExportJob[];
  milestones: InvestigationMilestone[];
  progress: { progress_percent: number; completed_milestones: number; applicable_milestones: number };
  notebookEntries: NotebookEntry[];
  osintAnalystNotebook: any[];
  tasks: InvestigationTask[];
  relatedInvestigations: RelatedInvestigationSummary[];
  enrichmentRecords?: EnrichmentRecord[];
  emailAnalyses?: EmailAnalysisRecord[];
  messagingAnalyses?: MessagingAnalysisRecord[];
  reportSnapshots?: ReportSnapshotSummary[];
  watchlist?: WatchlistItem[];
  bookmarks?: InvestigationBookmark[];
  quickNotes?: InvestigationQuickNote[];
  audit: {
    id: string;
    actor_name: string;
    action: string;
    target_type: string;
    target_id: string;
    details: string;
    created_at: string;
    entry_hash: string;
  }[];
}

interface Props {
  caseIdentifier: string;
  initialTab?: string;
  highlightTerm?: string;
  targetEntityId?: string;
  onClearHighlight?: () => void;
  users: InvestigatorUser[];
  activeUser: InvestigatorUser | null;
  refreshKey: number;
  onBackToLibrary: () => void;
  onOpenRelatedInvestigation: (caseRefOrId: string) => void;
  onOpenTakedownPrefill: (entity: InvestigationEntity) => void;
  onGlobalRefresh: () => void;
}

type InspectorSelection =
  | { kind: 'entity'; item: InvestigationEntity }
  | { kind: 'evidence'; item: EvidenceItem }
  | { kind: 'finding'; item: InvestigationFinding }
  | null;

const OPTIONAL_MODULE_IDS: WorkspaceTabId[] = ['email', 'messaging', 'infrastructure', 'financial'];

function getDefaultOptionalModules(classification: InvestigationClassification): WorkspaceTabId[] {
  switch (classification) {
    case 'PHISHING':
    case 'BEC_FRAUD':
      return ['email', 'infrastructure', 'financial'];
    case 'SMISHING':
    case 'WHATSAPP_SCAM':
      return ['messaging', 'infrastructure'];
    case 'CRYPTO_SCAM':
    case 'INVESTMENT_FRAUD':
    case 'MARKETPLACE_SCAM':
      return ['financial', 'messaging', 'infrastructure'];
    case 'IMPERSONATION':
    case 'OTHER':
    default:
      return ['email', 'messaging', 'infrastructure', 'financial'];
  }
}

function normalizeInitialTab(raw?: string): WorkspaceTabId {
  if (!raw) return 'overview';
  if (raw === 'reports') return 'report_studio';
  if (raw === 'technical') return 'infrastructure';
  if (raw === 'communications') return 'messaging';
  return WORKSPACE_TABS.some((t) => t.id === raw) ? (raw as WorkspaceTabId) : 'overview';
}

const WORKSPACE_TABS: {
  id: WorkspaceTabId;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  optional?: boolean;
}[] = [
  { id: 'overview', label: 'Investigation Overview', icon: Shield },
  { id: 'bookmarks', label: 'Bookmarks', icon: Star },
  { id: 'live_report', label: 'Live Report (Blur Mode)', icon: FileText },
  { id: 'incident', label: 'Incident Details', icon: FileText },
  { id: 'tree', label: 'Investigation Tree', icon: FolderTree },
  { id: 'mapping', label: 'Visual Intelligence Map', icon: GitBranch },
  { id: 'evidence', label: 'Evidence Vault', icon: FileArchive },
  { id: 'email', label: 'Email Analysis', icon: Mail, optional: true },
  { id: 'messaging', label: 'SMS & Messaging Analysis', icon: MessageSquare, optional: true },
  { id: 'infrastructure', label: 'Domain & Infrastructure Intel', icon: Server, optional: true },
  { id: 'financial', label: 'Financial Intelligence', icon: Landmark, optional: true },
  { id: 'iocs', label: 'Indicators of Compromise', icon: Crosshair },
  { id: 'timeline', label: 'Investigation Timeline', icon: Clock },
  { id: 'notebook', label: 'Investigator Notebook', icon: BookOpen },
  { id: 'osint_notebook', label: 'OSINT Analyst Notebook', icon: Terminal },
  { id: 'findings', label: 'Findings', icon: FileCheck },
  { id: 'tasks', label: 'Tasks', icon: ListChecks },
  { id: 'related', label: 'Related Investigations', icon: Link2 },
  { id: 'takedowns', label: 'Takedown Centre', icon: Flag },
  { id: 'referrals', label: 'SAPS Referrals', icon: ShieldCheck },
  { id: 'report_studio', label: 'Report Studio', icon: Scale },
  { id: 'exports', label: 'Export Centre', icon: Download },
  { id: 'audit', label: 'Audit History', icon: History },
];

const TECHNICAL_ENTITY_TYPES: EntityTypeCode[] = [
  'domain',
  'subdomain',
  'url',
  'ip_address',
  'autonomous_system',
  'hosting_provider',
  'registrar',
  'dns_record',
  'nameserver',
  'tls_certificate',
];

const COMMUNICATION_ENTITY_TYPES: EntityTypeCode[] = [
  'email_address',
  'telephone_number',
  'sms_message',
  'whatsapp_account',
  'telegram_account',
  'social_media_account',
];

const FINANCIAL_ENTITY_TYPES: EntityTypeCode[] = [
  'bank_account',
  'crypto_wallet',
  'financial_transaction',
];

function formatZar(amount: number) {
  return `R ${Number(amount || 0).toLocaleString('en-ZA', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function formatDateTime(iso?: string | null) {
  if (!iso) return '—';
  return iso.slice(0, 16).replace('T', ' ') + ' UTC';
}

export function InvestigationWorkspace({
  caseIdentifier,
  initialTab,
  highlightTerm,
  targetEntityId,
  onClearHighlight,
  users,
  activeUser,
  refreshKey,
  onBackToLibrary,
  onOpenRelatedInvestigation,
  onOpenTakedownPrefill,
  onGlobalRefresh,
}: Props) {
  const validInitialTab: WorkspaceTabId = normalizeInitialTab(initialTab);
  const activeHighlight = (highlightTerm || '').trim();

  const [data, setData] = useState<WorkspacePayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<WorkspaceTabId>(validInitialTab);
  const [toast, setToast] = useState<string | null>(null);
  const [localRefresh, setLocalRefresh] = useState(0);
  const [showModulesPopover, setShowModulesPopover] = useState(false);
  const [takedownDraftEntity, setTakedownDraftEntity] = useState<InvestigationEntity | null>(null);

  // Resizable & collapsible three-panel state
  const [leftWidth, setLeftWidth] = useState<number>(264);
  const [rightWidth, setRightWidth] = useState<number>(308);
  const [leftCollapsed, setLeftCollapsed] = useState<boolean>(false);
  const [rightCollapsed, setRightCollapsed] = useState<boolean>(false);
  const draggingRef = useRef<'left' | 'right' | null>(null);

  // Selection for right inspector
  const [selection, setSelection] = useState<InspectorSelection>(null);

  // Inline rename state
  const [renaming, setRenaming] = useState(false);
  const [renameDraft, setRenameDraft] = useState('');

  // Tree collapse & custom branches
  const [expandedBranches, setExpandedBranches] = useState<Record<string, boolean>>({
    'Incident Overview': true,
    'Malicious Infrastructure': true,
    'Communication Channels': true,
    'Financial Intelligence': true,
    'Digital Evidence': true,
    'Investigation Findings': true,
    'Related Investigations': true,
    'Takedown Requests': true,
    'SAPS Referrals': true,
    'Investigation Outcome': true,
  });
  const [customBranches, setCustomBranches] = useState<string[]>([]);
  const [newBranchName, setNewBranchName] = useState('');
  const [leftShowTree, setLeftShowTree] = useState(true);

  // Inspector edit state for selected entity
  const [inspConfidence, setInspConfidence] = useState<ConfidenceLevel>('MEDIUM');
  const [inspVerification, setInspVerification] = useState<VerificationStatus>('SUSPECTED');
  const [inspNotes, setInspNotes] = useState('');
  const [inspBranch, setInspBranch] = useState('');

  // Incident & Objectives edit state
  const [incidentDraft, setIncidentDraft] = useState({
    summary: '',
    objectives: '',
    incident_description: '',
    victim_statement: '',
    affected_organisations: '',
    impersonated_brands: '',
    reported_loss_zar: 0,
    verified_loss_zar: 0,
    recovered_funds_zar: 0,
    actions_taken: '',
    outstanding_questions: '',
    limitations: '',
    outcome: '',
  });
  const [savingIncident, setSavingIncident] = useState(false);

  // Quick Action Modals
  const [modal, setModal] = useState<
    null | 'evidence' | 'indicator' | 'finding' | 'timeline' | 'referral' | 'takedown'
  >(null);

  // Evidence upload form
  const [evFile, setEvFile] = useState<File | null>(null);
  const [evTitle, setEvTitle] = useState('');
  const [evCategory, setEvCategory] = useState('Screenshot');
  const [evCustody, setEvCustody] = useState('');
  const [evTags, setEvTags] = useState('');
  const [evAiSuggesting, setEvAiSuggesting] = useState(false);
  const [evAiSuggestion, setEvAiSuggestion] = useState<EvidenceAITagSuggestion | null>(null);
  const [evSensitive, setEvSensitive] = useState(false);
  const [evForLe, setEvForLe] = useState(true);
  const [evForTakedown, setEvForTakedown] = useState(true);
  const [verifyResults, setVerifyResults] = useState<Record<string, { valid: boolean; sha256: string }>>({});

  // Indicator form
  const [indType, setIndType] = useState<EntityTypeCode>('domain');
  const [indLabel, setIndLabel] = useState('');
  const [indValue, setIndValue] = useState('');
  const [indBranch, setIndBranch] = useState('Malicious Infrastructure');
  const [indConfidence, setIndConfidence] = useState<ConfidenceLevel>('HIGH');
  const [indSensitive, setIndSensitive] = useState(false);
  const [indNotes, setIndNotes] = useState('');

  // Finding form
  const [fndClass, setFndClass] = useState<InvestigationFinding['classification']>('VERIFIED_OBSERVATION');
  const [fndTitle, setFndTitle] = useState('');
  const [fndDesc, setFndDesc] = useState('');
  const [fndConf, setFndConf] = useState<ConfidenceLevel>('HIGH');
  const [fndEvIds, setFndEvIds] = useState<string[]>([]);

  // Timeline form
  const [tlLane, setTlLane] = useState<TimelineEvent['lane']>('INCIDENT');
  const [tlTitle, setTlTitle] = useState('');
  const [tlDesc, setTlDesc] = useState('');
  const [tlTimestamp, setTlTimestamp] = useState('');
  const [tlFilterLane, setTlFilterLane] = useState<string>('ALL');

  // SAPS Referral form
  const [refAgency, setRefAgency] = useState('SAPS Cybercrime Unit');
  const [refUnit, setRefUnit] = useState('Gauteng Provincial Commercial Crime Unit');
  const [refCas, setRefCas] = useState('');
  const [refOfficer, setRefOfficer] = useState('');
  const [refStatus, setRefStatus] = useState<LawEnforcementReferral['status']>('PREPARED');

  // Quick Takedown form
  const [tdProviderName, setTdProviderName] = useState('ZA Central Registry (ZACR) Abuse Desk');
  const [tdType, setTdType] = useState('DOMAIN_SUSPENSION');
  const [tdIndicator, setTdIndicator] = useState('');
  const [tdUrls, setTdUrls] = useState('');
  const [tdDesc, setTdDesc] = useState('');

  // IOC search
  const [iocQuery, setIocQuery] = useState('');
  const [submittingModal, setSubmittingModal] = useState(false);

  const notify = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 4500);
  }, []);

  useEffect(() => {
    if (initialTab && WORKSPACE_TABS.some((t) => t.id === initialTab)) {
      setActiveTab(initialTab as WorkspaceTabId);
    }
  }, [initialTab]);

  const loadWorkspace = useCallback(async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const payload = await apiFetch<WorkspacePayload>(`/api/investigations/${encodeURIComponent(caseIdentifier)}`);
      setData(payload);
      setRenameDraft(payload.investigation.title);
      setIncidentDraft({
        summary: payload.investigation.summary || '',
        objectives: payload.investigation.objectives || '',
        incident_description: payload.investigation.incident_description || '',
        victim_statement: payload.investigation.victim_statement || '',
        affected_organisations: payload.investigation.affected_organisations || '',
        impersonated_brands: payload.investigation.impersonated_brands || '',
        reported_loss_zar: Number(payload.investigation.reported_loss_zar || 0),
        verified_loss_zar: Number(payload.investigation.verified_loss_zar || 0),
        recovered_funds_zar: Number(payload.investigation.recovered_funds_zar || 0),
        actions_taken: payload.investigation.actions_taken || '',
        outstanding_questions: payload.investigation.outstanding_questions || '',
        limitations: payload.investigation.limitations || '',
        outcome: payload.investigation.outcome || '',
      });
      // Keep inspector selection synced with fresh data
      setSelection((prev) => {
        if (!prev) return null;
        if (prev.kind === 'entity') {
          const fresh = payload.entities.find((e) => e.id === prev.item.id);
          return fresh ? { kind: 'entity', item: fresh } : null;
        }
        if (prev.kind === 'evidence') {
          const fresh = payload.evidence.find((e) => e.id === prev.item.id);
          return fresh ? { kind: 'evidence', item: fresh } : null;
        }
        if (prev.kind === 'finding') {
          const fresh = payload.findings.find((f) => f.id === prev.item.id);
          return fresh ? { kind: 'finding', item: fresh } : null;
        }
        return null;
      });
    } catch (err: any) {
      setErrorMsg(err.message || 'Unable to open investigation workspace.');
      setData(null);
    } finally {
      setLoading(false);
    }
  }, [caseIdentifier]);

  useEffect(() => {
    loadWorkspace();
  }, [loadWorkspace, refreshKey, localRefresh]);

  // Auto-select & scroll to target entity when navigating from Global Header Search
  useEffect(() => {
    if (!data || !targetEntityId) return;
    const matched = data.entities.find((e) => e.id === targetEntityId);
    if (matched) {
      setSelection({ kind: 'entity', item: matched });
      setRightCollapsed(false);
      window.setTimeout(() => {
        const rowEl = document.getElementById(`ioc-row-${matched.id}`);
        rowEl?.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }, 120);
    }
  }, [data, targetEntityId, activeTab]);

  // Compute live cross-tab match counts when arriving from Global Header Search
  const searchMatchSummary = useMemo(() => {
    if (!data || !activeHighlight) {
      return { total: 0, overview: 0, iocs: 0, findings: 0, tasks: 0, notes: 0, evidence: 0 };
    }
    const invRow = data.investigation;
    const overview =
      countHighlightMatches(invRow.case_ref, activeHighlight) +
      countHighlightMatches(invRow.title, activeHighlight) +
      countHighlightMatches(invRow.summary, activeHighlight) +
      countHighlightMatches(invRow.incident_description, activeHighlight) +
      countHighlightMatches(invRow.saps_cas_number, activeHighlight) +
      countHighlightMatches(invRow.impersonated_brands, activeHighlight) +
      countHighlightMatches(invRow.affected_organisations, activeHighlight);

    const iocs = data.entities
      .filter((e) => e.entity_type !== 'investigation')
      .reduce(
        (acc, e) =>
          acc +
          countHighlightMatches(e.label, activeHighlight) +
          countHighlightMatches(e.value, activeHighlight) +
          countHighlightMatches(e.entity_type, activeHighlight) +
          countHighlightMatches(e.notes, activeHighlight),
        0
      );

    const findingsCount = data.findings.reduce(
      (acc, f) =>
        acc +
        countHighlightMatches(f.finding_ref, activeHighlight) +
        countHighlightMatches(f.title, activeHighlight) +
        countHighlightMatches(f.description, activeHighlight),
      0
    );

    const tasksCount = data.tasks.reduce(
      (acc, t) =>
        acc + countHighlightMatches(t.title, activeHighlight) + countHighlightMatches(t.description, activeHighlight),
      0
    );

    const notesCount = (data.quickNotes || []).reduce(
      (acc, n) => acc + countHighlightMatches(n.content, activeHighlight),
      0
    );

    const evidenceCount = data.evidence.reduce(
      (acc, ev) =>
        acc +
        countHighlightMatches(ev.evidence_ref, activeHighlight) +
        countHighlightMatches(ev.title, activeHighlight) +
        countHighlightMatches(ev.file_name, activeHighlight),
      0
    );

    return {
      total: overview + iocs + findingsCount + tasksCount + notesCount + evidenceCount,
      overview,
      iocs,
      findings: findingsCount,
      tasks: tasksCount,
      notes: notesCount,
      evidence: evidenceCount,
    };
  }, [data, activeHighlight]);

  // Sync entity inspector edit fields
  useEffect(() => {
    if (selection?.kind === 'entity') {
      setInspConfidence(selection.item.confidence_level);
      setInspVerification(selection.item.verification_status);
      setInspNotes(selection.item.notes || '');
      setInspBranch(selection.item.tree_branch || 'Malicious Infrastructure');
    }
  }, [selection]);

  // Panel resize mouse listeners
  useEffect(() => {
    function handleMouseMove(e: MouseEvent) {
      if (!draggingRef.current) return;
      if (draggingRef.current === 'left') {
        const next = Math.max(210, Math.min(400, e.clientX - 240));
        setLeftWidth(next);
      } else if (draggingRef.current === 'right') {
        const next = Math.max(250, Math.min(460, window.innerWidth - e.clientX));
        setRightWidth(next);
      }
    }
    function handleMouseUp() {
      draggingRef.current = null;
      document.body.style.cursor = '';
    }
    window.addEventListener('mousemove', handleMouseMove);
    window.addEventListener('mouseup', handleMouseUp);
    return () => {
      window.removeEventListener('mousemove', handleMouseMove);
      window.removeEventListener('mouseup', handleMouseUp);
    };
  }, []);

  function refreshAll() {
    setLocalRefresh((k) => k + 1);
    onGlobalRefresh();
  }

  // Canonical + custom tree structure derived strictly from underlying DB records (zero duplication)
  const treeBranches = useMemo(() => {
    if (!data) return [];
    const infraEntities = data.entities.filter(
      (e) =>
        TECHNICAL_ENTITY_TYPES.includes(e.entity_type) ||
        e.tree_branch === 'Malicious Infrastructure'
    );
    const commEntities = data.entities.filter(
      (e) =>
        COMMUNICATION_ENTITY_TYPES.includes(e.entity_type) ||
        e.tree_branch === 'Communication Channels'
    );
    const finEntities = data.entities.filter(
      (e) =>
        FINANCIAL_ENTITY_TYPES.includes(e.entity_type) ||
        e.tree_branch === 'Financial Intelligence'
    );
    const incidentEntities = data.entities.filter(
      (e) =>
        ['victim', 'threat_actor', 'organisation', 'scam_campaign', 'investigation'].includes(e.entity_type) &&
        !infraEntities.includes(e) &&
        !commEntities.includes(e) &&
        !finEntities.includes(e)
    );

    const standardNames = new Set([
      'Investigation',
      'Incident',
      'Incident Overview',
      'Malicious Infrastructure',
      'Communication Channels',
      'Financial Intelligence',
      'Digital Evidence',
      'Findings',
      'Investigation Findings',
      'Related Investigations',
      'Takedown Requests',
      'External Referrals',
      'SAPS Referrals',
      'Investigation Outcome',
    ]);

    const discoveredCustom = Array.from(
      new Set([
        ...customBranches,
        ...data.entities
          .map((e) => e.tree_branch)
          .filter((b) => b && !standardNames.has(b)),
      ])
    );

    return [
      {
        name: 'Incident Overview',
        tab: 'incident' as WorkspaceTabId,
        entities: incidentEntities,
      },
      {
        name: 'Malicious Infrastructure',
        tab: 'infrastructure' as WorkspaceTabId,
        entities: infraEntities,
      },
      {
        name: 'Communication Channels',
        tab: 'messaging' as WorkspaceTabId,
        entities: commEntities,
      },
      {
        name: 'Financial Intelligence',
        tab: 'financial' as WorkspaceTabId,
        entities: finEntities,
      },
      ...discoveredCustom.map((bName) => ({
        name: bName,
        tab: 'tree' as WorkspaceTabId,
        entities: data.entities.filter((e) => e.tree_branch === bName),
      })),
    ];
  }, [data, customBranches]);

  async function handleSaveRename() {
    if (!data || !renameDraft.trim()) return;
    try {
      await apiFetch(`/api/investigations/${data.investigation.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ title: renameDraft.trim() }),
      });
      setRenaming(false);
      notify('Investigation renamed. Case reference and internal identifiers preserved.');
      refreshAll();
    } catch (err: any) {
      notify(err.message);
    }
  }

  async function handleStatusChange(nextStatus: Investigation['status']) {
    if (!data) return;
    try {
      await apiFetch(`/api/investigations/${data.investigation.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status: nextStatus }),
      });
      notify(`Case status updated to ${formatCaseStatus(nextStatus)}.`);
      refreshAll();
    } catch (err: any) {
      notify(err.message);
    }
  }

  async function handleSaveIncidentDetails(e?: React.FormEvent) {
    if (e) e.preventDefault();
    if (!data) return;
    setSavingIncident(true);
    try {
      await apiFetch(`/api/investigations/${data.investigation.id}`, {
        method: 'PATCH',
        body: JSON.stringify(incidentDraft),
      });
      notify('Investigation dossier details saved.');
      refreshAll();
    } catch (err: any) {
      notify(err.message);
    } finally {
      setSavingIncident(false);
    }
  }

  async function handleSaveInspectorEntity() {
    if (!selection || selection.kind !== 'entity') return;
    try {
      await apiFetch(`/api/entities/${selection.item.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          confidence_level: inspConfidence,
          verification_status: inspVerification,
          notes: inspNotes,
          tree_branch: inspBranch,
        }),
      });
      notify(`Updated ${selection.item.label}.`);
      refreshAll();
    } catch (err: any) {
      notify(err.message);
    }
  }

  async function handleVerifyEvidence(ev: EvidenceItem) {
    try {
      const res = await apiFetch<{ valid: boolean; storedHash: string; computedHash?: string }>(
        `/api/evidence/${ev.id}/verify`
      );
      setVerifyResults((prev) => ({
        ...prev,
        [ev.id]: { valid: res.valid, sha256: res.computedHash || res.storedHash },
      }));
      notify(
        res.valid
          ? `SHA-256 integrity verified for ${ev.evidence_ref}.`
          : `Integrity mismatch detected on ${ev.evidence_ref}!`
      );
    } catch (err: any) {
      notify(err.message);
    }
  }

  async function handleSuggestEvidenceTags() {
    if (!data || !evFile) return;
    setEvAiSuggesting(true);
    try {
      const fd = new FormData();
      fd.append('file', evFile);
      fd.append('title', evTitle.trim() || evFile.name);
      fd.append('category', evCategory);
      fd.append('custody_notes', evCustody.trim());
      const res = await fetch(`/api/investigations/${data.investigation.id}/evidence/suggest-tags`, {
        method: 'POST',
        headers: getApiHeaders(),
        body: fd,
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.error || 'AI auto-tagging unavailable.');
      }
      const payload = (await res.json()) as { suggestion: EvidenceAITagSuggestion };
      setEvAiSuggestion(payload.suggestion);
      const merged = Array.from(
        new Set([...(payload.suggestion.categories || []), ...(payload.suggestion.suggestedTags || [])])
      );
      if (merged.length > 0) setEvTags(merged.join(', '));
      if (payload.suggestion.sensitivityFlag) setEvSensitive(true);
      notify(`AI suggested ${payload.suggestion.categories.length} evidence categories.`);
    } catch (err: any) {
      notify(err?.message || 'AI auto-tagging failed.');
    } finally {
      setEvAiSuggesting(false);
    }
  }

  async function handleUploadEvidence(e: React.FormEvent) {
    e.preventDefault();
    if (!data || !evFile) return;
    setSubmittingModal(true);
    try {
      const fd = new FormData();
      fd.append('file', evFile);
      fd.append('title', evTitle.trim() || evFile.name);
      fd.append('category', evCategory);
      fd.append('custody_notes', evCustody.trim() || 'Uploaded via SA Shield Investigation Workspace.');
      if (evTags.trim()) fd.append('tags', evTags.trim());
      fd.append('is_sensitive', evSensitive ? 'true' : 'false');
      fd.append('approved_for_le', evForLe ? 'true' : 'false');
      fd.append('approved_for_takedown', evForTakedown ? 'true' : 'false');
      const res = await apiFetch<{ evidence_ref: string; sha256_hash: string }>(
        `/api/investigations/${data.investigation.id}/evidence`,
        { method: 'POST', body: fd }
      );
      setModal(null);
      setEvFile(null);
      setEvTitle('');
      setEvCustody('');
      setEvTags('');
      setEvAiSuggestion(null);
      notify(`Evidence ${res.evidence_ref} sealed (SHA-256: ${res.sha256_hash.slice(0, 12)}...).`);
      setActiveTab('evidence');
      refreshAll();
    } catch (err: any) {
      notify(err.message);
    } finally {
      setSubmittingModal(false);
    }
  }

  async function handleCreateIndicator(e: React.FormEvent) {
    e.preventDefault();
    if (!data || !indValue.trim()) return;
    setSubmittingModal(true);
    try {
      await apiFetch(`/api/investigations/${data.investigation.id}/entities`, {
        method: 'POST',
        body: JSON.stringify({
          entity_type: indType,
          label: indLabel.trim() || indValue.trim(),
          value: indValue.trim(),
          tree_branch: indBranch,
          confidence_level: indConfidence,
          verification_status: 'SUSPECTED',
          is_sensitive: indSensitive,
          notes: indNotes.trim(),
        }),
      });
      setModal(null);
      setIndLabel('');
      setIndValue('');
      setIndNotes('');
      notify('Indicator added to investigation graph and scanned for cross-case correlations.');
      refreshAll();
    } catch (err: any) {
      notify(err.message);
    } finally {
      setSubmittingModal(false);
    }
  }

  async function handleCreateFinding(e: React.FormEvent) {
    e.preventDefault();
    if (!data || !fndTitle.trim()) return;
    setSubmittingModal(true);
    try {
      const res = await apiFetch<{ finding_ref: string }>(
        `/api/investigations/${data.investigation.id}/findings`,
        {
          method: 'POST',
          body: JSON.stringify({
            classification: fndClass,
            title: fndTitle.trim(),
            description: fndDesc.trim(),
            confidence_level: fndConf,
            supporting_evidence_ids: fndEvIds,
          }),
        }
      );
      setModal(null);
      setFndTitle('');
      setFndDesc('');
      setFndEvIds([]);
      notify(`Formal finding ${res.finding_ref} recorded.`);
      setActiveTab('findings');
      refreshAll();
    } catch (err: any) {
      notify(err.message);
    } finally {
      setSubmittingModal(false);
    }
  }

  async function handleCreateTimeline(e: React.FormEvent) {
    e.preventDefault();
    if (!data || !tlTitle.trim()) return;
    setSubmittingModal(true);
    try {
      await apiFetch(`/api/investigations/${data.investigation.id}/timeline`, {
        method: 'POST',
        body: JSON.stringify({
          lane: tlLane,
          title: tlTitle.trim(),
          description: tlDesc.trim(),
          event_timestamp: tlTimestamp ? new Date(tlTimestamp).toISOString() : new Date().toISOString(),
          verification_status: 'VERIFIED',
        }),
      });
      setModal(null);
      setTlTitle('');
      setTlDesc('');
      setTlTimestamp('');
      notify('Timeline event recorded.');
      setActiveTab('timeline');
      refreshAll();
    } catch (err: any) {
      notify(err.message);
    } finally {
      setSubmittingModal(false);
    }
  }

  async function handleCreateReferral(e: React.FormEvent) {
    e.preventDefault();
    if (!data || !refAgency.trim()) return;
    setSubmittingModal(true);
    try {
      const res = await apiFetch<{ referral_ref: string }>(
        `/api/investigations/${data.investigation.id}/referrals`,
        {
          method: 'POST',
          body: JSON.stringify({
            agency: refAgency.trim(),
            station_or_unit: refUnit.trim(),
            saps_cas_number: refCas.trim() || null,
            investigating_officer: refOfficer.trim() || null,
            status: refStatus,
          }),
        }
      );
      setModal(null);
      setRefCas('');
      setRefOfficer('');
      notify(`SA Shield law enforcement referral ${res.referral_ref} created.`);
      setActiveTab('referrals');
      refreshAll();
    } catch (err: any) {
      notify(err.message);
    } finally {
      setSubmittingModal(false);
    }
  }

  async function handleUpdateReferralStatus(refId: string, nextStatus: LawEnforcementReferral['status']) {
    try {
      await apiFetch(`/api/referrals/${refId}`, {
        method: 'PATCH',
        body: JSON.stringify({ status: nextStatus }),
      });
      notify(`Referral status updated to ${nextStatus.replace(/_/g, ' ')}.`);
      refreshAll();
    } catch (err: any) {
      notify(err.message);
    }
  }

  async function handleCreateTakedown(e: React.FormEvent) {
    e.preventDefault();
    if (!data || !tdIndicator.trim()) return;
    setSubmittingModal(true);
    try {
      const res = await apiFetch<{ request_ref: string }>('/api/takedowns', {
        method: 'POST',
        body: JSON.stringify({
          investigation_id: data.investigation.id,
          provider_name: tdProviderName.trim(),
          request_type: tdType,
          classification: data.investigation.classification,
          reported_indicator: tdIndicator.trim(),
          malicious_urls: tdUrls.trim(),
          impersonated_org: data.investigation.impersonated_brands || '',
          activity_description: tdDesc.trim() || data.investigation.summary,
          requested_mitigation: 'Immediate suspension / blocking of confirmed phishing or fraudulent infrastructure.',
        }),
      });
      setModal(null);
      setTdIndicator('');
      setTdUrls('');
      setTdDesc('');
      notify(`Takedown request ${res.request_ref} logged in DRAFT state.`);
      setActiveTab('takedowns');
      refreshAll();
    } catch (err: any) {
      notify(err.message);
    } finally {
      setSubmittingModal(false);
    }
  }

  async function handleQuickEvidenceExport() {
    if (!data) return;
    try {
      await apiDownload(
        `/api/investigations/${data.investigation.id}/workspace-export/evidence-zip`,
        `${data.investigation.case_ref}_evidence_only.zip`
      );
      notify(`Evidence-only archive downloaded for ${data.investigation.case_ref}.`);
    } catch (err: any) {
      notify(err.message);
    }
  }

  function addCustomBranch() {
    const trimmed = newBranchName.trim();
    if (!trimmed) return;
    if (!customBranches.includes(trimmed)) {
      setCustomBranches((prev) => [...prev, trimmed]);
      setExpandedBranches((prev) => ({ ...prev, [trimmed]: true }));
    }
    setNewBranchName('');
    notify(`Custom tree branch "${trimmed}" added.`);
  }

  if (loading && !data) {
    return (
      <div className="p-8 text-xs text-slate-500">
        Loading dedicated investigation workspace for <span className="font-mono">{caseIdentifier}</span>...
      </div>
    );
  }

  if (errorMsg || !data) {
    return (
      <div className="p-8 max-w-xl mx-auto">
        <div className="bg-white border border-red-200 rounded-lg p-6 space-y-3">
          <div className="flex items-center gap-2 text-red-700 font-semibold text-sm">
            <Lock className="w-4 h-4" />
            Investigation Workspace Access Denied or Unavailable
          </div>
          <p className="text-xs text-slate-600 leading-relaxed">
            {errorMsg || 'This investigation could not be loaded under your current investigator clearance.'}
          </p>
          <button
            type="button"
            onClick={onBackToLibrary}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-[#0B192C] text-white rounded-md hover:bg-[#13294B] cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            Return to Investigation Library
          </button>
        </div>
      </div>
    );
  }

  const {
    investigation: inv,
    entities,
    relationships = [],
    evidence,
    findings,
    timeline,
    takedowns,
    referrals,
    exports: exportJobs,
    milestones,
    progress,
    notebookEntries,
    osintAnalystNotebook = [],
    tasks,
    relatedInvestigations,
    enrichmentRecords = [],
    emailAnalyses = [],
    messagingAnalyses = [],
    reportSnapshots = [],
    watchlist = [],
    bookmarks = [],
    quickNotes = [],
    audit,
  } = data;

  const bookmarkedEntityIds = new Set(
    bookmarks.filter((b) => b.target_type === 'entity').map((b) => b.target_id)
  );
  const bookmarkedEvidenceIds = new Set(
    bookmarks.filter((b) => b.target_type === 'evidence').map((b) => b.target_id)
  );

  async function handleToggleBookmark(targetType: BookmarkTargetType, targetId: string) {
    try {
      const res = await apiFetch<{ bookmarked: boolean }>(`/api/investigations/${inv.id}/bookmarks/toggle`, {
        method: 'POST',
        body: JSON.stringify({ target_type: targetType, target_id: targetId }),
      });
      notify(res.bookmarked ? 'Added to workspace bookmarks.' : 'Removed from workspace bookmarks.');
      refreshAll();
    } catch (err: any) {
      notify(err.message || 'Unable to update bookmark.');
    }
  }

  async function handleUpdateBookmarkNote(bookmarkId: string, note: string) {
    try {
      await apiFetch(`/api/bookmarks/${bookmarkId}`, {
        method: 'PATCH',
        body: JSON.stringify({ note }),
      });
      notify('Bookmark note saved.');
      refreshAll();
    } catch (err: any) {
      notify(err.message || 'Unable to save bookmark note.');
    }
  }

  const classMeta = INVESTIGATION_CLASSIFICATIONS[inv.classification] || INVESTIGATION_CLASSIFICATIONS.OTHER;
  const activeOptionalModules: WorkspaceTabId[] =
    Array.isArray(inv.enabled_modules) && inv.enabled_modules.length > 0
      ? (inv.enabled_modules as WorkspaceTabId[])
      : getDefaultOptionalModules(inv.classification);

  const visibleWorkspaceTabs = WORKSPACE_TABS.filter(
    (t) => !t.optional || activeOptionalModules.includes(t.id) || activeTab === t.id
  );

  async function handleToggleOptionalModule(modId: WorkspaceTabId) {
    const next = activeOptionalModules.includes(modId)
      ? activeOptionalModules.filter((m) => m !== modId)
      : [...activeOptionalModules, modId];
    try {
      await apiFetch(`/api/investigations/${inv.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled_modules: next }),
      });
      notify(
        activeOptionalModules.includes(modId)
          ? `Module hidden from default sidebar for ${inv.case_ref}.`
          : `Module enabled for ${inv.case_ref}.`
      );
      refreshAll();
    } catch (err: any) {
      notify(err.message);
    }
  }

  async function handleRemoveWatchlist(watchId: string) {
    try {
      await apiFetch(`/api/watchlist/${watchId}`, { method: 'DELETE' });
      notify('Removed indicator from investigation watchlist.');
      refreshAll();
    } catch (err: any) {
      notify(err.message);
    }
  }

  function launchGuidedTakedown(ent: InvestigationEntity) {
    setTakedownDraftEntity(ent);
    setActiveTab('takedowns');
  }

  const indicatorEntities = entities.filter((e) => e.entity_type !== 'investigation');
  const technicalEntities = entities.filter((e) => TECHNICAL_ENTITY_TYPES.includes(e.entity_type));
  const commEntities = entities.filter((e) => COMMUNICATION_ENTITY_TYPES.includes(e.entity_type));
  const financialEntities = entities.filter((e) => FINANCIAL_ENTITY_TYPES.includes(e.entity_type));
  const filteredIocs = indicatorEntities.filter(
    (e) =>
      !iocQuery.trim() ||
      e.label.toLowerCase().includes(iocQuery.toLowerCase()) ||
      e.value.toLowerCase().includes(iocQuery.toLowerCase()) ||
      e.entity_type.toLowerCase().includes(iocQuery.toLowerCase())
  );
  const filteredTimeline = timeline.filter((t) => tlFilterLane === 'ALL' || t.lane === tlFilterLane);
  const openTasks = tasks.filter((t) => t.status !== 'COMPLETED');

  return (
    <div className="flex flex-col h-[calc(100vh-3.5rem)] bg-slate-50 overflow-hidden">
      {/* ==================== MIDNIGHT NAVY WORKSPACE HEADER ==================== */}
      <div className="bg-[#0B192C] text-slate-100 border-b border-slate-800 px-5 py-3 shrink-0 space-y-2.5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 flex-1 space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-300">
              <button
                type="button"
                onClick={onBackToLibrary}
                className="inline-flex items-center gap-1 text-cyan-300 hover:text-cyan-200 font-medium whitespace-nowrap cursor-pointer"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                Investigation Library
              </button>
              <span className="text-slate-600">/</span>
              <BlurrableField itemKey={`ws-hdr-ref-${inv.id}`} inline>
                <span className="font-mono text-cyan-300 font-semibold">
                  <HighlightText text={inv.case_ref} highlight={activeHighlight} darkSurface />
                </span>
              </BlurrableField>
              <span className="text-slate-600">·</span>
              <span className="inline-flex items-center gap-1 text-slate-200">
                <ClassificationIcon classification={inv.classification} className="w-3.5 h-3.5 text-cyan-400" />
                {classMeta.shortLabel}
              </span>
              <span className="text-slate-600">·</span>
              <span className={severityDarkTextClass(inv.severity)}>Severity: {inv.severity}</span>
              <span className="text-slate-600">·</span>
              <span className="font-mono text-slate-300">Priority {inv.priority}</span>
              {inv.access_level === 'RESTRICTED' && (
                <>
                  <span className="text-slate-600">·</span>
                  <span className="text-amber-300 font-semibold inline-flex items-center gap-1">
                    <Lock className="w-3 h-3" /> Restricted Clearance
                  </span>
                </>
              )}
              {inv.legal_hold && (
                <>
                  <span className="text-slate-600">·</span>
                  <span className="text-amber-300 font-semibold">Legal Hold Active</span>
                </>
              )}
              {inv.archived_at && (
                <>
                  <span className="text-slate-600">·</span>
                  <span className="text-slate-400 font-semibold">Archived</span>
                </>
              )}
            </div>

            <div className="flex items-center gap-2.5">
              {renaming ? (
                <div className="flex items-center gap-2 flex-1 max-w-xl">
                  <input
                    value={renameDraft}
                    onChange={(e) => setRenameDraft(e.target.value)}
                    className="flex-1 px-2.5 py-1 text-sm font-semibold bg-slate-900 border border-cyan-500 rounded text-white"
                    autoFocus
                  />
                  <button
                    type="button"
                    onClick={handleSaveRename}
                    className="px-2.5 py-1 text-xs font-medium bg-cyan-500 text-slate-950 rounded hover:bg-cyan-400 cursor-pointer"
                  >
                    Save Name
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setRenaming(false);
                      setRenameDraft(inv.title);
                    }}
                    className="px-2 py-1 text-xs text-slate-300 hover:text-white cursor-pointer"
                  >
                    Cancel
                  </button>
                </div>
              ) : (
                <>
                  <BlurrableField itemKey={`ws-hdr-title-${inv.id}`} inline className="min-w-0 truncate">
                    <h1 className="text-base font-semibold text-white tracking-tight truncate">
                      <HighlightText text={inv.title} highlight={activeHighlight} darkSurface />
                    </h1>
                  </BlurrableField>
                  <button
                    type="button"
                    onClick={() => setRenaming(true)}
                    title="Rename investigation (case reference remains immutable)"
                    className="text-slate-400 hover:text-cyan-300 cursor-pointer shrink-0"
                  >
                    <Edit3 className="w-3.5 h-3.5" />
                  </button>
                </>
              )}
            </div>
          </div>

          {/* Right Header Status & Progress */}
          <div className="flex flex-wrap items-center gap-4 text-xs shrink-0">
            <div>
              <div className="text-[10px] text-slate-400 uppercase tracking-wider">Status</div>
              <select
                value={inv.status}
                onChange={(e) => handleStatusChange(e.target.value as Investigation['status'])}
                className="mt-0.5 px-2 py-1 text-xs font-medium bg-slate-900 border border-slate-700 rounded text-slate-100 cursor-pointer"
              >
                <option value="OPEN">Open</option>
                <option value="ACTIVE_ANALYSIS">Under investigation</option>
                <option value="REFERRED">Referred to authorities</option>
                <option value="CLOSED">Closed</option>
              </select>
            </div>

            <div className="hidden xl:block">
              <div className="text-[10px] text-slate-400 uppercase tracking-wider">Lead Investigator</div>
              <BlurrableField itemKey={`ws-hdr-lead-${inv.id}`} category="personal" inline>
                <div className="mt-0.5 text-slate-100 font-medium">{inv.lead_investigator_name || inv.lead_investigator_id}</div>
              </BlurrableField>
            </div>

            <div className="w-36">
              <div className="flex items-center justify-between text-[10px] text-slate-400">
                <span>Progress</span>
                <span className="font-mono tabular-nums text-cyan-300 font-semibold">
                  {progress.progress_percent}% ({progress.completed_milestones}/{progress.applicable_milestones})
                </span>
              </div>
              <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden mt-1">
                <div
                  className="h-full bg-cyan-400 transition-all"
                  style={{ width: `${progress.progress_percent}%` }}
                />
              </div>
            </div>

            <div className="hidden lg:block text-right">
              <div className="text-[10px] text-slate-400 uppercase tracking-wider">Last Activity</div>
              <div className="mt-0.5 font-mono text-[11px] text-slate-300 tabular-nums">
                {formatDateTime(inv.updated_at)}
              </div>
            </div>
          </div>
        </div>

        {/* Single-line Quick Action Toolbar + Panel Toggles */}
        <div className="flex items-center justify-between gap-2 pt-2 border-t border-slate-800/90 overflow-x-auto">
          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={() => setLeftCollapsed((v) => !v)}
              title={leftCollapsed ? 'Show left navigation & tree panel' : 'Collapse left panel'}
              className="p-1.5 rounded border border-slate-700 text-slate-300 hover:text-white hover:border-slate-500 cursor-pointer"
            >
              {leftCollapsed ? <PanelLeftOpen className="w-3.5 h-3.5" /> : <PanelLeftClose className="w-3.5 h-3.5" />}
            </button>

            <button
              type="button"
              onClick={() => setModal('evidence')}
              className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded whitespace-nowrap cursor-pointer"
            >
              <FileUp className="w-3 h-3" /> Add Evidence
            </button>
            <button
              type="button"
              onClick={() => setModal('indicator')}
              className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 rounded whitespace-nowrap cursor-pointer"
            >
              <Plus className="w-3 h-3 text-cyan-400" /> Add Indicator
            </button>
            <button
              type="button"
              onClick={() => setModal('finding')}
              className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 rounded whitespace-nowrap cursor-pointer"
            >
              <FileCheck className="w-3 h-3 text-emerald-400" /> Add Finding
            </button>
            <button
              type="button"
              onClick={() => setModal('timeline')}
              className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 rounded whitespace-nowrap cursor-pointer"
            >
              <Clock className="w-3 h-3 text-cyan-400" /> Add Timeline Event
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('mapping')}
              className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 rounded whitespace-nowrap cursor-pointer"
            >
              <GitBranch className="w-3 h-3 text-cyan-400" /> Open Investigation Map
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('live_report')}
              className={`inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium rounded whitespace-nowrap cursor-pointer border ${
                activeTab === 'live_report'
                  ? 'bg-cyan-500 text-slate-950 border-cyan-400'
                  : 'bg-slate-800 hover:bg-slate-700 text-cyan-200 border-cyan-500/50'
              }`}
            >
              <FileText className="w-3 h-3" /> Live Report (Blur Mode)
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('report_studio')}
              className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 rounded whitespace-nowrap cursor-pointer"
            >
              <Scale className="w-3 h-3 text-cyan-400" /> Report Studio
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('takedowns')}
              className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 rounded whitespace-nowrap cursor-pointer"
            >
              <Flag className="w-3 h-3 text-amber-400" /> Takedown Centre
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('referrals')}
              className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 rounded whitespace-nowrap cursor-pointer"
            >
              <ShieldCheck className="w-3 h-3 text-emerald-400" /> SAPS Referral Wizard
            </button>
            <button
              type="button"
              onClick={handleQuickEvidenceExport}
              className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 rounded whitespace-nowrap cursor-pointer"
            >
              <Download className="w-3 h-3 text-cyan-400" /> Export Evidence Package
            </button>
          </div>

          <button
            type="button"
            onClick={() => setRightCollapsed((v) => !v)}
            title={rightCollapsed ? 'Show contextual details inspector' : 'Collapse details inspector'}
            className="p-1.5 rounded border border-slate-700 text-slate-300 hover:text-white hover:border-slate-500 cursor-pointer shrink-0"
          >
            {rightCollapsed ? <PanelRightOpen className="w-3.5 h-3.5" /> : <PanelRightClose className="w-3.5 h-3.5" />}
          </button>
        </div>
      </div>

      {/* Global Search Active Highlight Bar */}
      {activeHighlight && (
        <div className="px-5 py-2 bg-amber-50 border-b border-amber-300 text-xs text-amber-950 flex flex-wrap items-center justify-between gap-2 shrink-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 font-semibold text-amber-950">
              <Search className="w-3.5 h-3.5 text-amber-700" />
              Highlighting search term:
            </span>
            <mark className="px-1.5 py-0.5 rounded bg-amber-300 text-slate-950 font-mono font-semibold text-[11px]">
              {activeHighlight}
            </mark>
            <span className="font-mono text-[11px] text-amber-800">
              ({searchMatchSummary.total} match{searchMatchSummary.total === 1 ? '' : 'es'} in case)
            </span>
            <div className="flex flex-wrap items-center gap-1 ml-1">
              {searchMatchSummary.overview > 0 && (
                <button
                  type="button"
                  onClick={() => setActiveTab('overview')}
                  className={`px-2 py-0.5 rounded border text-[11px] font-medium cursor-pointer ${
                    activeTab === 'overview'
                      ? 'bg-[#0B192C] text-white border-[#0B192C]'
                      : 'bg-white text-amber-950 border-amber-300 hover:bg-amber-100'
                  }`}
                >
                  Overview ({searchMatchSummary.overview})
                </button>
              )}
              {searchMatchSummary.iocs > 0 && (
                <button
                  type="button"
                  onClick={() => setActiveTab('iocs')}
                  className={`px-2 py-0.5 rounded border text-[11px] font-medium cursor-pointer ${
                    activeTab === 'iocs'
                      ? 'bg-[#0B192C] text-white border-[#0B192C]'
                      : 'bg-white text-amber-950 border-amber-300 hover:bg-amber-100'
                  }`}
                >
                  Indicators ({searchMatchSummary.iocs})
                </button>
              )}
              {searchMatchSummary.findings > 0 && (
                <button
                  type="button"
                  onClick={() => setActiveTab('findings')}
                  className={`px-2 py-0.5 rounded border text-[11px] font-medium cursor-pointer ${
                    activeTab === 'findings'
                      ? 'bg-[#0B192C] text-white border-[#0B192C]'
                      : 'bg-white text-amber-950 border-amber-300 hover:bg-amber-100'
                  }`}
                >
                  Findings ({searchMatchSummary.findings})
                </button>
              )}
              {searchMatchSummary.evidence > 0 && (
                <button
                  type="button"
                  onClick={() => setActiveTab('evidence')}
                  className={`px-2 py-0.5 rounded border text-[11px] font-medium cursor-pointer ${
                    activeTab === 'evidence'
                      ? 'bg-[#0B192C] text-white border-[#0B192C]'
                      : 'bg-white text-amber-950 border-amber-300 hover:bg-amber-100'
                  }`}
                >
                  Evidence ({searchMatchSummary.evidence})
                </button>
              )}
              {searchMatchSummary.tasks > 0 && (
                <button
                  type="button"
                  onClick={() => setActiveTab('tasks')}
                  className={`px-2 py-0.5 rounded border text-[11px] font-medium cursor-pointer ${
                    activeTab === 'tasks'
                      ? 'bg-[#0B192C] text-white border-[#0B192C]'
                      : 'bg-white text-amber-950 border-amber-300 hover:bg-amber-100'
                  }`}
                >
                  Tasks ({searchMatchSummary.tasks})
                </button>
              )}
            </div>
          </div>
          {onClearHighlight && (
            <button
              type="button"
              onClick={onClearHighlight}
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-amber-300 bg-white hover:bg-amber-100 text-amber-900 font-medium cursor-pointer shrink-0"
            >
              <X className="w-3 h-3" />
              Clear highlight
            </button>
          )}
        </div>
      )}

      {/* Inline Notification Banner */}
      {toast && (
        <div className="px-5 py-2 bg-cyan-50 border-b border-cyan-200 text-xs text-cyan-950 flex items-center justify-between shrink-0">
          <span>{toast}</span>
          <button type="button" onClick={() => setToast(null)} className="text-cyan-700 hover:text-cyan-950 cursor-pointer">
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* ==================== THREE-PANEL RESIZABLE BODY ==================== */}
      <div className="flex-1 flex min-h-0 overflow-hidden">
        {/* LEFT PANEL: 17 Internal Tabs + Automatic Investigation Tree */}
        {!leftCollapsed && (
          <>
            <aside
              style={{ width: `${leftWidth}px` }}
              className="bg-white border-r border-slate-200 flex flex-col shrink-0 overflow-y-auto"
            >
              <div className="px-3 py-2 border-b border-slate-200 flex items-center justify-between text-[11px] font-semibold text-slate-500 uppercase tracking-wider relative">
                <span>Workspace Modules</span>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-slate-400">{visibleWorkspaceTabs.length}</span>
                  <button
                    type="button"
                    onClick={() => setShowModulesPopover((v) => !v)}
                    title="Enable or hide optional investigation modules for this case"
                    className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded border border-slate-200 text-[10px] font-medium text-cyan-800 hover:bg-cyan-50 normal-case cursor-pointer"
                  >
                    <SlidersHorizontal className="w-3 h-3" />
                    Modules
                  </button>
                </div>

                {showModulesPopover && (
                  <div className="absolute right-2 top-9 z-30 w-56 bg-white border border-slate-200 rounded-lg shadow-lg p-3 normal-case space-y-2 text-xs">
                    <div className="flex items-center justify-between border-b border-slate-100 pb-1.5">
                      <span className="font-semibold text-slate-900">Optional Modules</span>
                      <button
                        type="button"
                        onClick={() => setShowModulesPopover(false)}
                        className="text-slate-400 hover:text-slate-700 cursor-pointer"
                      >
                        <X className="w-3.5 h-3.5" />
                      </button>
                    </div>
                    <p className="text-[11px] text-slate-500">
                      Classification default ({classMeta.shortLabel}). Toggle additional analysers as needed:
                    </p>
                    <div className="space-y-1.5">
                      {OPTIONAL_MODULE_IDS.map((modId) => {
                        const tabDef = WORKSPACE_TABS.find((t) => t.id === modId)!;
                        const checked = activeOptionalModules.includes(modId);
                        return (
                          <label
                            key={modId}
                            className="flex items-center gap-2 text-slate-800 cursor-pointer hover:bg-slate-50 p-1 rounded"
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => handleToggleOptionalModule(modId)}
                            />
                            <span>{tabDef.label}</span>
                          </label>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>

              <nav className="p-2 space-y-0.5">
                {visibleWorkspaceTabs.map((t) => {
                  const Icon = t.icon;
                  const active = activeTab === t.id;
                  let count: number | null = null;
                  if (t.id === 'bookmarks') count = bookmarks.length;
                  else if (t.id === 'evidence') count = evidence.length;
                  else if (t.id === 'email') count = emailAnalyses.length;
                  else if (t.id === 'messaging') count = messagingAnalyses.length + commEntities.length;
                  else if (t.id === 'infrastructure') count = technicalEntities.length;
                  else if (t.id === 'financial') count = financialEntities.length;
                  else if (t.id === 'iocs') count = indicatorEntities.length;
                  else if (t.id === 'findings') count = findings.length;
                  else if (t.id === 'notebook') count = notebookEntries.length;
                  else if (t.id === 'osint_notebook') count = osintAnalystNotebook.length;
                  else if (t.id === 'tasks') count = openTasks.length;
                  else if (t.id === 'related') count = relatedInvestigations.length;
                  else if (t.id === 'takedowns') count = takedowns.length;
                  else if (t.id === 'referrals') count = referrals.length;
                  else if (t.id === 'report_studio') count = reportSnapshots.length;
                  else if (t.id === 'exports') count = exportJobs.length;
                  else if (t.id === 'timeline') count = timeline.length;

                  const isBookmarksTab = t.id === 'bookmarks';

                  return (
                    <button
                      key={t.id}
                      type="button"
                      onClick={() => setActiveTab(t.id)}
                      className={`w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded text-xs transition-colors cursor-pointer ${
                        active
                          ? 'bg-[#0B192C] text-white font-medium'
                          : 'text-slate-700 hover:bg-slate-100 hover:text-slate-950'
                      }`}
                    >
                      <span className="flex items-center gap-2 min-w-0 truncate">
                        <Icon
                          className={`w-3.5 h-3.5 shrink-0 ${
                            isBookmarksTab
                              ? active
                                ? 'text-amber-400 fill-amber-400'
                                : bookmarks.length > 0
                                  ? 'text-amber-500 fill-amber-400'
                                  : 'text-slate-500'
                              : active
                                ? 'text-cyan-400'
                                : 'text-slate-500'
                          }`}
                        />
                        <span className="truncate">{t.label}</span>
                      </span>
                      {count !== null && (
                        <span
                          className={`font-mono text-[10px] tabular-nums shrink-0 ${
                            isBookmarksTab && bookmarks.length > 0 && !active
                              ? 'text-amber-700 font-semibold'
                              : active
                                ? 'text-cyan-300'
                                : 'text-slate-400'
                          }`}
                        >
                          {count}
                        </span>
                      )}
                    </button>
                  );
                })}
              </nav>

              {/* Automatic Investigation Tree (Quick Navigator) */}
              <div className="border-t border-slate-200 mt-1">
                <button
                  type="button"
                  onClick={() => setLeftShowTree((v) => !v)}
                  className="w-full px-3 py-2 flex items-center justify-between text-[11px] font-semibold text-slate-600 uppercase tracking-wider hover:bg-slate-50 cursor-pointer"
                >
                  <span className="flex items-center gap-1.5">
                    <FolderTree className="w-3.5 h-3.5 text-cyan-700" />
                    Investigation Tree
                  </span>
                  {leftShowTree ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                </button>

                {leftShowTree && (
                  <div className="px-2 pb-3 space-y-1 text-xs">
                    {treeBranches.map((branch) => {
                      const open = expandedBranches[branch.name] ?? true;
                      return (
                        <div key={branch.name}>
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedBranches((prev) => ({ ...prev, [branch.name]: !open }))
                            }
                            className="w-full flex items-center justify-between px-1.5 py-1 rounded hover:bg-slate-100 text-left text-[11px] font-semibold text-slate-700 cursor-pointer"
                          >
                            <span className="flex items-center gap-1 truncate">
                              {open ? (
                                <ChevronDown className="w-3 h-3 shrink-0 text-slate-400" />
                              ) : (
                                <ChevronRight className="w-3 h-3 shrink-0 text-slate-400" />
                              )}
                              <span className="truncate">{branch.name}</span>
                            </span>
                            <span className="font-mono text-[10px] text-slate-400">{branch.entities.length}</span>
                          </button>

                          {open && branch.entities.length > 0 && (
                            <div className="pl-4 space-y-0.5 mt-0.5">
                              {branch.entities.map((ent) => {
                                const isSel = selection?.kind === 'entity' && selection.item.id === ent.id;
                                const isStarred = bookmarkedEntityIds.has(ent.id);
                                return (
                                  <div
                                    key={ent.id}
                                    className={`group w-full flex items-center gap-1 px-1.5 py-1 rounded text-[11px] ${
                                      isSel
                                        ? 'bg-cyan-50 text-cyan-950 font-medium'
                                        : 'text-slate-600 hover:bg-slate-100'
                                    }`}
                                  >
                                    <button
                                      type="button"
                                      onClick={() => {
                                        setSelection({ kind: 'entity', item: ent });
                                        if (rightCollapsed) setRightCollapsed(false);
                                      }}
                                      className="flex items-center gap-1.5 min-w-0 flex-1 text-left truncate cursor-pointer"
                                    >
                                      <EntityIcon type={ent.entity_type} className="w-3 h-3 shrink-0 text-slate-400" />
                                      <span className="truncate">
                                        <HighlightText text={ent.label} highlight={activeHighlight} />
                                      </span>
                                    </button>
                                    <button
                                      type="button"
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        handleToggleBookmark('entity', ent.id);
                                      }}
                                      title={isStarred ? 'Remove bookmark' : 'Star node'}
                                      className={`shrink-0 p-0.5 rounded cursor-pointer transition-opacity ${
                                        isStarred
                                          ? 'text-amber-500 opacity-100'
                                          : 'text-slate-400 hover:text-amber-500 opacity-0 group-hover:opacity-100'
                                      }`}
                                    >
                                      <Star className={`w-3 h-3 ${isStarred ? 'fill-amber-400' : ''}`} />
                                    </button>
                                  </div>
                                );
                              })}
                            </div>
                          )}
                        </div>
                      );
                    })}

                    {/* Evidence branch shortcut */}
                    <div>
                      <button
                        type="button"
                        onClick={() => setActiveTab('evidence')}
                        className="w-full flex items-center justify-between px-1.5 py-1 rounded hover:bg-slate-100 text-[11px] font-semibold text-slate-700 cursor-pointer"
                      >
                        <span>Digital Evidence</span>
                        <span className="font-mono text-[10px] text-slate-400">{evidence.length}</span>
                      </button>
                    </div>
                    <div>
                      <button
                        type="button"
                        onClick={() => setActiveTab('findings')}
                        className="w-full flex items-center justify-between px-1.5 py-1 rounded hover:bg-slate-100 text-[11px] font-semibold text-slate-700 cursor-pointer"
                      >
                        <span>Investigation Findings</span>
                        <span className="font-mono text-[10px] text-slate-400">{findings.length}</span>
                      </button>
                    </div>
                    <div>
                      <button
                        type="button"
                        onClick={() => setActiveTab('takedowns')}
                        className="w-full flex items-center justify-between px-1.5 py-1 rounded hover:bg-slate-100 text-[11px] font-semibold text-slate-700 cursor-pointer"
                      >
                        <span>Takedown Requests</span>
                        <span className="font-mono text-[10px] text-slate-400">{takedowns.length}</span>
                      </button>
                    </div>
                    <div>
                      <button
                        type="button"
                        onClick={() => setActiveTab('referrals')}
                        className="w-full flex items-center justify-between px-1.5 py-1 rounded hover:bg-slate-100 text-[11px] font-semibold text-slate-700 cursor-pointer"
                      >
                        <span>SAPS Referrals</span>
                        <span className="font-mono text-[10px] text-slate-400">{referrals.length}</span>
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </aside>

            {/* Left Drag Handle */}
            <div
              onMouseDown={() => {
                draggingRef.current = 'left';
                document.body.style.cursor = 'col-resize';
              }}
              title="Drag to resize navigation panel"
              className="w-1 bg-transparent hover:bg-cyan-400/60 cursor-col-resize shrink-0 transition-colors"
            />
          </>
        )}

        {/* CENTRE PANEL: Active Workspace View */}
        <section
          className={`flex-1 min-w-0 ${
            activeTab === 'mapping' ? 'overflow-hidden flex flex-col' : 'overflow-y-auto p-5'
          }`}
        >
          {/* 1B. LIVE INTERACTIVE REPORT (VIDEO RECORDING BLUR STUDIO) */}
          {activeTab === 'bookmarks' && (
            <div className="max-w-5xl">
              <BookmarksTabView
                bookmarks={bookmarks}
                entities={entities}
                evidence={evidence}
                onToggleBookmark={handleToggleBookmark}
                onUpdateBookmarkNote={handleUpdateBookmarkNote}
                onInspectEntity={(ent) => {
                  setSelection({ kind: 'entity', item: ent });
                  if (rightCollapsed) setRightCollapsed(false);
                }}
                onInspectEvidence={(ev) => {
                  setSelection({ kind: 'evidence', item: ev });
                  if (rightCollapsed) setRightCollapsed(false);
                }}
                onOpenMapping={() => setActiveTab('mapping')}
                onOpenEvidenceVault={() => setActiveTab('evidence')}
              />
            </div>
          )}

          {activeTab === 'live_report' && (
            <InteractiveCaseReportView
              investigation={inv}
              entities={entities}
              evidence={evidence}
              findings={findings}
              timeline={timeline}
              takedowns={takedowns}
              referrals={referrals}
              onBackToWorkspace={() => setActiveTab('overview')}
              onOpenReportStudio={() => setActiveTab('report_studio')}
            />
          )}

          {/* 1. OVERVIEW */}
          {activeTab === 'overview' && (
            <div className="max-w-5xl space-y-5">
              {/* Top Operational KPI Strip */}
              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
                <div className="bg-white border border-slate-200 rounded-lg p-3">
                  <div className="text-[11px] text-slate-500">Evidence Items</div>
                  <div className="text-lg font-semibold font-mono tabular-nums text-slate-900 mt-0.5">
                    {evidence.length}
                  </div>
                </div>
                <div className="bg-white border border-slate-200 rounded-lg p-3">
                  <div className="text-[11px] text-slate-500">Indicators (IOCs)</div>
                  <div className="text-lg font-semibold font-mono tabular-nums text-slate-900 mt-0.5">
                    {indicatorEntities.length}
                  </div>
                </div>
                <div className="bg-white border border-slate-200 rounded-lg p-3">
                  <div className="text-[11px] text-slate-500">Findings</div>
                  <div className="text-lg font-semibold font-mono tabular-nums text-slate-900 mt-0.5">
                    {findings.length}
                  </div>
                </div>
                <div className="bg-white border border-slate-200 rounded-lg p-3">
                  <div className="text-[11px] text-slate-500">Takedown Requests</div>
                  <div className="text-lg font-semibold font-mono tabular-nums text-slate-900 mt-0.5">
                    {takedowns.length}
                  </div>
                </div>
                <div className="bg-white border border-slate-200 rounded-lg p-3">
                  <div className="text-[11px] text-slate-500">Related Cases</div>
                  <div className="text-lg font-semibold font-mono tabular-nums text-slate-900 mt-0.5">
                    {relatedInvestigations.length}
                  </div>
                </div>
                <div className="bg-white border border-slate-200 rounded-lg p-3">
                  <div className="text-[11px] text-slate-500">Verified Loss</div>
                  <BlurrableField itemKey={`ws-ov-loss-${inv.id}`} category="financial">
                    <div className="text-sm font-semibold font-mono tabular-nums text-red-700 mt-1">
                      {formatZar(inv.verified_loss_zar)}
                    </div>
                  </BlurrableField>
                </div>
              </div>

              {/* Executive Summary & Investigation Objectives */}
              <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <h2 className="text-sm font-semibold text-slate-900">Executive Summary & Investigation Objectives</h2>
                    <div className="text-[11px] text-slate-500">
                      Suspected Offence: {inv.suspected_offence || 'Electronic Communications / Cybercrimes Act'} · Confidentiality: {inv.confidentiality}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleSaveIncidentDetails()}
                    disabled={savingIncident}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium bg-[#0B192C] text-white rounded hover:bg-[#13294B] cursor-pointer"
                  >
                    <Save className="w-3.5 h-3.5" />
                    {savingIncident ? 'Saving...' : 'Save Summary'}
                  </button>
                </div>

                {activeHighlight &&
                  (countHighlightMatches(inv.summary, activeHighlight) > 0 ||
                    countHighlightMatches(inv.incident_description, activeHighlight) > 0 ||
                    countHighlightMatches(inv.saps_cas_number, activeHighlight) > 0) && (
                    <div className="p-3 rounded-md bg-amber-50/80 border border-amber-300 text-xs space-y-1.5">
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-amber-800">
                        Matched Case Narrative & Reference
                      </div>
                      {inv.saps_cas_number && (
                        <div className="font-mono text-[11px] text-slate-800">
                          SAPS CAS:{' '}
                          <HighlightText text={inv.saps_cas_number} highlight={activeHighlight} />
                        </div>
                      )}
                      {inv.summary && (
                        <p className="text-slate-800 leading-relaxed">
                          <HighlightText text={inv.summary} highlight={activeHighlight} />
                        </p>
                      )}
                      {inv.incident_description && inv.incident_description !== inv.summary && (
                        <p className="text-slate-700 leading-relaxed">
                          <HighlightText text={inv.incident_description} highlight={activeHighlight} />
                        </p>
                      )}
                    </div>
                  )}

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                  <div>
                    <label className="block text-[11px] font-semibold text-slate-600 mb-1">Summary</label>
                    <textarea
                      rows={3}
                      value={incidentDraft.summary}
                      onChange={(e) => setIncidentDraft((d) => ({ ...d, summary: e.target.value }))}
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded text-slate-800"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] font-semibold text-slate-600 mb-1">Investigation Objectives</label>
                    <textarea
                      rows={3}
                      value={incidentDraft.objectives}
                      onChange={(e) => setIncidentDraft((d) => ({ ...d, objectives: e.target.value }))}
                      placeholder="Define priority evidentiary, disruption, and referral objectives..."
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded text-slate-800"
                    />
                  </div>
                </div>
              </div>

              {/* Database-Derived Milestones & Progress */}
              <MilestonesPanel
                milestones={milestones}
                progress={progress}
                onRefresh={refreshAll}
                onNotify={notify}
              />

              {/* Key Findings & Open Tasks Side-by-Side */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-2.5">
                  <div className="flex items-center justify-between">
                    <h3 className="text-xs font-semibold text-slate-900">Key Findings ({findings.length})</h3>
                    <button
                      type="button"
                      onClick={() => setActiveTab('findings')}
                      className="text-[11px] text-cyan-800 hover:underline cursor-pointer"
                    >
                      View all
                    </button>
                  </div>
                  {findings.length === 0 ? (
                    <div className="text-xs text-slate-500">No findings documented yet.</div>
                  ) : (
                    <div className="divide-y divide-slate-100">
                      {findings.slice(0, 4).map((f) => (
                        <button
                          key={f.id}
                          type="button"
                          onClick={() => setSelection({ kind: 'finding', item: f })}
                          className="w-full text-left py-2 hover:bg-slate-50 px-1 rounded cursor-pointer"
                        >
                          <div className="flex items-center justify-between gap-2 text-[11px]">
                            <span className="font-mono text-slate-500">
                              <HighlightText text={f.finding_ref} highlight={activeHighlight} />
                            </span>
                            <span className="text-cyan-800 font-medium">{f.classification.replace(/_/g, ' ')}</span>
                          </div>
                          <div className="text-xs font-medium text-slate-900 mt-0.5">
                            <HighlightText text={f.title} highlight={activeHighlight} />
                          </div>
                        </button>
                      ))}
                    </div>
                  )}
                </div>

                <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-2.5">
                  <div className="flex items-center justify-between">
                    <h3 className="text-xs font-semibold text-slate-900">Open Tasks ({openTasks.length})</h3>
                    <button
                      type="button"
                      onClick={() => setActiveTab('tasks')}
                      className="text-[11px] text-cyan-800 hover:underline cursor-pointer"
                    >
                      Manage tasks
                    </button>
                  </div>
                  {openTasks.length === 0 ? (
                    <div className="text-xs text-slate-500">All tasks completed for this investigation.</div>
                  ) : (
                    <div className="divide-y divide-slate-100">
                      {openTasks.slice(0, 4).map((t) => (
                        <div key={t.id} className="py-2 flex items-start justify-between gap-2 text-xs">
                          <div>
                            <div className="font-medium text-slate-900">
                              <HighlightText text={t.title} highlight={activeHighlight} />
                            </div>
                            <div className="text-[11px] text-slate-500">
                              {t.assigned_to_name || 'Unassigned'} · {t.status.replace('_', ' ')}
                              {t.due_date ? ` · Due ${t.due_date.slice(0, 10)}` : ''}
                            </div>
                          </div>
                          <span className={`text-[11px] ${severityTextClass(t.priority)}`}>{t.priority}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              {/* Related Investigations */}
              {relatedInvestigations.length > 0 && (
                <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-2.5">
                  <div className="flex items-center justify-between">
                    <h3 className="text-xs font-semibold text-slate-900 flex items-center gap-1.5">
                      <Link2 className="w-3.5 h-3.5 text-cyan-700" />
                      Related Investigations ({relatedInvestigations.length})
                    </h3>
                    <span className="text-[11px] text-slate-500">
                      Shared indicators reflect analytical correlation, not automatic proof of common ownership.
                    </span>
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                    {relatedInvestigations.map((rel) => (
                      <button
                        key={rel.id}
                        type="button"
                        onClick={() => onOpenRelatedInvestigation(rel.case_ref)}
                        className="text-left p-3 border border-slate-200 rounded-md hover:border-cyan-500 hover:bg-slate-50 transition-colors cursor-pointer"
                      >
                        <div className="flex items-center justify-between gap-2 text-[11px]">
                          <span className="font-mono font-semibold text-cyan-900">
                            <HighlightText text={rel.case_ref} highlight={activeHighlight} />
                          </span>
                          <span className={severityTextClass(rel.severity)}>{rel.severity}</span>
                        </div>
                        <div className="text-xs font-semibold text-slate-900 mt-0.5">
                          <HighlightText text={rel.title} highlight={activeHighlight} />
                        </div>
                        <div className="text-[11px] text-slate-500 mt-1">
                          {rel.link_source} · {rel.reason}
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* 2. VICTIM & INCIDENT DETAILS */}
          {activeTab === 'incident' && (
            <form onSubmit={handleSaveIncidentDetails} className="max-w-4xl space-y-4">
              <div className="bg-amber-50 border border-amber-200 rounded-lg p-3 text-xs text-amber-950 flex items-start gap-2">
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-amber-700" />
                <div>
                  <span className="font-semibold">POPIA Data Protection Notice:</span> Confidential victim personal details
                  are masked by default unless you hold sensitive-viewing clearance and explicitly enable Sensitive View (audited).
                  Victim Name{' '}
                  <SensitiveValue
                    value={inv.victim_name || 'Not recorded'}
                    itemKey={`ws-vic-name-${inv.id}`}
                    forceSensitive={Boolean(inv.victim_name)}
                    className="font-mono font-semibold"
                    compact
                  />{' '}
                  · Contact{' '}
                  <SensitiveValue
                    value={inv.victim_contact || 'Not recorded'}
                    itemKey={`ws-vic-contact-${inv.id}`}
                    forceSensitive={Boolean(inv.victim_contact)}
                    className="font-mono font-semibold"
                    compact
                  />
                  .
                </div>
              </div>

              <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4 text-xs">
                <div className="flex items-center justify-between">
                  <h2 className="text-sm font-semibold text-slate-900">Victim & Incident Details</h2>
                  <button
                    type="submit"
                    disabled={savingIncident}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-[#0B192C] text-white rounded hover:bg-[#13294B] cursor-pointer"
                  >
                    <Save className="w-3.5 h-3.5" />
                    {savingIncident ? 'Saving...' : 'Save Dossier Changes'}
                  </button>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[11px] font-semibold text-slate-600 mb-1">Affected Organisations</label>
                    <input
                      value={incidentDraft.affected_organisations}
                      onChange={(e) => setIncidentDraft((d) => ({ ...d, affected_organisations: e.target.value }))}
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] font-semibold text-slate-600 mb-1">Impersonated Brands / Institutions</label>
                    <input
                      value={incidentDraft.impersonated_brands}
                      onChange={(e) => setIncidentDraft((d) => ({ ...d, impersonated_brands: e.target.value }))}
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                    />
                  </div>
                </div>

                <div>
                  <label className="block text-[11px] font-semibold text-slate-600 mb-1">Detailed Incident Description</label>
                  <textarea
                    rows={4}
                    value={incidentDraft.incident_description}
                    onChange={(e) => setIncidentDraft((d) => ({ ...d, incident_description: e.target.value }))}
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                  />
                </div>

                <div>
                  <label className="block text-[11px] font-semibold text-slate-600 mb-1">Victim Statement Summary (Allegation — Subject to Corroboration)</label>
                  <textarea
                    rows={3}
                    value={incidentDraft.victim_statement}
                    onChange={(e) => setIncidentDraft((d) => ({ ...d, victim_statement: e.target.value }))}
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                  />
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <div>
                    <label className="block text-[11px] font-semibold text-slate-600 mb-1">Reported Loss (ZAR)</label>
                    <input
                      type="number"
                      step="0.01"
                      value={incidentDraft.reported_loss_zar}
                      onChange={(e) => setIncidentDraft((d) => ({ ...d, reported_loss_zar: Number(e.target.value) }))}
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded font-mono tabular-nums"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] font-semibold text-slate-600 mb-1">Verified Loss (ZAR)</label>
                    <input
                      type="number"
                      step="0.01"
                      value={incidentDraft.verified_loss_zar}
                      onChange={(e) => setIncidentDraft((d) => ({ ...d, verified_loss_zar: Number(e.target.value) }))}
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded font-mono tabular-nums"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] font-semibold text-slate-600 mb-1">Recovered Funds (ZAR)</label>
                    <input
                      type="number"
                      step="0.01"
                      value={incidentDraft.recovered_funds_zar}
                      onChange={(e) => setIncidentDraft((d) => ({ ...d, recovered_funds_zar: Number(e.target.value) }))}
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded font-mono tabular-nums"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[11px] font-semibold text-slate-600 mb-1">Actions Taken</label>
                    <textarea
                      rows={3}
                      value={incidentDraft.actions_taken}
                      onChange={(e) => setIncidentDraft((d) => ({ ...d, actions_taken: e.target.value }))}
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] font-semibold text-slate-600 mb-1">Limitations & Attribution Caveats</label>
                    <textarea
                      rows={3}
                      value={incidentDraft.limitations}
                      onChange={(e) => setIncidentDraft((d) => ({ ...d, limitations: e.target.value }))}
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                    />
                  </div>
                </div>

                <div>
                  <label className="block text-[11px] font-semibold text-slate-600 mb-1">Investigation Outcome</label>
                  <textarea
                    rows={2}
                    value={incidentDraft.outcome}
                    onChange={(e) => setIncidentDraft((d) => ({ ...d, outcome: e.target.value }))}
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                  />
                </div>
              </div>
            </form>
          )}

          {/* 3. INVESTIGATION TREE EXPLORER */}
          {activeTab === 'tree' && (
            <div className="max-w-5xl space-y-4">
              <div className="bg-white border border-slate-200 rounded-lg p-4 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-sm font-semibold text-slate-900">
                    Automatic Investigation Tree — {inv.title} ({inv.case_ref})
                  </h2>
                  <p className="text-xs text-slate-500 mt-0.5">
                    Live hierarchical presentation of underlying investigation entities, evidence, findings, takedowns, and referrals without duplicating database records.
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <input
                    value={newBranchName}
                    onChange={(e) => setNewBranchName(e.target.value)}
                    placeholder="Add custom branch..."
                    className="px-2.5 py-1.5 text-xs border border-slate-300 rounded w-44"
                  />
                  <button
                    type="button"
                    onClick={addCustomBranch}
                    className="px-2.5 py-1.5 text-xs font-medium bg-[#0B192C] text-white rounded hover:bg-[#13294B] whitespace-nowrap cursor-pointer"
                  >
                    + Custom Branch
                  </button>
                  <button
                    type="button"
                    onClick={() => setActiveTab('mapping')}
                    className="px-2.5 py-1.5 text-xs font-medium border border-slate-300 rounded bg-white hover:bg-slate-50 whitespace-nowrap cursor-pointer"
                  >
                    Open Visual Map
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {treeBranches.map((branch) => (
                  <div key={branch.name} className="bg-white border border-slate-200 rounded-lg p-4 space-y-2.5">
                    <div className="flex items-center justify-between border-b border-slate-100 pb-2">
                      <span className="text-xs font-semibold text-slate-900">{branch.name}</span>
                      <span className="font-mono text-[11px] text-slate-500">{branch.entities.length} nodes</span>
                    </div>
                    {branch.entities.length === 0 ? (
                      <div className="text-xs text-slate-400 italic">No nodes recorded in this branch yet.</div>
                    ) : (
                      <div className="space-y-1.5">
                        {branch.entities.map((ent) => {
                          const childRels = relationships.filter(
                            (r) =>
                              r.source_entity_id === ent.id &&
                              ['domain', 'subdomain', 'ip_address'].includes(ent.entity_type)
                          );
                          const childEntities = childRels
                            .map((r) => entities.find((c) => c.id === r.target_entity_id))
                            .filter((c): c is InvestigationEntity => Boolean(c && c.id !== ent.id));

                          return (
                            <div key={ent.id} className="space-y-1">
                              <div className="p-2 rounded border border-slate-200 hover:border-cyan-500 hover:bg-slate-50 flex items-center justify-between gap-2 text-xs">
                                <button
                                  type="button"
                                  onClick={() => {
                                    setSelection({ kind: 'entity', item: ent });
                                    if (rightCollapsed) setRightCollapsed(false);
                                  }}
                                  className="flex items-center gap-2 min-w-0 flex-1 text-left cursor-pointer"
                                >
                                  <EntityIcon type={ent.entity_type} className="w-3.5 h-3.5 text-cyan-700 shrink-0" />
                                  <div className="min-w-0">
                                    <div className="font-medium text-slate-900 truncate">{ent.label}</div>
                                    <div className="font-mono text-[11px] text-slate-500 truncate">
                                      <SensitiveValue value={ent.value} itemKey={`tree-ent-${ent.id}`} entityType={ent.entity_type} compact />
                                    </div>
                                  </div>
                                </button>
                                <div className="flex items-center gap-1.5 shrink-0">
                                  <button
                                    type="button"
                                    onClick={() => handleToggleBookmark('entity', ent.id)}
                                    title={bookmarkedEntityIds.has(ent.id) ? 'Remove bookmark' : 'Star node to bookmarks'}
                                    className={`p-1 rounded border cursor-pointer transition-colors ${
                                      bookmarkedEntityIds.has(ent.id)
                                        ? 'border-amber-300 bg-amber-50 text-amber-500'
                                        : 'border-slate-200 bg-white text-slate-400 hover:text-amber-500 hover:border-amber-300'
                                    }`}
                                  >
                                    <Star className={`w-3 h-3 ${bookmarkedEntityIds.has(ent.id) ? 'fill-amber-400' : ''}`} />
                                  </button>
                                  <span className="text-[10px] font-mono text-slate-500">
                                    {ent.verification_status}
                                  </span>
                                  {['domain', 'subdomain', 'url', 'ip_address', 'crypto_wallet'].includes(ent.entity_type) && (
                                    <button
                                      type="button"
                                      onClick={() => setActiveTab('infrastructure')}
                                      title="Run passive intelligence enrichment"
                                      className="px-1.5 py-0.5 text-[10px] border border-cyan-200 bg-cyan-50 text-cyan-900 rounded hover:bg-cyan-100 cursor-pointer"
                                    >
                                      Enrich
                                    </button>
                                  )}
                                  <button
                                    type="button"
                                    onClick={() => launchGuidedTakedown(ent)}
                                    title="Draft guided provider takedown"
                                    className="px-1.5 py-0.5 text-[10px] border border-slate-200 bg-white text-slate-700 rounded hover:bg-slate-100 cursor-pointer"
                                  >
                                    Takedown
                                  </button>
                                </div>
                              </div>

                              {childEntities.length > 0 && (
                                <div className="ml-5 pl-2.5 border-l-2 border-slate-200 space-y-1">
                                  {childEntities.slice(0, 6).map((child) => (
                                    <button
                                      key={child.id}
                                      type="button"
                                      onClick={() => {
                                        setSelection({ kind: 'entity', item: child });
                                        if (rightCollapsed) setRightCollapsed(false);
                                      }}
                                      className="w-full text-left px-2 py-1 rounded bg-slate-50 hover:bg-cyan-50/60 border border-slate-200/80 flex items-center justify-between gap-2 text-[11px] cursor-pointer"
                                    >
                                      <span className="flex items-center gap-1.5 min-w-0 truncate">
                                        <EntityIcon type={child.entity_type} className="w-3 h-3 text-slate-500 shrink-0" />
                                        <span className="font-medium text-slate-800 truncate">{child.label}</span>
                                        <span className="font-mono text-slate-500 truncate">{child.value}</span>
                                      </span>
                                      <span className="font-mono text-[10px] text-slate-400 shrink-0">
                                        {ENTITY_TYPE_CATALOG[child.entity_type]?.label || child.entity_type}
                                      </span>
                                    </button>
                                  ))}
                                </div>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>
                ))}

                {/* Supporting Operational Branches */}
                <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-2">
                  <div className="flex items-center justify-between border-b border-slate-100 pb-2">
                    <span className="text-xs font-semibold text-slate-900">Digital Evidence Vault</span>
                    <button
                      type="button"
                      onClick={() => setActiveTab('evidence')}
                      className="text-[11px] text-cyan-800 hover:underline cursor-pointer"
                    >
                      Open Vault ({evidence.length})
                    </button>
                  </div>
                  {evidence.map((ev) => {
                    const evStarred = bookmarkedEvidenceIds.has(ev.id);
                    return (
                      <div
                        key={ev.id}
                        className="w-full p-2 rounded border border-slate-200 hover:border-cyan-500 text-xs flex items-center justify-between gap-2"
                      >
                        <button
                          type="button"
                          onClick={() => {
                            setSelection({ kind: 'evidence', item: ev });
                            if (rightCollapsed) setRightCollapsed(false);
                          }}
                          className="truncate font-medium text-slate-800 text-left flex-1 cursor-pointer"
                        >
                          <span className="font-mono text-cyan-800 mr-1.5">{ev.evidence_ref}</span>
                          {ev.title}
                        </button>
                        <div className="flex items-center gap-1.5 shrink-0">
                          <span className="font-mono text-[10px] text-slate-400">{ev.category}</span>
                          <button
                            type="button"
                            onClick={() => handleToggleBookmark('evidence', ev.id)}
                            title={evStarred ? 'Remove evidence bookmark' : 'Star evidence item'}
                            className={`p-1 rounded cursor-pointer ${
                              evStarred ? 'text-amber-500 bg-amber-50' : 'text-slate-400 hover:text-amber-500'
                            }`}
                          >
                            <Star className={`w-3 h-3 ${evStarred ? 'fill-amber-400' : ''}`} />
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>

                <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-2">
                  <div className="flex items-center justify-between border-b border-slate-100 pb-2">
                    <span className="text-xs font-semibold text-slate-900">Takedowns, Referrals & Outcome</span>
                    <span className="font-mono text-[11px] text-slate-500">
                      {takedowns.length} TD · {referrals.length} SAPS
                    </span>
                  </div>
                  <div className="text-xs text-slate-700 space-y-1.5">
                    <div>
                      <span className="font-semibold text-slate-900">Takedown Requests:</span> {takedowns.length} logged
                    </div>
                    <div>
                      <span className="font-semibold text-slate-900">SAPS / Hawks Referrals:</span> {referrals.length} prepared
                    </div>
                    <div>
                      <span className="font-semibold text-slate-900">Outcome:</span>{' '}
                      {inv.outcome || 'Investigation active — outcome pending completion.'}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* 4. RELATIONSHIP MAPPING (Embedded Full Visual Mapping Engine + Snapshots + Export) */}
          {activeTab === 'mapping' && (
            <React.Suspense
              fallback={
                <div className="p-8 text-xs text-slate-500 font-mono">Loading Visual Mapping Engine...</div>
              }
            >
              <MappingWorkspace
                investigationId={inv.id}
                embedded
                refreshKey={refreshKey + localRefresh}
                bookmarkedEntityIds={bookmarkedEntityIds}
                onToggleEntityBookmark={(ent) => handleToggleBookmark('entity', ent.id)}
                onCreateTakedownFromEntity={(ent) => onOpenTakedownPrefill(ent)}
                onSelectRelatedCase={(idOrRef) => onOpenRelatedInvestigation(idOrRef)}
                onGlobalRefresh={refreshAll}
              />
            </React.Suspense>
          )}

          {/* 5. EVIDENCE VAULT (Drag-Drop, Ctrl+V Paste, Folders, Non-Destructive Redaction) */}
          {activeTab === 'evidence' && (
            <div className="max-w-5xl space-y-4">
              <div className="flex items-center justify-end">
                <button
                  type="button"
                  onClick={handleQuickEvidenceExport}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-300 bg-white rounded hover:bg-slate-50 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5 text-cyan-700" /> Export Complete Evidence ZIP
                </button>
              </div>
              <EvidenceCaptureWorkspace
                investigationId={inv.id}
                evidence={evidence}
                entities={entities}
                onRefresh={refreshAll}
                onNotify={notify}
                bookmarkedEvidenceIds={bookmarkedEvidenceIds}
                onToggleEvidenceBookmark={(ev) => handleToggleBookmark('evidence', ev.id)}
                onSelectEvidence={(ev) => {
                  setSelection({ kind: 'evidence', item: ev });
                  if (rightCollapsed) setRightCollapsed(false);
                }}
              />
            </div>
          )}

          {/* 6. EMAIL ANALYSIS (Safe RFC 5322 / MIME Parser + Inert Attachment Quarantine) */}
          {activeTab === 'email' && (
            <div className="max-w-5xl">
              <EmailAnalyserTab
                investigationId={inv.id}
                analyses={emailAnalyses}
                onRefresh={refreshAll}
                onNotify={notify}
              />
            </div>
          )}

          {/* 7. SMS & MESSAGING ANALYSIS (+ Communication Channel Entities) */}
          {activeTab === 'messaging' && (
            <div className="max-w-5xl space-y-6">
              <MessagingAnalyserTab
                investigationId={inv.id}
                analyses={messagingAnalyses}
                onRefresh={refreshAll}
                onNotify={notify}
              />

              <div className="space-y-3 pt-4 border-t border-slate-200">
                <div className="flex items-center justify-between">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900">
                      Recorded Communication Channel Indicators ({commEntities.length})
                    </h3>
                    <p className="text-xs text-slate-500">
                      SMS lures, telephone numbers, WhatsApp, Telegram, email accounts, and social media profiles observed in this case.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setIndType('whatsapp_account');
                      setIndBranch('Communication Channels');
                      setModal('indicator');
                    }}
                    className="px-3 py-1.5 text-xs font-medium bg-[#0B192C] text-white rounded hover:bg-[#13294B] cursor-pointer"
                  >
                    + Add Channel
                  </button>
                </div>

                <div className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-100">
                  {commEntities.map((ent) => (
                    <div
                      key={ent.id}
                      onClick={() => {
                        setSelection({ kind: 'entity', item: ent });
                        if (rightCollapsed) setRightCollapsed(false);
                      }}
                      className="p-3.5 flex items-start justify-between gap-3 hover:bg-slate-50 cursor-pointer"
                    >
                      <div className="flex items-start gap-2.5">
                        <EntityIcon type={ent.entity_type} className="w-4 h-4 text-cyan-700 mt-0.5 shrink-0" />
                        <div>
                          <div className="text-xs font-semibold text-slate-900">
                            {ent.label}{' '}
                            <span className="font-normal text-slate-500">
                              · {ENTITY_TYPE_CATALOG[ent.entity_type]?.label || ent.entity_type}
                            </span>
                          </div>
                          <div className="font-mono text-xs text-slate-800 mt-0.5">
                            <SensitiveValue value={ent.value} itemKey={`comm-ent-${ent.id}`} entityType={ent.entity_type} />
                          </div>
                          {ent.notes && <div className="text-[11px] text-slate-600 mt-1">{ent.notes}</div>}
                        </div>
                      </div>
                      <span className="text-[11px] font-mono text-slate-500 shrink-0">{ent.verification_status}</span>
                    </div>
                  ))}
                  {commEntities.length === 0 && (
                    <div className="p-6 text-center text-xs text-slate-500">
                      No communication indicators recorded for this investigation yet.
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* 8. DOMAIN & INFRASTRUCTURE INTELLIGENCE (Passive Enrichment Engine + Technical Artifacts) */}
          {activeTab === 'infrastructure' && (
            <div className="max-w-5xl space-y-6">
              <EnrichmentPanel
                investigationId={inv.id}
                entities={entities}
                enrichmentRecords={enrichmentRecords}
                onRefresh={refreshAll}
                onNotify={notify}
              />

              <div className="space-y-3 pt-4 border-t border-slate-200">
                <div className="flex items-center justify-between">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900">
                      Recorded Technical Infrastructure Artifacts ({technicalEntities.length})
                    </h3>
                    <p className="text-xs text-slate-500">
                      Domains, subdomains, URLs, IP addresses, ASNs, registrars, hosting providers, DNS records, and TLS certificates.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setIndType('domain');
                      setIndBranch('Malicious Infrastructure');
                      setModal('indicator');
                    }}
                    className="px-3 py-1.5 text-xs font-medium bg-[#0B192C] text-white rounded hover:bg-[#13294B] cursor-pointer"
                  >
                    + Add Technical Indicator
                  </button>
                </div>

                <div className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-100">
                  {technicalEntities.map((ent) => (
                    <div
                      key={ent.id}
                      onClick={() => {
                        setSelection({ kind: 'entity', item: ent });
                        if (rightCollapsed) setRightCollapsed(false);
                      }}
                      className="p-3.5 flex flex-wrap items-center justify-between gap-3 hover:bg-slate-50 cursor-pointer"
                    >
                      <div className="flex items-start gap-2.5 min-w-0">
                        <Globe className="w-4 h-4 text-cyan-700 shrink-0 mt-0.5" />
                        <div className="min-w-0">
                          <div className="text-xs font-semibold text-slate-900">
                            {ent.label}{' '}
                            <span className="font-normal text-slate-500">
                              · {ENTITY_TYPE_CATALOG[ent.entity_type]?.label || ent.entity_type}
                            </span>
                          </div>
                          <div className="font-mono text-xs text-cyan-900 break-all">
                            <SensitiveValue value={ent.value} itemKey={`tech-ent-${ent.id}`} entityType={ent.entity_type} />
                          </div>
                          {ent.notes && <div className="text-[11px] text-slate-600 mt-0.5">{ent.notes}</div>}
                        </div>
                      </div>
                      <div className="flex items-center gap-3 text-[11px] shrink-0" onClick={(e) => e.stopPropagation()}>
                        <span className="font-mono text-slate-600">{ent.confidence_level} · {ent.verification_status}</span>
                        <button
                          type="button"
                          onClick={() => launchGuidedTakedown(ent)}
                          className="px-2 py-1 border border-slate-300 rounded text-slate-800 hover:bg-slate-100 cursor-pointer"
                        >
                          Request Takedown
                        </button>
                      </div>
                    </div>
                  ))}
                  {technicalEntities.length === 0 && (
                    <div className="p-6 text-center text-xs text-slate-500">
                      No technical infrastructure indicators recorded yet.
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* 8. FINANCIAL INTELLIGENCE */}
          {activeTab === 'financial' && (
            <div className="max-w-5xl space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="bg-white border border-slate-200 rounded-lg p-4">
                  <div className="text-[11px] text-slate-500">Reported Financial Loss (ZAR)</div>
                  <div className="text-lg font-semibold font-mono tabular-nums text-slate-900 mt-1">
                    {formatZar(inv.reported_loss_zar)}
                  </div>
                </div>
                <div className="bg-white border border-slate-200 rounded-lg p-4">
                  <div className="text-[11px] text-slate-500">Verified Financial Loss (ZAR)</div>
                  <div className="text-lg font-semibold font-mono tabular-nums text-red-700 mt-1">
                    {formatZar(inv.verified_loss_zar)}
                  </div>
                </div>
                <div className="bg-white border border-slate-200 rounded-lg p-4">
                  <div className="text-[11px] text-slate-500">Recovered / Frozen Funds (ZAR)</div>
                  <div className="text-lg font-semibold font-mono tabular-nums text-emerald-700 mt-1">
                    {formatZar(inv.recovered_funds_zar)}
                  </div>
                </div>
              </div>

              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-900">
                  Beneficiary Accounts, Wallets & Transactions ({financialEntities.length})
                </h2>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setActiveTab('mapping')}
                    className="px-2.5 py-1.5 text-xs border border-slate-300 bg-white rounded hover:bg-slate-50 cursor-pointer"
                  >
                    Open Financial Flow Map
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setIndType('bank_account');
                      setIndBranch('Financial Intelligence');
                      setIndSensitive(true);
                      setModal('indicator');
                    }}
                    className="px-3 py-1.5 text-xs font-medium bg-[#0B192C] text-white rounded hover:bg-[#13294B] cursor-pointer"
                  >
                    + Add Financial Entity
                  </button>
                </div>
              </div>

              <div className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-100">
                {financialEntities.map((ent) => (
                  <div
                    key={ent.id}
                    onClick={() => setSelection({ kind: 'entity', item: ent })}
                    className="p-3.5 flex items-start justify-between gap-3 hover:bg-slate-50 cursor-pointer"
                  >
                    <div>
                      <div className="text-xs font-semibold text-slate-900">
                        {ent.label} · {ENTITY_TYPE_CATALOG[ent.entity_type]?.label || ent.entity_type}
                      </div>
                      <div className="font-mono text-xs text-slate-800 mt-0.5">
                        <SensitiveValue value={ent.value} itemKey={`fin-ent-${ent.id}`} entityType={ent.entity_type} forceSensitive />
                        {ent.is_masked && (
                          <span className="ml-2 text-[10px] text-amber-700 font-sans font-semibold">
                            (POPIA Masked)
                          </span>
                        )}
                      </div>
                      {ent.notes && <div className="text-[11px] text-slate-600 mt-0.5">{ent.notes}</div>}
                    </div>
                    <span className="text-[11px] font-mono text-slate-500">{ent.confidence_level}</span>
                  </div>
                ))}
                {financialEntities.length === 0 && (
                  <div className="p-6 text-center text-xs text-slate-500">
                    No bank accounts, crypto wallets, or financial transactions recorded yet.
                  </div>
                )}
              </div>
            </div>
          )}

          {/* 9. INDICATORS OF COMPROMISE */}
          {activeTab === 'iocs' && (
            <div className="max-w-5xl space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-sm font-semibold text-slate-900">
                    Indicators of Compromise ({indicatorEntities.length})
                  </h2>
                  <p className="text-xs text-slate-500">
                    Authorised indicators strictly isolated to {inv.case_ref}.
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <input
                    value={iocQuery}
                    onChange={(e) => setIocQuery(e.target.value)}
                    placeholder="Filter indicators..."
                    className="px-2.5 py-1.5 text-xs border border-slate-300 rounded w-52 bg-white"
                  />
                  <button
                    type="button"
                    onClick={() => setModal('indicator')}
                    className="px-3 py-1.5 text-xs font-medium bg-[#0B192C] text-white rounded hover:bg-[#13294B] cursor-pointer"
                  >
                    + Add Indicator
                  </button>
                </div>
              </div>

              <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
                <table className="w-full text-xs text-left">
                  <thead className="bg-slate-50 border-b border-slate-200 text-[11px] text-slate-500">
                    <tr>
                      <th className="px-3.5 py-2.5 font-semibold">Type</th>
                      <th className="px-3.5 py-2.5 font-semibold">Indicator Value</th>
                      <th className="px-3.5 py-2.5 font-semibold">Branch</th>
                      <th className="px-3.5 py-2.5 font-semibold">Confidence / Status</th>
                      <th className="px-3.5 py-2.5 font-semibold text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {filteredIocs.map((ent) => {
                      const isSearchHit =
                        Boolean(activeHighlight) &&
                        (ent.id === targetEntityId ||
                          countHighlightMatches(ent.label, activeHighlight) > 0 ||
                          countHighlightMatches(ent.value, activeHighlight) > 0 ||
                          countHighlightMatches(ent.entity_type, activeHighlight) > 0);
                      return (
                        <tr
                          key={ent.id}
                          id={`ioc-row-${ent.id}`}
                          onClick={() => setSelection({ kind: 'entity', item: ent })}
                          className={`cursor-pointer transition-colors ${
                            isSearchHit
                              ? 'bg-amber-50/90 hover:bg-amber-100/70 ring-1 ring-inset ring-amber-400'
                              : 'hover:bg-slate-50'
                          }`}
                        >
                          <td className="px-3.5 py-2.5 whitespace-nowrap text-slate-700 font-medium">
                            <div>
                              <HighlightText
                                text={ENTITY_TYPE_CATALOG[ent.entity_type]?.label || ent.entity_type}
                                highlight={activeHighlight}
                              />
                            </div>
                            <div className="text-[10px] font-normal text-slate-500">
                              <HighlightText text={ent.label} highlight={activeHighlight} />
                            </div>
                          </td>
                          <td className="px-3.5 py-2.5 font-mono text-slate-900 break-all">
                            <SensitiveValue
                              value={ent.value}
                              itemKey={`ioc-ent-${ent.id}`}
                              entityType={ent.entity_type}
                              highlightTerm={activeHighlight}
                            />
                            {ent.is_masked && <span className="ml-1.5 text-[10px] text-amber-700 font-sans">Masked</span>}
                          </td>
                          <td className="px-3.5 py-2.5 text-slate-600 whitespace-nowrap">
                            <HighlightText text={ent.tree_branch} highlight={activeHighlight} />
                          </td>
                          <td className="px-3.5 py-2.5 font-mono text-[11px] text-slate-600 whitespace-nowrap">
                            {ent.confidence_level} · {ent.verification_status}
                          </td>
                        <td className="px-3.5 py-2.5 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                          <div className="inline-flex items-center gap-2">
                            <button
                              type="button"
                              onClick={() => handleToggleBookmark('entity', ent.id)}
                              title={bookmarkedEntityIds.has(ent.id) ? 'Remove bookmark' : 'Star indicator to bookmarks'}
                              className={`p-1 rounded cursor-pointer ${
                                bookmarkedEntityIds.has(ent.id)
                                  ? 'text-amber-500 bg-amber-50'
                                  : 'text-slate-400 hover:text-amber-500'
                              }`}
                            >
                              <Star className={`w-3.5 h-3.5 ${bookmarkedEntityIds.has(ent.id) ? 'fill-amber-400' : ''}`} />
                            </button>
                            <button
                              type="button"
                              onClick={() => onOpenTakedownPrefill(ent)}
                              className="text-cyan-800 hover:underline font-medium cursor-pointer"
                            >
                              Takedown
                            </button>
                          </div>
                        </td>
                      </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* 10. CHRONOLOGICAL TIMELINE (Unified from Case Audit Logs + Discoveries + Evidence + Manual Chronology) */}
          {activeTab === 'timeline' && (
            <InvestigationTimelineView
              timeline={timeline}
              auditLogs={data.audit || []}
              entities={entities}
              evidence={evidence}
              findings={findings}
              takedowns={takedowns}
              referrals={referrals}
              onAddTimelineEvent={() => setModal('timeline')}
              onSelectEntity={(ent) => setSelection({ kind: 'entity', item: ent })}
              onSelectEvidence={(ev) => setSelection({ kind: 'evidence', item: ev })}
            />
          )}

          {/* 11. FINDINGS */}
          {activeTab === 'findings' && (
            <div className="max-w-4xl space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-sm font-semibold text-slate-900">
                    Structured Investigation Findings ({findings.length})
                  </h2>
                  <p className="text-xs text-slate-500">
                    Strictly distinguishes Victim Allegations, Verified Observations, Technical Assessments, and Unknown Gaps.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setModal('finding')}
                  className="px-3 py-1.5 text-xs font-medium bg-[#0B192C] text-white rounded hover:bg-[#13294B] cursor-pointer"
                >
                  + Document Finding
                </button>
              </div>

              <div className="space-y-3">
                {findings.map((f) => (
                  <div
                    key={f.id}
                    onClick={() => setSelection({ kind: 'finding', item: f })}
                    className="bg-white border border-slate-200 rounded-lg p-4 space-y-1.5 hover:border-cyan-500 cursor-pointer text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-semibold text-cyan-900">
                          <HighlightText text={f.finding_ref} highlight={activeHighlight} />
                        </span>
                        <span className="text-slate-400">·</span>
                        <span
                          className={
                            f.classification === 'VERIFIED_OBSERVATION'
                              ? 'text-emerald-700 font-semibold'
                              : f.classification === 'ALLEGATION'
                              ? 'text-amber-700 font-semibold'
                              : f.classification === 'UNKNOWN_GAP'
                              ? 'text-red-700 font-semibold'
                              : 'text-cyan-800 font-semibold'
                          }
                        >
                          {f.classification.replace(/_/g, ' ')}
                        </span>
                      </div>
                      <span className="font-mono text-slate-500">
                        Confidence: {f.confidence_level} · {formatDateTime(f.created_at)}
                      </span>
                    </div>
                    <div className="text-sm font-semibold text-slate-900">
                      <HighlightText text={f.title} highlight={activeHighlight} />
                    </div>
                    <p className="text-slate-700 leading-relaxed whitespace-pre-wrap">
                      {activeHighlight && countHighlightMatches(f.description, activeHighlight) > 0 ? (
                        <HighlightText text={f.description} highlight={activeHighlight} />
                      ) : (
                        <SensitiveText text={f.description} keyPrefix={`fnd-desc-${f.id}`} />
                      )}
                    </p>
                    {f.supporting_evidence_ids.length > 0 && (
                      <div className="pt-1 text-[11px] font-mono text-slate-500">
                        Supporting Evidence:{' '}
                        {f.supporting_evidence_ids
                          .map((id) => evidence.find((e) => e.id === id)?.evidence_ref || id)
                          .join(', ')}
                      </div>
                    )}
                  </div>
                ))}
                {findings.length === 0 && (
                  <div className="bg-white border border-slate-200 rounded-lg p-8 text-center text-xs text-slate-500">
                    No findings recorded yet. Document a finding or convert an Investigator Notebook observation.
                  </div>
                )}
              </div>
            </div>
          )}

          {/* 12. INVESTIGATOR NOTEBOOK */}
          {activeTab === 'notebook' && (
            <div className="max-w-4xl">
              <InvestigatorNotebookTab
                investigationId={inv.id}
                entries={notebookEntries}
                evidence={evidence}
                entities={entities}
                onRefresh={refreshAll}
                onNotify={notify}
              />
            </div>
          )}

          {/* 12B. OSINT ANALYST NOTEBOOK */}
          {activeTab === 'osint_notebook' && (
            <div className="max-w-4xl">
              <OsintAnalystNotebookTab
                investigationId={inv.id}
                entries={osintAnalystNotebook}
                onRefresh={refreshAll}
                onNotify={notify}
              />
            </div>
          )}

          {/* 13. TASKS */}
          {activeTab === 'tasks' && (
            <div className="max-w-4xl">
              <InvestigationTasksTab
                investigationId={inv.id}
                tasks={tasks}
                users={users}
                onRefresh={refreshAll}
                onNotify={notify}
              />
            </div>
          )}

          {/* 14. RELATED INVESTIGATIONS & INDICATOR WATCHLIST */}
          {activeTab === 'related' && (
            <div className="max-w-5xl space-y-5">
              <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
                <div className="px-4 py-3 border-b border-slate-200 bg-slate-50 flex items-center justify-between">
                  <div>
                    <h2 className="text-sm font-semibold text-slate-900">
                      Related Investigations ({relatedInvestigations.length})
                    </h2>
                    <p className="text-xs text-slate-500">
                      Authorised cross-case indicator overlaps and campaign links. Shared infrastructure indicates correlation, not proof of common ownership.
                    </p>
                  </div>
                </div>
                <div className="divide-y divide-slate-100">
                  {relatedInvestigations.map((rel) => (
                    <button
                      key={rel.id}
                      type="button"
                      onClick={() => onOpenRelatedInvestigation(rel.case_ref)}
                      className="w-full text-left p-4 hover:bg-slate-50 flex flex-wrap items-center justify-between gap-3 text-xs cursor-pointer"
                    >
                      <div className="space-y-0.5 min-w-0">
                        <div className="font-mono text-[11px] text-cyan-800 font-semibold">
                          {rel.case_ref} · {rel.severity} · {formatCaseStatus(rel.status)}
                        </div>
                        <div className="text-sm font-semibold text-slate-900 truncate">{rel.title}</div>
                        <div className="text-[11px] text-slate-600">
                          Link Source: <span className="font-mono">{rel.link_source}</span>
                          {rel.reason && ` · ${rel.reason}`}
                        </div>
                      </div>
                      <span className="text-cyan-800 font-medium shrink-0">Open Workspace →</span>
                    </button>
                  ))}
                  {relatedInvestigations.length === 0 && (
                    <div className="p-6 text-center text-xs text-slate-500">
                      No authorised related investigations detected for {inv.case_ref} yet.
                    </div>
                  )}
                </div>
              </div>

              <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
                <div className="px-4 py-3 border-b border-slate-200 bg-slate-50">
                  <h3 className="text-sm font-semibold text-slate-900">
                    Investigation Indicator Watchlist ({watchlist.length})
                  </h3>
                  <p className="text-xs text-slate-500">
                    Monitored domains, IPs, telephone numbers, and financial accounts flagged from the Entity Intelligence Inspector.
                  </p>
                </div>
                <div className="divide-y divide-slate-100">
                  {watchlist.map((w) => (
                    <div key={w.id} className="p-3.5 flex items-center justify-between gap-3 text-xs">
                      <div className="min-w-0">
                        <div className="font-mono text-slate-900 break-all">
                          <SensitiveValue value={w.indicator_value} itemKey={`watch-${w.id}`} entityType={w.indicator_type} />
                        </div>
                        <div className="text-[11px] text-slate-500 mt-0.5">
                          {w.indicator_type} · Added {formatDateTime(w.created_at)}
                          {w.notes ? ` · ${w.notes}` : ''}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleRemoveWatchlist(w.id)}
                        className="px-2 py-1 text-[11px] border border-slate-300 rounded text-slate-700 hover:bg-slate-100 cursor-pointer shrink-0"
                      >
                        Remove
                      </button>
                    </div>
                  ))}
                  {watchlist.length === 0 && (
                    <div className="p-6 text-center text-xs text-slate-500">
                      No indicators watchlisted in this case yet. Select any entity and click "Add to Watchlist" in the inspector.
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* 15. TAKEDOWN CENTRE (Guided 9-Category Abuse & Takedown Generator) */}
          {activeTab === 'takedowns' && (
            <div className="max-w-5xl">
              <GuidedTakedownTab
                investigation={inv}
                entities={entities}
                takedowns={takedowns}
                prefillEntity={takedownDraftEntity}
                onClearPrefill={() => setTakedownDraftEntity(null)}
                onRefresh={refreshAll}
                onNotify={notify}
              />
            </div>
          )}

          {/* 16. SAPS REFERRALS (Guided SAPS Evidence Referral Wizard) */}
          {activeTab === 'referrals' && (
            <div className="max-w-5xl">
              <SapsReferralWizardTab
                investigation={inv}
                findings={findings}
                evidence={evidence}
                referrals={referrals}
                exportsList={exportJobs}
                onRefresh={refreshAll}
                onNotify={notify}
              />
            </div>
          )}

          {/* 17. REPORT STUDIO (11 Templates, Printable White-Background Preview, Four-Eyes Approval) */}
          {activeTab === 'report_studio' && (
            <div className="max-w-5xl">
              <ReportStudioTab
                investigation={inv}
                snapshots={reportSnapshots}
                activeUser={activeUser}
                onRefresh={refreshAll}
                onNotify={notify}
              />
            </div>
          )}

          {/* 18. EXPORT CENTRE (Controlled Disclosure Jobs, Verification, Evidence ZIP) */}
          {activeTab === 'exports' && (
            <div className="max-w-5xl">
              <WorkspaceExportCentre
                investigation={inv}
                exportsList={exportJobs}
                relatedCount={relatedInvestigations.length}
                activeUser={activeUser}
                onRefresh={refreshAll}
                onNotify={notify}
              />
            </div>
          )}

          {/* 17. AUDIT HISTORY */}
          {activeTab === 'audit' && (
            <div className="max-w-5xl space-y-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Investigation Audit History ({audit.length} cryptographic ledger entries)
                </h2>
                <p className="text-xs text-slate-500">
                  Tamper-evident hash-chained trail of every action taken inside {inv.case_ref}.
                </p>
              </div>
              <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
                <table className="w-full text-xs text-left">
                  <thead className="bg-slate-50 border-b border-slate-200 text-[11px] text-slate-500">
                    <tr>
                      <th className="px-3.5 py-2.5 font-semibold">Timestamp (UTC)</th>
                      <th className="px-3.5 py-2.5 font-semibold">Actor</th>
                      <th className="px-3.5 py-2.5 font-semibold">Action</th>
                      <th className="px-3.5 py-2.5 font-semibold">Details</th>
                      <th className="px-3.5 py-2.5 font-semibold">Ledger Hash</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {audit.map((a) => (
                      <tr key={a.id} className="hover:bg-slate-50">
                        <td className="px-3.5 py-2 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                          {formatDateTime(a.created_at)}
                        </td>
                        <td className="px-3.5 py-2 text-slate-800 whitespace-nowrap">{a.actor_name}</td>
                        <td className="px-3.5 py-2 font-mono text-[11px] font-semibold text-cyan-900 whitespace-nowrap">
                          {a.action}
                        </td>
                        <td className="px-3.5 py-2 text-slate-700">{a.details}</td>
                        <td className="px-3.5 py-2 font-mono text-[10px] text-slate-400 whitespace-nowrap">
                          {a.entry_hash.slice(0, 14)}...
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </section>

        {/* RIGHT PANEL: Contextual Inspector */}
        {!rightCollapsed && (
          <>
            <div
              onMouseDown={() => {
                draggingRef.current = 'right';
                document.body.style.cursor = 'col-resize';
              }}
              title="Drag to resize details inspector"
              className="w-1 bg-transparent hover:bg-cyan-400/60 cursor-col-resize shrink-0 transition-colors"
            />
            <aside
              style={{ width: `${rightWidth}px` }}
              className="bg-white border-l border-slate-200 flex flex-col shrink-0 overflow-y-auto p-4 space-y-4 text-xs"
            >
              <div className="flex items-center justify-between border-b border-slate-200 pb-2">
                <span className="text-[11px] font-semibold text-slate-500 uppercase tracking-wider">
                  {selection ? 'Selected Item Inspector' : 'Investigation Context'}
                </span>
                {selection && (
                  <button
                    type="button"
                    onClick={() => setSelection(null)}
                    className="text-[11px] text-cyan-800 hover:underline cursor-pointer"
                  >
                    Case Overview
                  </button>
                )}
              </div>

              {selection?.kind === 'entity' && (
                <EntityIntelligenceInspector
                  investigationId={inv.id}
                  entity={entities.find((e) => e.id === selection.item.id) || selection.item}
                  allEntities={entities}
                  relationships={relationships}
                  evidence={evidence}
                  enrichmentRecords={enrichmentRecords}
                  activeUser={activeUser}
                  onRefresh={refreshAll}
                  onNotify={notify}
                  onOpenEvidenceModal={() => setModal('evidence')}
                  onOpenFindingModal={(ent) => {
                    setFndTitle(`Observed Indicator: ${ent.label}`);
                    setFndDesc(`Indicator ${ent.value} (${ent.entity_type}) documented under ${inv.case_ref}.`);
                    setModal('finding');
                  }}
                  onOpenRelatedCase={(refOrId) => onOpenRelatedInvestigation(refOrId)}
                  onLaunchTakedown={(ent) => launchGuidedTakedown(ent)}
                  onSelectEntity={(ent) => setSelection({ kind: 'entity', item: ent })}
                  isBookmarked={bookmarkedEntityIds.has(selection.item.id)}
                  onToggleBookmark={(ent) => handleToggleBookmark('entity', ent.id)}
                />
              )}

              {selection?.kind === 'evidence' && (
                <div className="space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="font-mono text-xs font-semibold text-cyan-900">{selection.item.evidence_ref}</div>
                      <div className="text-sm font-semibold text-slate-900 mt-0.5 break-words">{selection.item.title}</div>
                      <div className="text-[11px] text-slate-500 mt-0.5">
                        {selection.item.file_name} · {selection.item.category}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleToggleBookmark('evidence', selection.item.id)}
                      title={
                        bookmarkedEvidenceIds.has(selection.item.id)
                          ? 'Remove evidence from workspace bookmarks'
                          : 'Star evidence item to workspace bookmarks'
                      }
                      className={`p-1.5 rounded-md border transition-colors shrink-0 cursor-pointer ${
                        bookmarkedEvidenceIds.has(selection.item.id)
                          ? 'bg-amber-50 border-amber-300 text-amber-500 hover:bg-amber-100'
                          : 'bg-white border-slate-200 text-slate-400 hover:text-amber-500 hover:border-amber-300'
                      }`}
                    >
                      <Star className={`w-4 h-4 ${bookmarkedEvidenceIds.has(selection.item.id) ? 'fill-amber-400' : ''}`} />
                    </button>
                  </div>
                  <div className="p-2 bg-slate-50 border border-slate-200 rounded space-y-1">
                    <div className="text-[10px] font-semibold text-slate-500 uppercase">SHA-256 Digest</div>
                    <div className="font-mono text-[10px] text-slate-800 break-all">{selection.item.sha256_hash}</div>
                  </div>
                  <div>
                    <div className="text-[11px] font-semibold text-slate-600">Chain of Custody</div>
                    <p className="text-slate-700 mt-0.5 leading-relaxed">{selection.item.custody_notes}</p>
                  </div>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => handleVerifyEvidence(selection.item)}
                      className="flex-1 py-1.5 bg-[#0B192C] text-white rounded hover:bg-[#13294B] font-medium cursor-pointer"
                    >
                      Verify SHA-256
                    </button>
                    <button
                      type="button"
                      onClick={() => apiDownload(`/api/evidence/${selection.item.id}/download`, selection.item.file_name)}
                      className="flex-1 py-1.5 border border-slate-300 rounded hover:bg-slate-50 font-medium text-slate-800 cursor-pointer"
                    >
                      Download
                    </button>
                  </div>
                </div>
              )}

              {selection?.kind === 'finding' && (
                <div className="space-y-3">
                  <div>
                    <div className="font-mono text-xs font-semibold text-cyan-900">{selection.item.finding_ref}</div>
                    <div className="text-[11px] font-semibold text-slate-600 mt-0.5">
                      {selection.item.classification.replace(/_/g, ' ')} · Confidence {selection.item.confidence_level}
                    </div>
                    <div className="text-sm font-semibold text-slate-900 mt-1">{selection.item.title}</div>
                  </div>
                  <p className="text-slate-700 leading-relaxed whitespace-pre-wrap">{selection.item.description}</p>
                </div>
              )}

              {!selection && (
                <div className="space-y-3.5">
                  <div className="space-y-1.5">
                    <div className="flex justify-between">
                      <span className="text-slate-500">Case Reference</span>
                      <span className="font-mono font-semibold text-slate-900">{inv.case_ref}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">Status</span>
                      <span className={statusTextClass(inv.status)}>{formatCaseStatus(inv.status)}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">Lead Investigator</span>
                      <span className="text-slate-900 font-medium">{inv.lead_investigator_name || inv.lead_investigator_id}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">Reviewer</span>
                      <span className="text-slate-800">{inv.reviewer_name || 'Unassigned'}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">Date Discovered</span>
                      <span className="font-mono text-slate-700">{inv.date_discovered?.slice(0, 10) || '—'}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">Date Reported</span>
                      <span className="font-mono text-slate-700">{inv.date_reported?.slice(0, 10) || '—'}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">SAPS CAS</span>
                      <span className="font-mono text-slate-800">{inv.saps_cas_number || 'Pending'}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">Retention Until</span>
                      <span className="font-mono text-slate-700">{inv.retention_until?.slice(0, 10) || '—'}</span>
                    </div>
                  </div>

                  {inv.impersonated_brands && (
                    <div className="pt-2 border-t border-slate-200">
                      <div className="text-[11px] font-semibold text-slate-600">Impersonated Brands</div>
                      <div className="text-slate-800 mt-0.5">{inv.impersonated_brands}</div>
                    </div>
                  )}

                  {inv.affected_organisations && (
                    <div className="pt-2 border-t border-slate-200">
                      <div className="text-[11px] font-semibold text-slate-600">Affected Organisations</div>
                      <div className="text-slate-800 mt-0.5">{inv.affected_organisations}</div>
                    </div>
                  )}

                  <div className="pt-2 border-t border-slate-200 space-y-1.5">
                    <div className="text-[11px] font-semibold text-slate-600">
                      Related Investigations ({relatedInvestigations.length})
                    </div>
                    {relatedInvestigations.length === 0 ? (
                      <div className="text-slate-400">No linked cases.</div>
                    ) : (
                      relatedInvestigations.map((rel) => (
                        <button
                          key={rel.id}
                          type="button"
                          onClick={() => onOpenRelatedInvestigation(rel.case_ref)}
                          className="w-full text-left p-2 rounded bg-slate-50 border border-slate-200 hover:border-cyan-500 cursor-pointer"
                        >
                          <div className="font-mono text-[11px] font-semibold text-cyan-900">{rel.case_ref}</div>
                          <div className="text-[11px] font-medium text-slate-800 truncate">{rel.title}</div>
                        </button>
                      ))
                    )}
                  </div>

                  <div className="pt-2 border-t border-slate-200 space-y-1">
                    <div className="text-[11px] font-semibold text-slate-600 flex items-center gap-1">
                      <Activity className="w-3 h-3 text-cyan-700" /> Recent Audit Activity
                    </div>
                    {audit.slice(0, 4).map((a) => (
                      <div key={a.id} className="text-[11px] text-slate-600 py-1 border-b border-slate-100 last:border-0">
                        <div className="font-mono text-[10px] text-slate-400">{formatDateTime(a.created_at)}</div>
                        <div className="text-slate-800">{a.details}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Persistent Quick Tasks Checklist in Right Panel (alongside Case Notes) */}
              <QuickTasksRightPanelSection
                investigationId={inv.id}
                tasks={tasks}
                activeUserId={activeUser?.id}
                highlightTerm={activeHighlight}
                onRefresh={refreshAll}
                onNotify={notify}
                onOpenFullTasks={() => setActiveTab('tasks')}
              />

              {/* Persistent Quick Notes section in Right Panel */}
              <QuickNotesRightPanelSection
                investigationId={inv.id}
                quickNotes={quickNotes}
                entities={entities}
                evidence={evidence}
                selectedEntity={selection?.kind === 'entity' ? selection.item : null}
                selectedEvidence={selection?.kind === 'evidence' ? selection.item : null}
                highlightTerm={activeHighlight}
                onRefresh={refreshAll}
                onNotify={notify}
                onOpenFullNotebook={() => setActiveTab('notebook')}
                onInspectEntity={(ent) => setSelection({ kind: 'entity', item: ent })}
                onInspectEvidence={(ev) => setSelection({ kind: 'evidence', item: ev })}
              />
            </aside>
          </>
        )}
      </div>

      {/* ==================== QUICK ACTION MODALS ==================== */}
      {modal && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg shadow-xl w-full max-w-lg overflow-hidden">
            <div className="bg-[#0B192C] text-white px-4 py-3 flex items-center justify-between">
              <span className="text-sm font-semibold">
                {modal === 'evidence' && 'Upload & Seal Digital Evidence (SHA-256)'}
                {modal === 'indicator' && 'Add Investigation Indicator (IOC)'}
                {modal === 'finding' && 'Document Formal Investigation Finding'}
                {modal === 'timeline' && 'Record Chronological Timeline Event'}
                {modal === 'referral' && 'Log SAPS / Hawks Law Enforcement Referral'}
                {modal === 'takedown' && 'Initiate Provider Takedown Request'}
              </span>
              <button type="button" onClick={() => setModal(null)} className="text-slate-400 hover:text-white cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>

            {modal === 'evidence' && (
              <form onSubmit={handleUploadEvidence} className="p-4 space-y-3 text-xs">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Evidence File *</label>
                  <input
                    type="file"
                    required
                    onChange={(e) => setEvFile(e.target.files?.[0] || null)}
                    className="w-full text-xs border border-slate-300 rounded p-1.5"
                  />
                </div>
                <div className="grid grid-cols-2 gap-2.5">
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">Artifact Title</label>
                    <input
                      value={evTitle}
                      onChange={(e) => setEvTitle(e.target.value)}
                      placeholder="e.g. Phishing landing page capture"
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                    />
                  </div>
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">Category</label>
                    <select
                      value={evCategory}
                      onChange={(e) => setEvCategory(e.target.value)}
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white"
                    >
                      <option>Screenshot</option>
                      <option>Email File (.eml/.msg)</option>
                      <option>SMS Screenshot</option>
                      <option>WhatsApp Conversation</option>
                      <option>PDF Document</option>
                      <option>Transaction Record</option>
                      <option>Supporting Technical Evidence</option>
                    </select>
                  </div>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Chain-of-Custody Notes</label>
                  <textarea
                    rows={2}
                    value={evCustody}
                    onChange={(e) => setEvCustody(e.target.value)}
                    placeholder="Acquisition method, source device, UTC timestamp..."
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                  />
                </div>
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <label className="block font-semibold text-slate-700">
                      Categories &amp; Forensic Tags
                    </label>
                    <button
                      type="button"
                      disabled={!evFile || evAiSuggesting}
                      onClick={handleSuggestEvidenceTags}
                      className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium bg-cyan-50 text-cyan-900 border border-cyan-300 rounded hover:bg-cyan-100 cursor-pointer disabled:opacity-50"
                    >
                      <Sparkles className="w-3 h-3 text-cyan-700" />
                      {evAiSuggesting ? 'Analysing...' : 'AI Auto-Tag Categories'}
                    </button>
                  </div>
                  <input
                    value={evTags}
                    onChange={(e) => setEvTags(e.target.value)}
                    placeholder="e.g. Financial, Cryptocurrency, Identity, Communications"
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                  />
                  {evAiSuggestion && (
                    <div className="p-2 rounded bg-cyan-50/60 border border-cyan-200 space-y-1 text-[11px]">
                      <div className="text-slate-700">{evAiSuggestion.rationale}</div>
                      <div className="flex flex-wrap gap-1">
                        {evAiSuggestion.categories.map((cat) => (
                          <span
                            key={cat}
                            className="px-1.5 py-0.5 rounded bg-cyan-700 text-white font-medium text-[10px]"
                          >
                            {cat}
                          </span>
                        ))}
                        {evAiSuggestion.suggestedTags.map((tg) => (
                          <span
                            key={tg}
                            className="px-1.5 py-0.5 rounded bg-white border border-slate-300 text-slate-700 font-mono text-[10px]"
                          >
                            #{tg}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
                <div className="flex flex-wrap gap-4 pt-1">
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input type="checkbox" checked={evSensitive} onChange={(e) => setEvSensitive(e.target.checked)} />
                    Contains POPIA Sensitive Data
                  </label>
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input type="checkbox" checked={evForLe} onChange={(e) => setEvForLe(e.target.checked)} />
                    Approved for SAPS/Hawks
                  </label>
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input type="checkbox" checked={evForTakedown} onChange={(e) => setEvForTakedown(e.target.checked)} />
                    Approved for Takedown
                  </label>
                </div>
                <div className="flex justify-end gap-2 pt-2 border-t border-slate-200">
                  <button type="button" onClick={() => setModal(null)} className="px-3 py-1.5 border border-slate-300 rounded cursor-pointer">
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={submittingModal || !evFile}
                    className="px-3.5 py-1.5 bg-[#0B192C] text-white rounded hover:bg-[#13294B] disabled:opacity-50 cursor-pointer"
                  >
                    {submittingModal ? 'Sealing...' : 'Seal & Store Evidence'}
                  </button>
                </div>
              </form>
            )}

            {modal === 'indicator' && (
              <form onSubmit={handleCreateIndicator} className="p-4 space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-2.5">
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">Entity / Indicator Type</label>
                    <select
                      value={indType}
                      onChange={(e) => setIndType(e.target.value as EntityTypeCode)}
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white"
                    >
                      {Object.values(ENTITY_TYPE_CATALOG)
                        .filter((t) => t.code !== 'investigation')
                        .map((t) => (
                          <option key={t.code} value={t.code}>
                            {t.label}
                          </option>
                        ))}
                    </select>
                  </div>
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">Tree Branch</label>
                    <select
                      value={indBranch}
                      onChange={(e) => setIndBranch(e.target.value)}
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white"
                    >
                      <option>Malicious Infrastructure</option>
                      <option>Communication Channels</option>
                      <option>Financial Intelligence</option>
                      <option>Incident</option>
                      {customBranches.map((b) => (
                        <option key={b}>{b}</option>
                      ))}
                    </select>
                  </div>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Indicator Value *</label>
                  <input
                    required
                    value={indValue}
                    onChange={(e) => setIndValue(e.target.value)}
                    placeholder="e.g. login-verify-za.example or 198.51.100.24"
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded font-mono"
                  />
                </div>
                <div className="grid grid-cols-2 gap-2.5">
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">Display Label</label>
                    <input
                      value={indLabel}
                      onChange={(e) => setIndLabel(e.target.value)}
                      placeholder="Optional friendly label"
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                    />
                  </div>
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">Confidence</label>
                    <select
                      value={indConfidence}
                      onChange={(e) => setIndConfidence(e.target.value as ConfidenceLevel)}
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white"
                    >
                      <option value="LOW">LOW</option>
                      <option value="MEDIUM">MEDIUM</option>
                      <option value="HIGH">HIGH</option>
                    </select>
                  </div>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Analytical Notes</label>
                  <textarea
                    rows={2}
                    value={indNotes}
                    onChange={(e) => setIndNotes(e.target.value)}
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                  />
                </div>
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input type="checkbox" checked={indSensitive} onChange={(e) => setIndSensitive(e.target.checked)} />
                  Mask value under POPIA by default (victim / account identifier)
                </label>
                <div className="flex justify-end gap-2 pt-2 border-t border-slate-200">
                  <button type="button" onClick={() => setModal(null)} className="px-3 py-1.5 border border-slate-300 rounded cursor-pointer">
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={submittingModal}
                    className="px-3.5 py-1.5 bg-[#0B192C] text-white rounded hover:bg-[#13294B] cursor-pointer"
                  >
                    Add Indicator
                  </button>
                </div>
              </form>
            )}

            {modal === 'finding' && (
              <form onSubmit={handleCreateFinding} className="p-4 space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-2.5">
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">Evidentiary Classification</label>
                    <select
                      value={fndClass}
                      onChange={(e) => setFndClass(e.target.value as InvestigationFinding['classification'])}
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white"
                    >
                      <option value="VERIFIED_OBSERVATION">Verified Observation</option>
                      <option value="TECHNICAL_ASSESSMENT">Technical Assessment</option>
                      <option value="ALLEGATION">Allegation (Unverified)</option>
                      <option value="UNKNOWN_GAP">Unknown / Intelligence Gap</option>
                    </select>
                  </div>
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">Confidence</label>
                    <select
                      value={fndConf}
                      onChange={(e) => setFndConf(e.target.value as ConfidenceLevel)}
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white"
                    >
                      <option value="HIGH">HIGH</option>
                      <option value="MEDIUM">MEDIUM</option>
                      <option value="LOW">LOW</option>
                    </select>
                  </div>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Finding Title *</label>
                  <input
                    required
                    value={fndTitle}
                    onChange={(e) => setFndTitle(e.target.value)}
                    placeholder="Concise, objective finding statement"
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Evidentiary Description *</label>
                  <textarea
                    required
                    rows={3}
                    value={fndDesc}
                    onChange={(e) => setFndDesc(e.target.value)}
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                  />
                </div>
                {evidence.length > 0 && (
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">Link Supporting Evidence</label>
                    <div className="max-h-24 overflow-y-auto border border-slate-200 rounded p-2 space-y-1">
                      {evidence.map((ev) => (
                        <label key={ev.id} className="flex items-center gap-2 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={fndEvIds.includes(ev.id)}
                            onChange={(e) =>
                              setFndEvIds((prev) =>
                                e.target.checked ? [...prev, ev.id] : prev.filter((x) => x !== ev.id)
                              )
                            }
                          />
                          <span className="font-mono text-cyan-900">{ev.evidence_ref}</span>
                          <span className="truncate text-slate-700">{ev.title}</span>
                        </label>
                      ))}
                    </div>
                  </div>
                )}
                <div className="flex justify-end gap-2 pt-2 border-t border-slate-200">
                  <button type="button" onClick={() => setModal(null)} className="px-3 py-1.5 border border-slate-300 rounded cursor-pointer">
                    Cancel
                  </button>
                  <button type="submit" disabled={submittingModal} className="px-3.5 py-1.5 bg-[#0B192C] text-white rounded cursor-pointer">
                    Record Finding
                  </button>
                </div>
              </form>
            )}

            {modal === 'timeline' && (
              <form onSubmit={handleCreateTimeline} className="p-4 space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-2.5">
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">Timeline Lane</label>
                    <select
                      value={tlLane}
                      onChange={(e) => setTlLane(e.target.value as TimelineEvent['lane'])}
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white"
                    >
                      <option value="INCIDENT">Incident</option>
                      <option value="INFRASTRUCTURE">Infrastructure</option>
                      <option value="COMMUNICATION">Communication</option>
                      <option value="FINANCIAL">Financial</option>
                      <option value="EVIDENCE">Evidence</option>
                      <option value="TAKEDOWN">Takedown</option>
                      <option value="LAW_ENFORCEMENT">Law Enforcement</option>
                    </select>
                  </div>
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">Event Timestamp</label>
                    <input
                      type="datetime-local"
                      value={tlTimestamp}
                      onChange={(e) => setTlTimestamp(e.target.value)}
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                    />
                  </div>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Event Title *</label>
                  <input
                    required
                    value={tlTitle}
                    onChange={(e) => setTlTitle(e.target.value)}
                    placeholder="e.g. Phishing domain registered via registrar"
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Description</label>
                  <textarea
                    rows={3}
                    value={tlDesc}
                    onChange={(e) => setTlDesc(e.target.value)}
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                  />
                </div>
                <div className="flex justify-end gap-2 pt-2 border-t border-slate-200">
                  <button type="button" onClick={() => setModal(null)} className="px-3 py-1.5 border border-slate-300 rounded cursor-pointer">
                    Cancel
                  </button>
                  <button type="submit" disabled={submittingModal} className="px-3.5 py-1.5 bg-[#0B192C] text-white rounded cursor-pointer">
                    Add Event
                  </button>
                </div>
              </form>
            )}

            {modal === 'referral' && (
              <form onSubmit={handleCreateReferral} className="p-4 space-y-3 text-xs">
                <div className="p-2.5 bg-amber-50 border border-amber-200 rounded text-[11px] text-amber-950">
                  This logs an SA Shield Investigator referral dossier for SAPS / Hawks (not an official SAPS form).
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Receiving Agency *</label>
                  <select
                    value={refAgency}
                    onChange={(e) => setRefAgency(e.target.value)}
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white"
                  >
                    <option>SAPS Cybercrime Unit</option>
                    <option>Hawks (DPCI) Serious Commercial Crime Unit</option>
                    <option>SAPS Local Detective Branch</option>
                    <option>Financial Intelligence Centre (FIC) Liaison</option>
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Station / Provincial Unit</label>
                  <input
                    value={refUnit}
                    onChange={(e) => setRefUnit(e.target.value)}
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                  />
                </div>
                <div className="grid grid-cols-2 gap-2.5">
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">SAPS CAS Number (if allocated)</label>
                    <input
                      value={refCas}
                      onChange={(e) => setRefCas(e.target.value)}
                      placeholder="e.g. CAS 184/04/2026"
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded font-mono"
                    />
                  </div>
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">Investigating Officer</label>
                    <input
                      value={refOfficer}
                      onChange={(e) => setRefOfficer(e.target.value)}
                      placeholder="e.g. Capt. M. Ndlovu"
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                    />
                  </div>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Referral Status</label>
                  <select
                    value={refStatus}
                    onChange={(e) => setRefStatus(e.target.value as LawEnforcementReferral['status'])}
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white"
                  >
                    <option value="PREPARED">Prepared</option>
                    <option value="APPROVED">Approved</option>
                    <option value="SUBMITTED">Submitted</option>
                    <option value="ACKNOWLEDGED">Acknowledged</option>
                  </select>
                </div>
                <div className="flex justify-end gap-2 pt-2 border-t border-slate-200">
                  <button type="button" onClick={() => setModal(null)} className="px-3 py-1.5 border border-slate-300 rounded cursor-pointer">
                    Cancel
                  </button>
                  <button type="submit" disabled={submittingModal} className="px-3.5 py-1.5 bg-[#0B192C] text-white rounded cursor-pointer">
                    Log Referral
                  </button>
                </div>
              </form>
            )}

            {modal === 'takedown' && (
              <form onSubmit={handleCreateTakedown} className="p-4 space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-2.5">
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">Provider / Abuse Desk *</label>
                    <input
                      required
                      value={tdProviderName}
                      onChange={(e) => setTdProviderName(e.target.value)}
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                    />
                  </div>
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">Request Type</label>
                    <select
                      value={tdType}
                      onChange={(e) => setTdType(e.target.value)}
                      className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white"
                    >
                      <option value="DOMAIN_SUSPENSION">Domain Suspension</option>
                      <option value="HOSTING_ABUSE">Hosting Abuse Complaint</option>
                      <option value="PHISHING_MITIGATION">CDN / Phishing Mitigation</option>
                      <option value="SMS_SMISHING_REPORT">Telecom Smishing Report</option>
                      <option value="ACCOUNT_SUSPENSION">Messaging / Social Account Suspension</option>
                      <option value="BANK_FRAUD_ALERT">Bank Fraud Alert</option>
                    </select>
                  </div>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Reported Indicator *</label>
                  <input
                    required
                    value={tdIndicator}
                    onChange={(e) => setTdIndicator(e.target.value)}
                    placeholder="Domain, IP, phone number, or account handle"
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded font-mono"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Malicious URLs (optional)</label>
                  <input
                    value={tdUrls}
                    onChange={(e) => setTdUrls(e.target.value)}
                    placeholder="https://..."
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded font-mono"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">POPIA-Minimised Activity Summary</label>
                  <textarea
                    rows={3}
                    value={tdDesc}
                    onChange={(e) => setTdDesc(e.target.value)}
                    placeholder="Include only technical observations; exclude victim personal data."
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                  />
                </div>
                <div className="flex justify-end gap-2 pt-2 border-t border-slate-200">
                  <button type="button" onClick={() => setModal(null)} className="px-3 py-1.5 border border-slate-300 rounded cursor-pointer">
                    Cancel
                  </button>
                  <button type="submit" disabled={submittingModal} className="px-3.5 py-1.5 bg-[#0B192C] text-white rounded cursor-pointer">
                    Create Takedown Draft
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

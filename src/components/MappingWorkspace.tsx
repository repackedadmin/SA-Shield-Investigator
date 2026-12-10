import {
  Background,
  BackgroundVariant,
  Connection,
  Controls,
  Edge,
  Handle,
  MarkerType,
  MiniMap,
  Node,
  NodeProps,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useEdgesState,
  useNodesState,
  useReactFlow,
} from '@xyflow/react';
import dagre from 'dagre';
import { toPng } from 'html-to-image';
import {
  Camera,
  ChevronDown,
  ChevronRight,
  Download,
  Filter,
  Flag,
  FolderTree,
  GitBranch,
  History,
  Layers,
  Link2,
  Maximize2,
  Minimize2,
  Network,
  Plus,
  Radar,
  Redo2,
  Save,
  ShieldAlert,
  Star,
  Trash2,
  Undo2,
  Wallet,
  X,
} from 'lucide-react';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { apiDownload, apiFetch } from '../lib/api';
import {
  ConfidenceLevel,
  ENTITY_TYPE_CATALOG,
  EntityRelationship,
  EntityTypeCode,
  EvidenceItem,
  Investigation,
  InvestigationEntity,
  RELATIONSHIP_TYPE_LABELS,
  RelationshipTypeCode,
  TimelineEvent,
  VerificationStatus,
} from '../types/investigation';
import { EntityIcon } from './EntityIcon';
import { SensitiveValue } from './SensitiveValue';

type MapMode = 'graph' | 'tree' | 'radial' | 'timeline' | 'financial';

interface Props {
  investigationId: string;
  refreshKey: number;
  embedded?: boolean;
  bookmarkedEntityIds?: Set<string>;
  onToggleEntityBookmark?: (entity: InvestigationEntity) => void;
  onCreateTakedownFromEntity: (entity: InvestigationEntity) => void;
  onSelectRelatedCase: (caseId: string) => void;
  onGlobalRefresh: () => void;
}

const DEFAULT_TREE_BRANCHES = [
  'Investigation',
  'Incident',
  'Malicious Infrastructure',
  'Communication Channels',
  'Financial Intelligence',
  'Findings',
  'External Referrals',
  'Takedown Requests',
  'Investigation Outcome',
];

function EntityNodeCard({ data, selected }: NodeProps) {
  const ent = data.entity as InvestigationEntity;
  const meta = ENTITY_TYPE_CATALOG[ent.entity_type] || ENTITY_TYPE_CATALOG.digital_evidence;
  const isClusterSummary = Boolean(data.isClusterSummary);
  const isBookmarked = Boolean(data.isBookmarked);
  const onToggleBookmark = data.onToggleBookmark as ((entity: InvestigationEntity) => void) | undefined;
  const onExpandCluster = data.onExpandCluster as ((clusterName: string) => void) | undefined;
  const effectiveCluster = (data.effectiveCluster as string | undefined) || ent.cluster_group || ent.tree_branch;
  const staggerIndex = Number(data.staggerIndex ?? 0);
  const isClusterMorph = Boolean(data.isClusterMorph);
  const staggerDelayMs = Math.min(staggerIndex, 18) * 18;

  return (
    <div
      style={{ '--sa-stagger-delay': `${staggerDelayMs}ms` } as React.CSSProperties}
      className={`w-[228px] bg-white rounded-lg border transition-shadow ${
        isClusterMorph ? 'sa-cluster-morph' : 'sa-node-enter'
      } ${
        isClusterSummary
          ? 'ring-2 ring-cyan-600/80 border-cyan-700 shadow-md'
          : selected
          ? 'ring-2 ring-blue-600 border-blue-600 shadow-md'
          : 'border-slate-300 shadow-xs hover:border-slate-400'
      }`}
    >
      <Handle type="target" position={Position.Top} className="!w-2 !h-2 !bg-slate-400" />
      <Handle type="target" position={Position.Left} id="left" className="!w-2 !h-2 !bg-slate-400" />
      <div
        className="px-3 py-2 flex items-center justify-between gap-2 border-b border-slate-100"
        style={{ backgroundColor: isClusterSummary ? '#ECFEFF' : meta.bgTint }}
      >
        <div className="flex items-center gap-1.5 min-w-0">
          <span style={{ color: isClusterSummary ? '#0E7490' : meta.color }} className="shrink-0">
            {isClusterSummary ? <Layers className="w-3.5 h-3.5" /> : <EntityIcon type={ent.entity_type} className="w-3.5 h-3.5" />}
          </span>
          <span
            className="text-[11px] font-semibold truncate"
            style={{ color: isClusterSummary ? '#155E75' : meta.color }}
          >
            {isClusterSummary ? `Cluster Pod: ${ent.cluster_group}` : meta.label}
          </span>
        </div>
        <div className="flex items-center gap-1 shrink-0">
          {onToggleBookmark && !isClusterSummary && (
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                onToggleBookmark(ent);
              }}
              title={isBookmarked ? 'Remove bookmark' : 'Star node to bookmarks'}
              className={`p-0.5 rounded hover:bg-white/70 cursor-pointer ${
                isBookmarked ? 'text-amber-500' : 'text-slate-400 hover:text-amber-500'
              }`}
            >
              <Star className={`w-3 h-3 ${isBookmarked ? 'fill-amber-400' : ''}`} />
            </button>
          )}
          <span className="text-[10px] font-mono tabular-nums text-slate-600 shrink-0">
            {isClusterSummary ? 'POD' : ent.confidence_level[0]}
          </span>
        </div>
      </div>
      <div className="px-3 py-2 space-y-1">
        <p className="text-xs font-semibold text-slate-900 truncate" title={ent.label}>
          {ent.label}
        </p>
        <div className="text-[11px] font-mono text-slate-600 truncate" title={ent.value}>
          {isClusterSummary ? (
            <span className="text-cyan-800 font-medium">{ent.value}</span>
          ) : (
            <SensitiveValue value={ent.value} itemKey={`map-node-${ent.id}`} entityType={ent.entity_type} compact />
          )}
        </div>
        <div className="flex items-center justify-between text-[10px] text-slate-500 pt-0.5">
          <span className="truncate max-w-[120px]" title={effectiveCluster || ent.verification_status}>
            {effectiveCluster ? `${effectiveCluster} · ${ent.verification_status}` : ent.verification_status}
          </span>
          <div className="flex items-center gap-1.5 font-mono tabular-nums shrink-0">
            {isClusterSummary && onExpandCluster && ent.cluster_group ? (
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  onExpandCluster(ent.cluster_group!);
                }}
                className="px-1.5 py-0.5 rounded bg-cyan-700 text-white text-[10px] font-sans font-semibold hover:bg-cyan-800 cursor-pointer"
              >
                Expand Pod
              </button>
            ) : (
              <>
                {ent.evidence_ids && ent.evidence_ids.length > 0 && <span>EV:{ent.evidence_ids.length}</span>}
                {ent.related_cases && ent.related_cases.length > 0 && (
                  <span className="text-amber-700 font-semibold">+{ent.related_cases.length} Case</span>
                )}
                {ent.is_masked && <span className="text-red-700 font-semibold">MASKED</span>}
              </>
            )}
          </div>
        </div>
      </div>
      <Handle type="source" position={Position.Bottom} className="!w-2 !h-2 !bg-slate-400" />
      <Handle type="source" position={Position.Right} id="right" className="!w-2 !h-2 !bg-slate-400" />
    </div>
  );
}

const nodeTypes = { entityNode: EntityNodeCard };

function computeDagreLayout(nodes: Node[], edges: Edge[], direction: 'TB' | 'LR' = 'TB') {
  const g = new dagre.graphlib.Graph();
  g.setDefaultEdgeLabel(() => ({}));
  g.setGraph({ rankdir: direction, nodesep: 42, ranksep: 78, marginx: 24, marginy: 24 });
  nodes.forEach((n) => g.setNode(n.id, { width: 232, height: 92 }));
  edges.forEach((e) => g.setEdge(e.source, e.target));
  dagre.layout(g);
  return nodes.map((n) => {
    const pos = g.node(n.id);
    return {
      ...n,
      position: { x: (pos?.x ?? 0) - 116, y: (pos?.y ?? 0) - 46 },
    };
  });
}

function computeRadialLayout(nodes: Node[], edges: Edge[], centerId: string) {
  if (nodes.length === 0) return nodes;
  const adj = new Map<string, Set<string>>();
  nodes.forEach((n) => adj.set(n.id, new Set()));
  edges.forEach((e) => {
    adj.get(e.source)?.add(e.target);
    adj.get(e.target)?.add(e.source);
  });

  const dist = new Map<string, number>();
  const queue: string[] = [centerId];
  dist.set(centerId, 0);
  while (queue.length > 0) {
    const cur = queue.shift()!;
    const d = dist.get(cur) ?? 0;
    for (const next of adj.get(cur) ?? []) {
      if (!dist.has(next)) {
        dist.set(next, d + 1);
        queue.push(next);
      }
    }
  }

  const rings = new Map<number, Node[]>();
  for (const n of nodes) {
    const ring = dist.get(n.id) ?? 3;
    const arr = rings.get(ring) ?? [];
    arr.push(n);
    rings.set(ring, arr);
  }

  const positioned: Node[] = [];
  for (const [ring, list] of rings.entries()) {
    if (ring === 0) {
      list.forEach((n) => positioned.push({ ...n, position: { x: 0, y: 0 } }));
    } else {
      const radius = ring * 310;
      list.forEach((n, idx) => {
        const angle = (2 * Math.PI * idx) / list.length - Math.PI / 2;
        positioned.push({
          ...n,
          position: { x: Math.cos(angle) * radius, y: Math.sin(angle) * radius },
        });
      });
    }
  }
  return positioned;
}

function computeClusterPodLayout(nodes: Node[]) {
  if (nodes.length === 0) return nodes;
  const groups = new Map<string, Node[]>();
  for (const n of nodes) {
    const clusterKey = String((n.data as any)?.effectiveCluster || 'Unclustered');
    const list = groups.get(clusterKey) || [];
    list.push(n);
    groups.set(clusterKey, list);
  }

  const clusterEntries = Array.from(groups.entries());
  const podColumns = Math.max(1, Math.min(3, Math.ceil(Math.sqrt(clusterEntries.length))));
  const podWidth = 580;
  const podHeight = 400;
  const positioned: Node[] = [];

  clusterEntries.forEach(([, memberNodes], clusterIdx) => {
    const podCol = clusterIdx % podColumns;
    const podRow = Math.floor(clusterIdx / podColumns);
    const originX = podCol * podWidth;
    const originY = podRow * podHeight;

    memberNodes.forEach((node, memberIdx) => {
      const innerCol = memberIdx % 2;
      const innerRow = Math.floor(memberIdx / 2);
      positioned.push({
        ...node,
        position: {
          x: originX + innerCol * 254,
          y: originY + innerRow * 116,
        },
      });
    });
  });

  return positioned;
}

function buildEdgeVisual(rel: EntityRelationship, isHorizontal: boolean): Edge {
  const confirmed = rel.verification_status === 'CONFIRMED' || rel.verification_status === 'VERIFIED';
  const suspected = rel.verification_status === 'SUSPECTED';
  const stroke = confirmed ? '#1D4ED8' : suspected ? '#D97706' : '#64748B';
  const strokeDasharray = confirmed ? undefined : suspected ? '6 4' : '2 4';
  const labelText = RELATIONSHIP_TYPE_LABELS[rel.relationship_type] || rel.relationship_type;

  return {
    id: rel.id,
    source: rel.source_entity_id,
    target: rel.target_entity_id,
    sourceHandle: isHorizontal ? 'right' : undefined,
    targetHandle: isHorizontal ? 'left' : undefined,
    label: rel.annotation ? `${labelText} (${rel.annotation})` : labelText,
    labelStyle: { fontSize: 10, fill: stroke, fontWeight: 600 },
    labelBgStyle: { fill: '#FFFFFF', fillOpacity: 0.92 },
    labelBgPadding: [4, 2] as [number, number],
    style: { stroke, strokeWidth: confirmed ? 2 : 1.6, strokeDasharray },
    markerEnd: { type: MarkerType.ArrowClosed, color: stroke, width: 16, height: 16 },
    data: { relationship: rel },
  };
}

function MappingWorkspaceInner({
  investigationId,
  refreshKey,
  embedded = false,
  bookmarkedEntityIds,
  onToggleEntityBookmark,
  onCreateTakedownFromEntity,
  onSelectRelatedCase,
  onGlobalRefresh,
}: Props) {
  const { fitView, getViewport, setViewport } = useReactFlow();
  const canvasWrapperRef = useRef<HTMLDivElement | null>(null);
  const pendingSnapshotRestoreRef = useRef<{
    positions: Record<string, { x: number; y: number }>;
    viewport: { x: number; y: number; zoom: number };
  } | null>(null);

  const [mode, setMode] = useState<MapMode>('graph');
  const [layoutDir, setLayoutDir] = useState<'TB' | 'LR'>('TB');
  const [fullScreen, setFullScreen] = useState(false);

  const [investigation, setInvestigation] = useState<Investigation | null>(null);
  const [entities, setEntities] = useState<InvestigationEntity[]>([]);
  const [relationships, setRelationships] = useState<EntityRelationship[]>([]);
  const [evidence, setEvidence] = useState<EvidenceItem[]>([]);
  const [timeline, setTimeline] = useState<TimelineEvent[]>([]);
  const [savedLayouts, setSavedLayouts] = useState<any[]>([]);
  const [snapshots, setSnapshots] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [bannerMsg, setBannerMsg] = useState<string | null>(null);

  // Filters & Clustering
  const [searchQuery, setSearchQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState<string>('ALL');
  const [clusterGroupingMode, setClusterGroupingMode] = useState<'CLUSTER_GROUP' | 'TREE_BRANCH'>('CLUSTER_GROUP');
  const [clusterFilter, setClusterFilter] = useState<string>('ALL');
  const [excludedClusters, setExcludedClusters] = useState<string[]>([]);
  const [minConfidenceFilter, setMinConfidenceFilter] = useState<'ALL' | 'HIGH' | 'MEDIUM_PLUS'>('ALL');
  const [relStatusFilter, setRelStatusFilter] = useState<string>('ALL');
  const [hiddenRelTypes, setHiddenRelTypes] = useState<string[]>([]);
  const [collapsedClusters, setCollapsedClusters] = useState<string[]>([]);
  const [spatialClusterGrouping, setSpatialClusterGrouping] = useState<boolean>(false);
  const [clusterMorphTick, setClusterMorphTick] = useState<number>(0);
  const [showCanvasFilterHud, setShowCanvasFilterHud] = useState<boolean>(true);
  const [radialCenterId, setRadialCenterId] = useState<string | null>(null);

  // Tree branches state (custom branches allowed!)
  const [customBranches, setCustomBranches] = useState<string[]>([]);
  const [expandedBranches, setExpandedBranches] = useState<Record<string, boolean>>(() =>
    Object.fromEntries(DEFAULT_TREE_BRANCHES.map((b) => [b, true]))
  );
  const [newBranchName, setNewBranchName] = useState('');

  // Selection, Inspector & Context Menu
  const [selectedEntityId, setSelectedEntityId] = useState<string | null>(null);
  const [selectedRelId, setSelectedRelId] = useState<string | null>(null);
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; entity: InvestigationEntity } | null>(null);

  // Undo / Redo position stack
  const [undoStack, setUndoStack] = useState<Record<string, { x: number; y: number }>[]>([]);
  const [redoStack, setRedoStack] = useState<Record<string, { x: number; y: number }>[]>([]);

  // Modals
  const [showAddEntity, setShowAddEntity] = useState(false);
  const [showAddRel, setShowAddRel] = useState(false);
  const [showExportModal, setShowExportModal] = useState(false);
  const [showSnapshotModal, setShowSnapshotModal] = useState(false);
  const [snapshotNameInput, setSnapshotNameInput] = useState('');
  const [exportProfileId, setExportProfileId] = useState('red-provider');
  const [exportScope, setExportScope] = useState<'ALL' | 'FILTERED' | 'BRANCH'>('ALL');
  const [exportingMedia, setExportingMedia] = useState<'png' | 'svg' | 'branch-svg' | null>(null);

  // New Entity Form
  const [newEnt, setNewEnt] = useState({
    entity_type: 'domain' as EntityTypeCode,
    label: '',
    value: '',
    is_sensitive: false,
    confidence_level: 'HIGH' as ConfidenceLevel,
    verification_status: 'VERIFIED' as VerificationStatus,
    tree_branch: 'Malicious Infrastructure',
    cluster_group: '',
    tags: '',
    notes: '',
  });

  // New Relationship Form
  const [newRel, setNewRel] = useState({
    source_entity_id: '',
    target_entity_id: '',
    relationship_type: 'RESOLVES_TO' as RelationshipTypeCode,
    confidence_level: 'HIGH' as ConfidenceLevel,
    verification_status: 'VERIFIED' as VerificationStatus,
    explanation: '',
    annotation: '',
    evidence_ids: [] as string[],
  });

  // Editable Inspector State
  const [editNotes, setEditNotes] = useState('');
  const [editTags, setEditTags] = useState('');
  const [editBranch, setEditBranch] = useState('');
  const [editCluster, setEditCluster] = useState('');
  const [editConf, setEditConf] = useState<ConfidenceLevel>('MEDIUM');
  const [editStatus, setEditStatus] = useState<VerificationStatus>('VERIFIED');
  const [editEvIds, setEditEvIds] = useState<string[]>([]);

  const [editRelType, setEditRelType] = useState<RelationshipTypeCode>('ASSOCIATED_WITH');
  const [editRelConf, setEditRelConf] = useState<ConfidenceLevel>('MEDIUM');
  const [editRelStatus, setEditRelStatus] = useState<VerificationStatus>('VERIFIED');
  const [editRelExpl, setEditRelExpl] = useState('');
  const [editRelAnnot, setEditRelAnnot] = useState('');
  const [editRelEvIds, setEditRelEvIds] = useState<string[]>([]);

  const [rfNodes, setRfNodes, onNodesChange] = useNodesState<Node>([]);
  const [rfEdges, setRfEdges, onEdgesChange] = useEdgesState<Edge>([]);

  const loadGraphData = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiFetch<any>(`/api/investigations/${investigationId}`);
      setInvestigation(res.investigation);
      setEntities(res.entities);
      setRelationships(res.relationships);
      setEvidence(res.evidence);
      setTimeline(res.timeline);
      setSavedLayouts(res.layouts || []);
      setSnapshots(res.snapshots || []);
      const root = res.entities.find((e: InvestigationEntity) => e.entity_type === 'investigation') || res.entities[0];
      if (root) setRadialCenterId((prev) => prev || root.id);
    } catch (err: any) {
      setBannerMsg(err.message);
    } finally {
      setLoading(false);
    }
  }, [investigationId]);

  useEffect(() => {
    loadGraphData();
  }, [loadGraphData, refreshKey]);

  // Sync Inspector form when selection changes
  const selectedEntity = useMemo(() => entities.find((e) => e.id === selectedEntityId) || null, [entities, selectedEntityId]);
  const selectedRel = useMemo(() => relationships.find((r) => r.id === selectedRelId) || null, [relationships, selectedRelId]);

  useEffect(() => {
    if (selectedEntity) {
      setEditNotes(selectedEntity.notes || '');
      setEditTags((selectedEntity.tags || []).join(', '));
      setEditBranch(selectedEntity.tree_branch || 'Incident');
      setEditCluster(selectedEntity.cluster_group || '');
      setEditConf(selectedEntity.confidence_level);
      setEditStatus(selectedEntity.verification_status);
      setEditEvIds(selectedEntity.evidence_ids || []);
    }
  }, [selectedEntity]);

  useEffect(() => {
    if (selectedRel) {
      setEditRelType(selectedRel.relationship_type);
      setEditRelConf(selectedRel.confidence_level);
      setEditRelStatus(selectedRel.verification_status);
      setEditRelExpl(selectedRel.explanation || '');
      setEditRelAnnot(selectedRel.annotation || '');
      setEditRelEvIds(selectedRel.evidence_ids || []);
    }
  }, [selectedRel]);

  // Distinct clusters & branches
  const allBranches = useMemo(() => {
    const set = new Set([...DEFAULT_TREE_BRANCHES, ...customBranches, ...entities.map((e) => e.tree_branch).filter(Boolean)]);
    return Array.from(set);
  }, [entities, customBranches]);

  const getEntityEffectiveCluster = useCallback(
    (e: InvestigationEntity): string => {
      if (clusterGroupingMode === 'TREE_BRANCH') {
        return e.tree_branch || e.cluster_group || 'Unassigned Branch';
      }
      return e.cluster_group || e.tree_branch || '';
    },
    [clusterGroupingMode]
  );

  const allClusters = useMemo(() => {
    return Array.from(
      new Set(entities.map((e) => getEntityEffectiveCluster(e)).filter(Boolean))
    );
  }, [entities, getEntityEffectiveCluster]);

  const clusterCounts = useMemo(() => {
    const map = new Map<string, number>();
    for (const e of entities) {
      const c = getEntityEffectiveCluster(e);
      if (c) map.set(c, (map.get(c) || 0) + 1);
    }
    return map;
  }, [entities, getEntityEffectiveCluster]);

  const activeRelationshipTypes = useMemo(() => {
    const counts = new Map<RelationshipTypeCode, number>();
    for (const r of relationships) {
      counts.set(r.relationship_type, (counts.get(r.relationship_type) || 0) + 1);
    }
    return Array.from(counts.entries());
  }, [relationships]);

  const applyRelationshipPreset = useCallback(
    (preset: 'ALL' | 'NONE' | 'INVERT' | 'FINANCIAL' | 'INFRASTRUCTURE' | 'COMMS_ATTRIBUTION') => {
      const allPresent = activeRelationshipTypes.map(([t]) => t);
      if (preset === 'ALL') {
        setHiddenRelTypes([]);
        return;
      }
      if (preset === 'NONE') {
        setHiddenRelTypes(allPresent);
        return;
      }
      if (preset === 'INVERT') {
        setHiddenRelTypes((prev) => allPresent.filter((t) => !prev.includes(t)));
        return;
      }
      const finSet = new Set(['PAID_INTO', 'TRANSFERRED_TO', 'FUNDS', 'OWNS_ACCOUNT', 'LINKED_TO_TRANSACTION']);
      const infraSet = new Set([
        'RESOLVES_TO',
        'HOSTED_ON',
        'REGISTERED_BY',
        'USES_NAMESERVER',
        'ISSUED_CERTIFICATE',
        'REDIRECTS_TO',
        'SHARES_INFRASTRUCTURE_WITH',
      ]);
      const commsSet = new Set([
        'SENT_BY',
        'CONTACTED_VIA',
        'IMPERSONATES',
        'CONTROLS',
        'OPERATES',
        'ASSOCIATED_WITH',
        'TARGETS',
      ]);
      const targetSet =
        preset === 'FINANCIAL' ? finSet : preset === 'INFRASTRUCTURE' ? infraSet : commsSet;
      setHiddenRelTypes(allPresent.filter((t) => !targetSet.has(t)));
    },
    [activeRelationshipTypes]
  );

  // Filtered entities & relationships according to mode & filters
  const { visibleEntities, visibleRelationships } = useMemo(() => {
    let ents = entities.filter((e) => {
      if (typeFilter !== 'ALL' && e.entity_type !== typeFilter) return false;
      if (minConfidenceFilter === 'HIGH' && e.confidence_level !== 'HIGH') return false;
      if (
        minConfidenceFilter === 'MEDIUM_PLUS' &&
        e.confidence_level !== 'HIGH' &&
        e.confidence_level !== 'MEDIUM'
      ) {
        return false;
      }
      const effCluster = getEntityEffectiveCluster(e);
      if (effCluster && excludedClusters.includes(effCluster)) return false;
      if (clusterFilter === '__UNCLUSTERED__' && effCluster) return false;
      if (clusterFilter !== 'ALL' && clusterFilter !== '__UNCLUSTERED__' && effCluster !== clusterFilter) return false;
      const q = searchQuery.trim().toLowerCase();
      if (
        q &&
        !`${e.label} ${e.value} ${e.entity_type} ${effCluster} ${(e.tags || []).join(' ')}`
          .toLowerCase()
          .includes(q)
      ) {
        return false;
      }
      return true;
    });

    if (mode === 'financial') {
      const finTypes = new Set([
        'victim',
        'financial_transaction',
        'bank_account',
        'crypto_wallet',
        'organisation',
        'threat_actor',
        'investigation',
      ]);
      ents = ents.filter((e) => finTypes.has(e.entity_type));
    }

    // Handle collapsed clusters (keep first node as cluster representative)
    const collapsedRepMap = new Map<string, string>();
    const keptEnts: InvestigationEntity[] = [];
    for (const e of ents) {
      const effCluster = getEntityEffectiveCluster(e);
      if (effCluster && collapsedClusters.includes(effCluster)) {
        if (!collapsedRepMap.has(effCluster)) {
          collapsedRepMap.set(effCluster, e.id);
          const members = ents.filter((m) => getEntityEffectiveCluster(m) === effCluster);
          keptEnts.push({
            ...e,
            cluster_group: effCluster,
            label: `${effCluster} (${members.length} entities)`,
            value: `Collapsed cluster — click to expand`,
          });
        }
      } else {
        keptEnts.push(e);
      }
    }

    const visibleIds = new Set(keptEnts.map((e) => e.id));
    const rels = relationships.filter((r) => {
      if (!visibleIds.has(r.source_entity_id) || !visibleIds.has(r.target_entity_id)) return false;
      if (hiddenRelTypes.includes(r.relationship_type)) return false;
      if (relStatusFilter === 'CONFIRMED' && r.verification_status !== 'CONFIRMED' && r.verification_status !== 'VERIFIED') return false;
      if (relStatusFilter === 'SUSPECTED' && r.verification_status !== 'SUSPECTED' && r.verification_status !== 'UNVERIFIED') return false;
      return true;
    });

    return { visibleEntities: keptEnts, visibleRelationships: rels };
  }, [
    entities,
    relationships,
    typeFilter,
    minConfidenceFilter,
    clusterFilter,
    excludedClusters,
    searchQuery,
    relStatusFilter,
    hiddenRelTypes,
    collapsedClusters,
    mode,
    getEntityEffectiveCluster,
  ]);

  const handleExpandClusterPod = useCallback((clusterName: string) => {
    setCollapsedClusters((prev) => prev.filter((c) => c !== clusterName));
    setClusterMorphTick((t) => t + 1);
  }, []);

  // Build React Flow nodes/edges whenever mode, data, or layout changes
  useEffect(() => {
    if (mode === 'timeline') return;

    const isHorizontal = mode === 'financial' || (mode === 'graph' && layoutDir === 'LR');
    const rawNodes: Node[] = visibleEntities.map((e, idx) => ({
      id: e.id,
      type: 'entityNode',
      position: { x: e.pos_x ?? 0, y: e.pos_y ?? 0 },
      data: {
        entity: e,
        isClusterSummary: Boolean(e.cluster_group && collapsedClusters.includes(e.cluster_group)),
        isBookmarked: Boolean(bookmarkedEntityIds?.has(e.id)),
        onToggleBookmark: onToggleEntityBookmark,
        onExpandCluster: handleExpandClusterPod,
        effectiveCluster: getEntityEffectiveCluster(e),
        staggerIndex: idx,
        isClusterMorph: clusterMorphTick > 0,
      },
    }));

    const rawEdges: Edge[] = visibleRelationships.map((r) => buildEdgeVisual(r, isHorizontal));

    const pendingRestore = pendingSnapshotRestoreRef.current;
    if (pendingRestore) {
      pendingSnapshotRestoreRef.current = null;
      const restoredNodes = rawNodes.map((n) =>
        pendingRestore.positions[n.id] ? { ...n, position: pendingRestore.positions[n.id] } : n
      );
      setRfNodes(restoredNodes);
      setRfEdges(rawEdges);
      setTimeout(() => setViewport(pendingRestore.viewport, { duration: 250 }), 60);
      return;
    }

    let laidOut: Node[];
    if (spatialClusterGrouping) {
      laidOut = computeClusterPodLayout(rawNodes);
    } else if (mode === 'radial') {
      const center = radialCenterId && rawNodes.some((n) => n.id === radialCenterId) ? radialCenterId : rawNodes[0]?.id || '';
      laidOut = computeRadialLayout(rawNodes, rawEdges, center);
    } else if (mode === 'financial') {
      laidOut = computeDagreLayout(rawNodes, rawEdges, 'LR');
    } else if (mode === 'tree') {
      // Hierarchical tree layout connecting branches logically without duplicating DB entities
      laidOut = computeDagreLayout(rawNodes, rawEdges, 'TB');
    } else {
      // Interactive graph: use saved pos_x/pos_y if most nodes have them and no cluster morph was requested, otherwise Dagre
      const hasSaved = rawNodes.filter((n) => {
        const ent = (n.data as any).entity as InvestigationEntity;
        return ent.pos_x !== null && ent.pos_y !== null;
      }).length;
      laidOut =
        clusterMorphTick === 0 && hasSaved >= Math.max(2, rawNodes.length * 0.5)
          ? rawNodes
          : computeDagreLayout(rawNodes, rawEdges, layoutDir);
    }

    setRfNodes(laidOut);
    setRfEdges(rawEdges);
    setTimeout(() => fitView({ padding: 0.16, duration: 280 }), 60);
  }, [
    visibleEntities,
    visibleRelationships,
    mode,
    layoutDir,
    radialCenterId,
    collapsedClusters,
    spatialClusterGrouping,
    clusterMorphTick,
    bookmarkedEntityIds,
    onToggleEntityBookmark,
    handleExpandClusterPod,
    getEntityEffectiveCluster,
    setRfNodes,
    setRfEdges,
    fitView,
    setViewport,
  ]);

  function pushUndoSnapshot() {
    const snap: Record<string, { x: number; y: number }> = {};
    rfNodes.forEach((n) => {
      snap[n.id] = { x: n.position.x, y: n.position.y };
    });
    setUndoStack((prev) => [...prev.slice(-15), snap]);
    setRedoStack([]);
  }

  function handleUndo() {
    if (undoStack.length === 0) return;
    const prevPos = undoStack[undoStack.length - 1];
    const currentPos: Record<string, { x: number; y: number }> = {};
    rfNodes.forEach((n) => (currentPos[n.id] = { ...n.position }));
    setRedoStack((r) => [...r, currentPos]);
    setUndoStack((u) => u.slice(0, -1));
    setRfNodes((nds) => nds.map((n) => (prevPos[n.id] ? { ...n, position: prevPos[n.id] } : n)));
  }

  function handleRedo() {
    if (redoStack.length === 0) return;
    const nextPos = redoStack[redoStack.length - 1];
    const currentPos: Record<string, { x: number; y: number }> = {};
    rfNodes.forEach((n) => (currentPos[n.id] = { ...n.position }));
    setUndoStack((u) => [...u, currentPos]);
    setRedoStack((r) => r.slice(0, -1));
    setRfNodes((nds) => nds.map((n) => (nextPos[n.id] ? { ...n, position: nextPos[n.id] } : n)));
  }

  function handleAutoLayout(dir: 'TB' | 'LR') {
    pushUndoSnapshot();
    setLayoutDir(dir);
    const laidOut = computeDagreLayout(rfNodes, rfEdges, dir);
    setRfNodes(laidOut);
    setTimeout(() => fitView({ padding: 0.16, duration: 250 }), 50);
  }

  async function handleNodeDragStop(_: any, node: Node) {
    try {
      await apiFetch(`/api/entities/${node.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ pos_x: Math.round(node.position.x), pos_y: Math.round(node.position.y) }),
      });
    } catch {
      // non-fatal position save
    }
  }

  function handleConnect(conn: Connection) {
    if (!conn.source || !conn.target) return;
    setNewRel((prev) => ({
      ...prev,
      source_entity_id: conn.source!,
      target_entity_id: conn.target!,
    }));
    setShowAddRel(true);
  }

  async function handleCreateEntity(e: React.FormEvent) {
    e.preventDefault();
    if (!newEnt.label.trim() || !newEnt.value.trim()) return;
    try {
      await apiFetch(`/api/investigations/${investigationId}/entities`, {
        method: 'POST',
        body: JSON.stringify({
          ...newEnt,
          cluster_group: newEnt.cluster_group.trim() || null,
          tags: newEnt.tags.split(',').map((t) => t.trim()).filter(Boolean),
        }),
      });
      setShowAddEntity(false);
      setNewEnt({
        entity_type: 'domain',
        label: '',
        value: '',
        is_sensitive: false,
        confidence_level: 'HIGH',
        verification_status: 'VERIFIED',
        tree_branch: 'Malicious Infrastructure',
        cluster_group: '',
        tags: '',
        notes: '',
      });
      setBannerMsg('Entity added and cross-case correlation scan refreshed.');
      await loadGraphData();
      onGlobalRefresh();
    } catch (err: any) {
      setBannerMsg(err.message);
    }
  }

  async function handleCreateRel(e: React.FormEvent) {
    e.preventDefault();
    if (!newRel.source_entity_id || !newRel.target_entity_id) return;
    try {
      await apiFetch(`/api/investigations/${investigationId}/relationships`, {
        method: 'POST',
        body: JSON.stringify(newRel),
      });
      setShowAddRel(false);
      setNewRel({
        source_entity_id: '',
        target_entity_id: '',
        relationship_type: 'RESOLVES_TO',
        confidence_level: 'HIGH',
        verification_status: 'VERIFIED',
        explanation: '',
        annotation: '',
        evidence_ids: [],
      });
      setBannerMsg('Evidence-backed relationship saved.');
      await loadGraphData();
    } catch (err: any) {
      setBannerMsg(err.message);
    }
  }

  async function handleSaveEntityInspector() {
    if (!selectedEntity) return;
    try {
      await apiFetch(`/api/entities/${selectedEntity.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          notes: editNotes,
          tags: editTags.split(',').map((t) => t.trim()).filter(Boolean),
          tree_branch: editBranch,
          cluster_group: editCluster.trim() || null,
          confidence_level: editConf,
          verification_status: editStatus,
          evidence_ids: editEvIds,
        }),
      });
      setBannerMsg(`Updated ${selectedEntity.label}.`);
      await loadGraphData();
    } catch (err: any) {
      setBannerMsg(err.message);
    }
  }

  async function handleDeleteEntity(id: string) {
    try {
      await apiFetch(`/api/entities/${id}`, { method: 'DELETE' });
      setSelectedEntityId(null);
      setContextMenu(null);
      setBannerMsg('Entity removed from investigation graph.');
      await loadGraphData();
      onGlobalRefresh();
    } catch (err: any) {
      setBannerMsg(err.message);
    }
  }

  async function handleSaveRelInspector() {
    if (!selectedRel) return;
    try {
      await apiFetch(`/api/relationships/${selectedRel.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          relationship_type: editRelType,
          confidence_level: editRelConf,
          verification_status: editRelStatus,
          explanation: editRelExpl,
          annotation: editRelAnnot,
          evidence_ids: editRelEvIds,
        }),
      });
      setBannerMsg('Relationship metadata and evidence links updated.');
      await loadGraphData();
    } catch (err: any) {
      setBannerMsg(err.message);
    }
  }

  async function handleDeleteRel(id: string) {
    try {
      await apiFetch(`/api/relationships/${id}`, { method: 'DELETE' });
      setSelectedRelId(null);
      setBannerMsg('Relationship removed.');
      await loadGraphData();
    } catch (err: any) {
      setBannerMsg(err.message);
    }
  }

  async function handleSaveLayout() {
    const positions: Record<string, { x: number; y: number }> = {};
    rfNodes.forEach((n) => (positions[n.id] = { x: Math.round(n.position.x), y: Math.round(n.position.y) }));
    const name = `${mode.toUpperCase()} Layout ${new Date().toISOString().slice(11, 16)}`;
    try {
      await apiFetch(`/api/investigations/${investigationId}/layouts`, {
        method: 'POST',
        body: JSON.stringify({ name, mode, positions, collapsedGroups: collapsedClusters }),
      });
      setBannerMsg(`Saved named layout "${name}".`);
      await loadGraphData();
    } catch (err: any) {
      setBannerMsg(err.message);
    }
  }

  function applySavedLayout(layout: any) {
    try {
      const positions = JSON.parse(layout.positions_json || '{}');
      pushUndoSnapshot();
      setRfNodes((nds) => nds.map((n) => (positions[n.id] ? { ...n, position: positions[n.id] } : n)));
      setBannerMsg(`Restored layout "${layout.name}".`);
    } catch {
      // ignore
    }
  }

  async function handleSaveSnapshot(e?: React.FormEvent) {
    if (e) e.preventDefault();
    const positions: Record<string, { x: number; y: number }> = {};
    rfNodes.forEach((n) => {
      positions[n.id] = { x: Math.round(n.position.x), y: Math.round(n.position.y) };
    });
    const viewport = mode === 'timeline' ? { x: 0, y: 0, zoom: 1 } : getViewport();
    const cleanName =
      snapshotNameInput.trim() || `${mode.toUpperCase()} Snapshot ${new Date().toISOString().slice(0, 16).replace('T', ' ')}`;
    try {
      const res = await apiFetch<{ id: string; sha256_hash: string; viewport: { x: number; y: number; zoom: number } }>(
        `/api/investigations/${investigationId}/snapshots`,
        {
          method: 'POST',
          body: JSON.stringify({
            snapshot_name: cleanName,
            mode,
            layoutDir,
            collapsedGroups: collapsedClusters,
            positions,
            viewport,
          }),
        }
      );
      setSnapshotNameInput('');
      setBannerMsg(
        `Saved graph snapshot "${cleanName}" (${Object.keys(positions).length} nodes, zoom ${Math.round(viewport.zoom * 100)}%, SHA-256: ${res.sha256_hash.slice(0, 12)}...).`
      );
      await loadGraphData();
    } catch (err: any) {
      setBannerMsg(err.message);
    }
  }

  async function handleRevertSnapshot(snapshotId: string) {
    try {
      const snap = await apiFetch<{
        id: string;
        snapshot_name: string;
        mode: MapMode;
        layoutDir: 'TB' | 'LR';
        collapsedGroups: string[];
        viewport: { x: number; y: number; zoom: number };
        positions: Record<string, { x: number; y: number }>;
      }>(`/api/snapshots/${snapshotId}?restore=true`);

      pushUndoSnapshot();
      const modeChanged = snap.mode !== mode;
      const dirChanged = snap.layoutDir !== layoutDir;
      const clustersChanged =
        JSON.stringify([...(snap.collapsedGroups || [])].sort()) !== JSON.stringify([...collapsedClusters].sort());

      if (modeChanged || dirChanged || clustersChanged) {
        pendingSnapshotRestoreRef.current = {
          positions: snap.positions || {},
          viewport: snap.viewport || { x: 0, y: 0, zoom: 1 },
        };
        setMode(snap.mode || 'graph');
        setLayoutDir(snap.layoutDir || 'TB');
        setCollapsedClusters(snap.collapsedGroups || []);
      } else {
        setRfNodes((nds) => nds.map((n) => (snap.positions?.[n.id] ? { ...n, position: snap.positions[n.id] } : n)));
        setTimeout(() => setViewport(snap.viewport || { x: 0, y: 0, zoom: 1 }, { duration: 250 }), 40);
      }

      setShowSnapshotModal(false);
      setBannerMsg(
        `Reverted view to snapshot "${snap.snapshot_name}" (zoom ${Math.round(((snap.viewport?.zoom as number) || 1) * 100)}%).`
      );
    } catch (err: any) {
      setBannerMsg(err.message);
    }
  }

  async function handleDeleteSnapshot(snapshotId: string) {
    try {
      await apiFetch(`/api/snapshots/${snapshotId}`, { method: 'DELETE' });
      setBannerMsg('Deleted graph snapshot.');
      await loadGraphData();
    } catch (err: any) {
      setBannerMsg(err.message);
    }
  }

  async function handleExportCurrentViewPng() {
    if (!canvasWrapperRef.current) return;
    setExportingMedia('png');
    try {
      const vp = mode === 'timeline' ? { x: 0, y: 0, zoom: 1 } : getViewport();
      const generatedAt = new Date().toISOString();
      const rawDataUrl = await toPng(canvasWrapperRef.current, {
        pixelRatio: 2,
        backgroundColor: '#F8FAFC',
        filter: (node) => {
          const cls = (node as HTMLElement)?.classList;
          return !cls?.contains('react-flow__controls');
        },
      });

      const img = await new Promise<HTMLImageElement>((resolve, reject) => {
        const el = new Image();
        el.onload = () => resolve(el);
        el.onerror = reject;
        el.src = rawDataUrl;
      });

      const headerH = 124;
      const footerH = 74;
      const canvas = document.createElement('canvas');
      canvas.width = Math.max(img.width, 1400);
      canvas.height = img.height + headerH + footerH;
      const ctx = canvas.getContext('2d')!;

      ctx.fillStyle = '#F8FAFC';
      ctx.fillRect(0, 0, canvas.width, canvas.height);

      // Midnight navy institutional header bar
      ctx.fillStyle = '#0B192C';
      ctx.fillRect(0, 0, canvas.width, headerH);
      ctx.fillStyle = '#22D3EE';
      ctx.fillRect(0, headerH - 4, canvas.width, 4);

      ctx.fillStyle = '#FFFFFF';
      ctx.font = 'bold 28px "Plus Jakarta Sans", system-ui, sans-serif';
      ctx.fillText(`SA SHIELD INVESTIGATOR — ${investigation?.case_ref || 'INVESTIGATION'}`, 32, 46);
      ctx.fillStyle = '#CBD5E1';
      ctx.font = '18px "Public Sans", system-ui, sans-serif';
      ctx.fillText(investigation?.title || 'Investigation Visual Relationship Map', 32, 82);
      ctx.fillStyle = '#94A3B8';
      ctx.font = '15px "IBM Plex Mono", monospace';
      ctx.fillText(
        `Mode: ${mode.toUpperCase()}  |  Zoom: ${Math.round(vp.zoom * 100)}%  |  Nodes: ${rfNodes.length}  |  Edges: ${rfEdges.length}  |  Timestamp: ${generatedAt}`,
        32,
        108
      );

      // Graph image centered
      const offsetX = Math.max(0, Math.floor((canvas.width - img.width) / 2));
      ctx.drawImage(img, offsetX, headerH);

      // Footer legend + non-attribution caution
      const fy = headerH + img.height;
      ctx.fillStyle = '#FFFFFF';
      ctx.fillRect(0, fy, canvas.width, footerH);
      ctx.strokeStyle = '#CBD5E1';
      ctx.beginPath();
      ctx.moveTo(0, fy);
      ctx.lineTo(canvas.width, fy);
      ctx.stroke();

      ctx.fillStyle = '#0F172A';
      ctx.font = '600 15px "Public Sans", system-ui, sans-serif';
      ctx.fillText(
        'Edge Legend:   ─── Confirmed / Verified (Solid Blue)    - - - Suspected (Dashed Amber)    ··· Unverified (Dotted Slate)',
        32,
        fy + 28
      );
      ctx.fillStyle = '#64748B';
      ctx.font = '13px "Public Sans", system-ui, sans-serif';
      ctx.fillText(
        'Analytical Notice: Shared infrastructure, telephone numbers, or financial accounts indicate correlation and are never conclusive proof of common ownership or criminal involvement.',
        32,
        fy + 54
      );

      const finalUrl = canvas.toDataURL('image/png');
      const stamp = generatedAt.slice(0, 19).replace(/[:T]/g, '-');
      const a = document.createElement('a');
      a.href = finalUrl;
      a.download = `${investigation?.case_ref || 'investigation'}_${mode}_${stamp}.png`;
      a.click();
      setBannerMsg(`Exported high-resolution PNG with case metadata & timestamp (${investigation?.case_ref}).`);
    } catch (err: any) {
      setBannerMsg(`PNG export error: ${err?.message}`);
    } finally {
      setExportingMedia(null);
    }
  }

  function handleExportCurrentViewSvg() {
    setExportingMedia('svg');
    try {
      const vp = mode === 'timeline' ? { x: 0, y: 0, zoom: 1 } : getViewport();
      const generatedAt = new Date().toISOString();
      const esc = (s: string) =>
        String(s || '')
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/"/g, '&quot;');

      const nodeW = 228;
      const nodeH = 92;
      const pad = 64;
      const headerH = 88;
      const footerH = 56;

      const xs = rfNodes.map((n) => n.position.x);
      const ys = rfNodes.map((n) => n.position.y);
      const minX = xs.length ? Math.min(...xs) : 0;
      const maxX = xs.length ? Math.max(...xs) + nodeW : 800;
      const minY = ys.length ? Math.min(...ys) : 0;
      const maxY = ys.length ? Math.max(...ys) + nodeH : 460;

      const graphW = Math.max(960, maxX - minX + pad * 2);
      const graphH = Math.max(460, maxY - minY + pad * 2);
      const totalW = graphW;
      const totalH = headerH + graphH + footerH;
      const ox = pad - minX;
      const oy = headerH + pad - minY;

      const nodeMap = new Map(rfNodes.map((n) => [n.id, n]));

      const edgesSvg = visibleRelationships
        .map((r) => {
          const s = nodeMap.get(r.source_entity_id);
          const t = nodeMap.get(r.target_entity_id);
          if (!s || !t) return '';
          const sx = s.position.x + ox + nodeW / 2;
          const sy = s.position.y + oy + nodeH / 2;
          const tx = t.position.x + ox + nodeW / 2;
          const ty = t.position.y + oy + nodeH / 2;
          const mx = (sx + tx) / 2;
          const my = (sy + ty) / 2;
          const isConfirmed = r.verification_status === 'CONFIRMED' || r.verification_status === 'VERIFIED';
          const isSuspected = r.verification_status === 'SUSPECTED';
          const stroke = isConfirmed ? '#1D4ED8' : isSuspected ? '#D97706' : '#64748B';
          const dash = isConfirmed ? '' : isSuspected ? 'stroke-dasharray="7 4"' : 'stroke-dasharray="2 4"';
          const label = RELATIONSHIP_TYPE_LABELS[r.relationship_type] || r.relationship_type;
          return `<g>
            <line x1="${sx.toFixed(1)}" y1="${sy.toFixed(1)}" x2="${tx.toFixed(1)}" y2="${ty.toFixed(1)}" stroke="${stroke}" stroke-width="${isConfirmed ? 2.2 : 1.8}" ${dash} marker-end="url(#arrow)" />
            <rect x="${(mx - 58).toFixed(1)}" y="${(my - 10).toFixed(1)}" width="116" height="18" rx="3" fill="#FFFFFF" stroke="#E2E8F0" />
            <text x="${mx.toFixed(1)}" y="${(my + 3).toFixed(1)}" text-anchor="middle" font-family="Public Sans, sans-serif" font-size="10" font-weight="600" fill="${stroke}">${esc(label.slice(0, 22))}</text>
          </g>`;
        })
        .join('\n');

      const nodesSvg = rfNodes
        .map((n) => {
          const ent = (n.data as any)?.entity as InvestigationEntity | undefined;
          if (!ent) return '';
          const meta = ENTITY_TYPE_CATALOG[ent.entity_type] || ENTITY_TYPE_CATALOG.digital_evidence;
          const x = n.position.x + ox;
          const y = n.position.y + oy;
          return `<g transform="translate(${x.toFixed(1)}, ${y.toFixed(1)})">
            <rect width="${nodeW}" height="${nodeH}" rx="8" fill="#FFFFFF" stroke="#CBD5E1" stroke-width="1.2" />
            <rect width="${nodeW}" height="28" rx="8" fill="${meta.bgTint}" />
            <rect y="20" width="${nodeW}" height="8" fill="${meta.bgTint}" />
            <line x1="0" y1="28" x2="${nodeW}" y2="28" stroke="#E2E8F0" />
            <text x="12" y="18" font-family="Plus Jakarta Sans, sans-serif" font-size="10" font-weight="700" fill="${meta.color}">${esc(meta.label.slice(0, 28))}</text>
            <text x="${nodeW - 10}" y="18" text-anchor="end" font-family="IBM Plex Mono, monospace" font-size="9" fill="#64748B">${esc(ent.confidence_level)}</text>
            <text x="12" y="48" font-family="Plus Jakarta Sans, sans-serif" font-size="12" font-weight="600" fill="#0F172A">${esc(ent.label.slice(0, 28))}</text>
            <text x="12" y="65" font-family="IBM Plex Mono, monospace" font-size="10" fill="#475569">${esc(ent.value.slice(0, 32))}</text>
            <text x="12" y="82" font-family="IBM Plex Mono, monospace" font-size="9" fill="#64748B">${esc(ent.verification_status)}${ent.is_masked ? ' · POPIA MASKED' : ''}</text>
          </g>`;
        })
        .join('\n');

      const svgDoc = `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="${totalH}" viewBox="0 0 ${totalW} ${totalH}">
  <metadata>
    <sa-shield-graph>
      <case-reference>${esc(investigation?.case_ref || '')}</case-reference>
      <investigation-title>${esc(investigation?.title || '')}</investigation-title>
      <view-mode>${esc(mode)}</view-mode>
      <zoom-level>${Math.round(vp.zoom * 100)}%</zoom-level>
      <generated-at>${esc(generatedAt)}</generated-at>
      <node-count>${rfNodes.length}</node-count>
      <relationship-count>${visibleRelationships.length}</relationship-count>
    </sa-shield-graph>
  </metadata>
  <defs>
    <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#475569" />
    </marker>
  </defs>
  <rect width="${totalW}" height="${totalH}" fill="#F8FAFC" />
  <rect width="${totalW}" height="${headerH}" fill="#0B192C" />
  <rect y="${headerH - 3}" width="${totalW}" height="3" fill="#22D3EE" />
  <text x="24" y="30" font-family="Plus Jakarta Sans, sans-serif" font-size="18" font-weight="700" fill="#FFFFFF">SA SHIELD INVESTIGATOR — ${esc(investigation?.case_ref || 'INVESTIGATION')}</text>
  <text x="24" y="52" font-family="Public Sans, sans-serif" font-size="13" fill="#CBD5E1">${esc(investigation?.title || '')}</text>
  <text x="24" y="72" font-family="IBM Plex Mono, monospace" font-size="11" fill="#94A3B8">Mode: ${esc(mode.toUpperCase())} · Zoom: ${Math.round(vp.zoom * 100)}% · Nodes: ${rfNodes.length} · Edges: ${visibleRelationships.length} · Generated: ${esc(generatedAt)}</text>
  <g>${edgesSvg}</g>
  <g>${nodesSvg}</g>
  <rect y="${headerH + graphH}" width="${totalW}" height="${footerH}" fill="#FFFFFF" />
  <line x1="0" y1="${headerH + graphH}" x2="${totalW}" y2="${headerH + graphH}" stroke="#CBD5E1" />
  <text x="24" y="${headerH + graphH + 22}" font-family="Public Sans, sans-serif" font-size="11" font-weight="600" fill="#0F172A">Edge Legend: Solid Blue = Confirmed/Verified · Dashed Amber = Suspected · Dotted Slate = Unverified</text>
  <text x="24" y="${headerH + graphH + 42}" font-family="Public Sans, sans-serif" font-size="10" fill="#64748B">Analytical Notice: Shared infrastructure, telephone numbers, or financial accounts indicate correlation and are never conclusive proof of common ownership or criminal involvement.</text>
</svg>`;

      const blob = new Blob([svgDoc], { type: 'image/svg+xml;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const stamp = generatedAt.slice(0, 19).replace(/[:T]/g, '-');
      const a = document.createElement('a');
      a.href = url;
      a.download = `${investigation?.case_ref || 'investigation'}_${mode}_${stamp}.svg`;
      a.click();
      URL.revokeObjectURL(url);
      setBannerMsg(`Exported high-resolution vector SVG with embedded metadata (${investigation?.case_ref}).`);
    } catch (err: any) {
      setBannerMsg(`SVG export error: ${err?.message}`);
    } finally {
      setExportingMedia(null);
    }
  }

  function computeSelectedBranchEntityIds(): Set<string> {
    if (!selectedEntity) return new Set<string>();
    const branchIds = new Set<string>([selectedEntity.id]);
    const branchName = selectedEntity.tree_branch;

    // Include entities in the same tree branch as the selected node
    if (branchName) {
      for (const ent of visibleEntities) {
        if (ent.tree_branch === branchName) branchIds.add(ent.id);
      }
    }

    // BFS outward along visible relationships from the selected node (up to 3 hops)
    const queue: { id: string; depth: number }[] = [{ id: selectedEntity.id, depth: 0 }];
    while (queue.length > 0) {
      const current = queue.shift()!;
      if (current.depth >= 3) continue;
      for (const r of visibleRelationships) {
        if (r.source_entity_id === current.id && !branchIds.has(r.target_entity_id)) {
          branchIds.add(r.target_entity_id);
          queue.push({ id: r.target_entity_id, depth: current.depth + 1 });
        } else if (r.target_entity_id === current.id && !branchIds.has(r.source_entity_id)) {
          branchIds.add(r.source_entity_id);
          queue.push({ id: r.source_entity_id, depth: current.depth + 1 });
        }
      }
    }
    return branchIds;
  }

  function handleExportSelectedBranchSvg() {
    if (!selectedEntity) {
      setBannerMsg('Select a node on the canvas first to export its branch.');
      return;
    }
    setExportingMedia('branch-svg');
    try {
      const branchIds = computeSelectedBranchEntityIds();
      const branchNodes = rfNodes.filter((n) => branchIds.has(n.id));
      const branchRels = visibleRelationships.filter(
        (r) => branchIds.has(r.source_entity_id) && branchIds.has(r.target_entity_id)
      );
      if (branchNodes.length === 0) {
        setBannerMsg('No visible nodes found for the selected branch.');
        return;
      }

      const vp = mode === 'timeline' ? { x: 0, y: 0, zoom: 1 } : getViewport();
      const generatedAt = new Date().toISOString();
      const branchLabel = selectedEntity.tree_branch || selectedEntity.label;
      const esc = (s: string) =>
        String(s || '')
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/"/g, '&quot;');

      const nodeW = 228;
      const nodeH = 92;
      const pad = 64;
      const headerH = 88;
      const footerH = 56;

      const xs = branchNodes.map((n) => n.position.x);
      const ys = branchNodes.map((n) => n.position.y);
      const minX = Math.min(...xs);
      const maxX = Math.max(...xs) + nodeW;
      const minY = Math.min(...ys);
      const maxY = Math.max(...ys) + nodeH;

      const graphW = Math.max(920, maxX - minX + pad * 2);
      const graphH = Math.max(420, maxY - minY + pad * 2);
      const totalW = graphW;
      const totalH = headerH + graphH + footerH;
      const ox = pad - minX;
      const oy = headerH + pad - minY;

      const nodeMap = new Map(branchNodes.map((n) => [n.id, n]));
      const edgesSvg = branchRels
        .map((r) => {
          const s = nodeMap.get(r.source_entity_id);
          const t = nodeMap.get(r.target_entity_id);
          if (!s || !t) return '';
          const sx = s.position.x + ox + nodeW / 2;
          const sy = s.position.y + oy + nodeH / 2;
          const tx = t.position.x + ox + nodeW / 2;
          const ty = t.position.y + oy + nodeH / 2;
          const mx = (sx + tx) / 2;
          const my = (sy + ty) / 2;
          const isConfirmed = r.verification_status === 'CONFIRMED' || r.verification_status === 'VERIFIED';
          const isSuspected = r.verification_status === 'SUSPECTED';
          const stroke = isConfirmed ? '#1D4ED8' : isSuspected ? '#D97706' : '#64748B';
          const dash = isConfirmed ? '' : isSuspected ? 'stroke-dasharray="7 4"' : 'stroke-dasharray="2 4"';
          const label = RELATIONSHIP_TYPE_LABELS[r.relationship_type] || r.relationship_type;
          return `<g>
            <line x1="${sx.toFixed(1)}" y1="${sy.toFixed(1)}" x2="${tx.toFixed(1)}" y2="${ty.toFixed(1)}" stroke="${stroke}" stroke-width="${isConfirmed ? 2.2 : 1.8}" ${dash} marker-end="url(#arrow-branch)" />
            <rect x="${(mx - 58).toFixed(1)}" y="${(my - 10).toFixed(1)}" width="116" height="18" rx="3" fill="#FFFFFF" stroke="#E2E8F0" />
            <text x="${mx.toFixed(1)}" y="${(my + 3).toFixed(1)}" text-anchor="middle" font-family="Public Sans, sans-serif" font-size="10" font-weight="600" fill="${stroke}">${esc(label.slice(0, 22))}</text>
          </g>`;
        })
        .join('\n');

      const nodesSvg = branchNodes
        .map((n) => {
          const ent = (n.data as any)?.entity as InvestigationEntity | undefined;
          if (!ent) return '';
          const meta = ENTITY_TYPE_CATALOG[ent.entity_type] || ENTITY_TYPE_CATALOG.digital_evidence;
          const x = n.position.x + ox;
          const y = n.position.y + oy;
          const isFocus = ent.id === selectedEntity.id;
          return `<g transform="translate(${x.toFixed(1)}, ${y.toFixed(1)})">
            <rect width="${nodeW}" height="${nodeH}" rx="8" fill="#FFFFFF" stroke="${isFocus ? '#0891B2' : '#CBD5E1'}" stroke-width="${isFocus ? '2.2' : '1.2'}" />
            <rect width="${nodeW}" height="28" rx="8" fill="${meta.bgTint}" />
            <rect y="20" width="${nodeW}" height="8" fill="${meta.bgTint}" />
            <line x1="0" y1="28" x2="${nodeW}" y2="28" stroke="#E2E8F0" />
            <text x="12" y="18" font-family="Plus Jakarta Sans, sans-serif" font-size="10" font-weight="700" fill="${meta.color}">${esc(meta.label.slice(0, 28))}</text>
            <text x="${nodeW - 10}" y="18" text-anchor="end" font-family="IBM Plex Mono, monospace" font-size="9" fill="#64748B">${esc(ent.confidence_level)}</text>
            <text x="12" y="48" font-family="Plus Jakarta Sans, sans-serif" font-size="12" font-weight="600" fill="#0F172A">${esc(ent.label.slice(0, 28))}</text>
            <text x="12" y="65" font-family="IBM Plex Mono, monospace" font-size="10" fill="#475569">${esc(ent.value.slice(0, 32))}</text>
            <text x="12" y="82" font-family="IBM Plex Mono, monospace" font-size="9" fill="#64748B">${esc(ent.verification_status)}${ent.is_masked ? ' · POPIA MASKED' : ''}</text>
          </g>`;
        })
        .join('\n');

      const svgDoc = `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="${totalH}" viewBox="0 0 ${totalW} ${totalH}">
  <metadata>
    <sa-shield-graph>
      <case-reference>${esc(investigation?.case_ref || '')}</case-reference>
      <investigation-title>${esc(investigation?.title || '')}</investigation-title>
      <export-scope>SELECTED_BRANCH</export-scope>
      <branch-name>${esc(branchLabel)}</branch-name>
      <anchor-entity>${esc(selectedEntity.label)}</anchor-entity>
      <view-mode>${esc(mode)}</view-mode>
      <zoom-level>${Math.round(vp.zoom * 100)}%</zoom-level>
      <generated-at>${esc(generatedAt)}</generated-at>
      <node-count>${branchNodes.length}</node-count>
      <relationship-count>${branchRels.length}</relationship-count>
    </sa-shield-graph>
  </metadata>
  <defs>
    <marker id="arrow-branch" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#475569" />
    </marker>
  </defs>
  <rect width="${totalW}" height="${totalH}" fill="#F8FAFC" />
  <rect width="${totalW}" height="${headerH}" fill="#0B192C" />
  <rect y="${headerH - 3}" width="${totalW}" height="3" fill="#22D3EE" />
  <text x="24" y="30" font-family="Plus Jakarta Sans, sans-serif" font-size="18" font-weight="700" fill="#FFFFFF">SA SHIELD INVESTIGATOR — ${esc(investigation?.case_ref || 'INVESTIGATION')} (BRANCH EXPORT)</text>
  <text x="24" y="52" font-family="Public Sans, sans-serif" font-size="13" fill="#CBD5E1">Branch: ${esc(branchLabel)} · Anchor: ${esc(selectedEntity.label)}</text>
  <text x="24" y="72" font-family="IBM Plex Mono, monospace" font-size="11" fill="#94A3B8">Mode: ${esc(mode.toUpperCase())} · Branch Nodes: ${branchNodes.length} · Edges: ${branchRels.length} · Generated: ${esc(generatedAt)}</text>
  <g>${edgesSvg}</g>
  <g>${nodesSvg}</g>
  <rect y="${headerH + graphH}" width="${totalW}" height="${footerH}" fill="#FFFFFF" />
  <line x1="0" y1="${headerH + graphH}" x2="${totalW}" y2="${headerH + graphH}" stroke="#CBD5E1" />
  <text x="24" y="${headerH + graphH + 22}" font-family="Public Sans, sans-serif" font-size="11" font-weight="600" fill="#0F172A">Edge Legend: Solid Blue = Confirmed/Verified · Dashed Amber = Suspected · Dotted Slate = Unverified</text>
  <text x="24" y="${headerH + graphH + 42}" font-family="Public Sans, sans-serif" font-size="10" fill="#64748B">Analytical Notice: Shared infrastructure, telephone numbers, or financial accounts indicate correlation and are never conclusive proof of common ownership or criminal involvement.</text>
</svg>`;

      const blob = new Blob([svgDoc], { type: 'image/svg+xml;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const stamp = generatedAt.slice(0, 19).replace(/[:T]/g, '-');
      const slug = branchLabel.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '').slice(0, 32) || 'branch';
      const a = document.createElement('a');
      a.href = url;
      a.download = `${investigation?.case_ref || 'investigation'}_branch_${slug}_${stamp}.svg`;
      a.click();
      URL.revokeObjectURL(url);
      setBannerMsg(`Exported selected branch SVG (${branchLabel} — ${branchNodes.length} nodes).`);
    } catch (err: any) {
      setBannerMsg(`Branch SVG export error: ${err?.message}`);
    } finally {
      setExportingMedia(null);
    }
  }

  async function handleServerGraphExport(format: string) {
    const qs = new URLSearchParams({ redactionProfileId: exportProfileId });
    if (exportScope === 'FILTERED') {
      qs.set('entityIds', visibleEntities.map((e) => e.id).join(','));
    } else if (exportScope === 'BRANCH' && selectedEntity) {
      const branchIds = Array.from(computeSelectedBranchEntityIds());
      qs.set('entityIds', branchIds.join(','));
    }
    try {
      await apiDownload(
        `/api/investigations/${investigationId}/graph-export/${format}?${qs.toString()}`,
        `${investigation?.case_ref || 'graph'}${exportScope === 'BRANCH' ? '_branch' : ''}.${format}`
      );
      setBannerMsg(`Downloaded POPIA-sanitised ${format.toUpperCase()} export.`);
    } catch (err: any) {
      setBannerMsg(err.message);
    }
  }

  function handleAddCustomBranch() {
    const clean = newBranchName.trim();
    if (!clean) return;
    if (!allBranches.includes(clean)) {
      setCustomBranches((prev) => [...prev, clean]);
      setExpandedBranches((prev) => ({ ...prev, [clean]: true }));
    }
    setNewBranchName('');
  }

  const containerClasses = fullScreen
    ? 'fixed inset-0 z-50 bg-slate-50 flex flex-col'
    : embedded
    ? 'flex flex-col h-[calc(100vh-210px)] min-h-[560px] bg-slate-50 border border-slate-200 rounded-lg overflow-hidden'
    : 'flex flex-col h-[calc(100vh-57px)] bg-slate-50';

  return (
    <div className={containerClasses}>
      {/* Workspace Toolbar */}
      <div className="bg-white border-b border-slate-200 px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 shrink-0">
        <div className="flex flex-wrap items-center gap-3">
          <div className="text-xs font-mono font-semibold text-slate-900 whitespace-nowrap">
            {investigation?.case_ref || 'Loading...'}
          </div>
          {/* 5 Visualisation Mode Switcher */}
          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg overflow-x-auto">
            {[
              { id: 'tree', label: 'Investigation Tree', icon: FolderTree },
              { id: 'graph', label: 'Relationship Graph', icon: Network },
              { id: 'radial', label: 'Radial Map', icon: Radar },
              { id: 'timeline', label: 'Timeline', icon: History },
              { id: 'financial', label: 'Financial Flow', icon: Wallet },
            ].map((m) => {
              const Icon = m.icon;
              return (
                <button
                  key={m.id}
                  onClick={() => setMode(m.id as MapMode)}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md whitespace-nowrap transition-colors cursor-pointer ${
                    mode === m.id ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  {m.label}
                </button>
              );
            })}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            onClick={() => setShowAddEntity(true)}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-md whitespace-nowrap cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            Add Entity
          </button>
          <button
            onClick={() => setShowAddRel(true)}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap cursor-pointer"
          >
            <Link2 className="w-3.5 h-3.5" />
            Link Entities
          </button>
          {mode !== 'timeline' && (
            <>
              <button
                onClick={() => handleAutoLayout(layoutDir === 'TB' ? 'LR' : 'TB')}
                title="Toggle Automatic Dagre Layout (Vertical / Horizontal)"
                className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap cursor-pointer"
              >
                <GitBranch className="w-3.5 h-3.5" />
                Layout ({layoutDir})
              </button>
              <button
                onClick={handleUndo}
                disabled={undoStack.length === 0}
                title="Undo layout move"
                className="p-1.5 text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md disabled:opacity-40 cursor-pointer"
              >
                <Undo2 className="w-3.5 h-3.5" />
              </button>
              <button
                onClick={handleRedo}
                disabled={redoStack.length === 0}
                title="Redo layout move"
                className="p-1.5 text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md disabled:opacity-40 cursor-pointer"
              >
                <Redo2 className="w-3.5 h-3.5" />
              </button>
              <button
                onClick={handleSaveLayout}
                title="Save current graph layout"
                className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap cursor-pointer"
              >
                <Save className="w-3.5 h-3.5" />
                Save Layout
              </button>
              <button
                onClick={() => setShowSnapshotModal(true)}
                title="Save current node positions & zoom level or revert to a previous snapshot"
                className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap cursor-pointer"
              >
                <Camera className="w-3.5 h-3.5" />
                Save Graph Snapshot ({snapshots.length})
              </button>
            </>
          )}
          <button
            onClick={() => setShowExportModal(true)}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-blue-800 bg-blue-50 border border-blue-200 hover:bg-blue-100 rounded-md whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Export Graph
          </button>
          <button
            onClick={() => setFullScreen((f) => !f)}
            title={fullScreen ? 'Exit full screen' : 'Full-screen mapping workspace'}
            className="p-1.5 text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md cursor-pointer"
          >
            {fullScreen ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
          </button>
        </div>
      </div>

      {/* Filter, Cluster & Relationship Type Toggles Sub-Bar */}
      <div className="bg-slate-50 border-b border-slate-200 px-4 py-2 space-y-2 text-xs shrink-0">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <Filter className="w-3.5 h-3.5 text-slate-500" />
            <input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter nodes, tags, indicators..."
              className="px-2.5 py-1 border border-slate-300 rounded bg-white text-xs w-44"
            />
            <select value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)} className="px-2 py-1 border border-slate-300 rounded bg-white text-xs">
              <option value="ALL">All 29 Entity Types</option>
              {Object.values(ENTITY_TYPE_CATALOG).map((m) => (
                <option key={m.code} value={m.code}>
                  {m.label}
                </option>
              ))}
            </select>

            {/* Cluster Grouping Basis Selector */}
            <select
              value={clusterGroupingMode}
              onChange={(e) => {
                setClusterGroupingMode(e.target.value as 'CLUSTER_GROUP' | 'TREE_BRANCH');
                setClusterFilter('ALL');
                setExcludedClusters([]);
                setCollapsedClusters([]);
                setClusterMorphTick((t) => t + 1);
              }}
              aria-label="Cluster Grouping Mode"
              className="px-2 py-1 border border-slate-300 rounded bg-white text-xs font-medium text-slate-800"
            >
              <option value="CLUSTER_GROUP">Cluster by: Explicit Group / Branch</option>
              <option value="TREE_BRANCH">Cluster by: Investigation Tree Branch</option>
            </select>

            {/* Cluster Filter Selector */}
            <select
              value={clusterFilter}
              onChange={(e) => setClusterFilter(e.target.value)}
              aria-label="Cluster Filter"
              className="px-2 py-1 border border-slate-300 rounded bg-white text-xs"
            >
              <option value="ALL">All Clusters ({allClusters.length})</option>
              <option value="__UNCLUSTERED__">Unclustered Entities Only</option>
              {allClusters.map((c) => (
                <option key={c} value={c}>
                  Cluster: {c} ({clusterCounts.get(c) || 0})
                </option>
              ))}
            </select>

            {/* Minimum Confidence Filter */}
            <select
              value={minConfidenceFilter}
              onChange={(e) => setMinConfidenceFilter(e.target.value as 'ALL' | 'HIGH' | 'MEDIUM_PLUS')}
              aria-label="Confidence Filter"
              className="px-2 py-1 border border-slate-300 rounded bg-white text-xs"
            >
              <option value="ALL">All Confidence Levels</option>
              <option value="HIGH">High Confidence Only</option>
              <option value="MEDIUM_PLUS">Medium &amp; High Confidence</option>
            </select>

            <select value={relStatusFilter} onChange={(e) => setRelStatusFilter(e.target.value)} className="px-2 py-1 border border-slate-300 rounded bg-white text-xs">
              <option value="ALL">All Relationship Statuses</option>
              <option value="CONFIRMED">Confirmed / Verified Only</option>
              <option value="SUSPECTED">Suspected / Unverified Only</option>
            </select>

            {savedLayouts.length > 0 && mode === 'graph' && (
              <select
                onChange={(e) => {
                  const found = savedLayouts.find((l) => l.id === e.target.value);
                  if (found) applySavedLayout(found);
                }}
                defaultValue=""
                className="px-2 py-1 border border-slate-300 rounded bg-white text-xs"
              >
                <option value="" disabled>
                  Restore Saved Layout ({savedLayouts.length})
                </option>
                {savedLayouts.map((l) => (
                  <option key={l.id} value={l.id}>
                    {l.name}
                  </option>
                ))}
              </select>
            )}
          </div>

          <div className="flex items-center gap-3 text-[11px] text-slate-600">
            <span className="font-mono text-slate-700">
              Showing {visibleEntities.length}/{entities.length} nodes · {visibleRelationships.length}/{relationships.length} links
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="inline-block w-5 h-0.5 bg-blue-700" /> Confirmed
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="inline-block w-5 border-t-2 border-dashed border-amber-600" /> Suspected
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="inline-block w-5 border-t-2 border-dotted border-slate-500" /> Unverified
            </span>
          </div>
        </div>

        {/* Advanced Cluster Filtering Controls Bar */}
        {allClusters.length > 0 && mode !== 'timeline' && (
          <div className="flex flex-wrap items-center justify-between gap-2 pt-1.5 border-t border-slate-200/80">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-slate-700 mr-1">
                <Layers className="w-3.5 h-3.5 text-slate-500" />
                Cluster Filtering &amp; Grouping:
              </span>
              <button
                type="button"
                onClick={() => {
                  setClusterFilter('ALL');
                  setExcludedClusters([]);
                  setCollapsedClusters([]);
                }}
                className={`px-2 py-0.5 rounded text-[11px] font-medium border cursor-pointer ${
                  clusterFilter === 'ALL' && excludedClusters.length === 0 && collapsedClusters.length === 0
                    ? 'bg-[#0F2942] text-white border-[#0F2942]'
                    : 'bg-white text-slate-600 border-slate-300 hover:bg-slate-100'
                }`}
              >
                All Clusters ({allClusters.length})
              </button>
              {allClusters.map((c) => {
                const isCollapsed = collapsedClusters.includes(c);
                const isIsolated = clusterFilter === c;
                const isExcluded = excludedClusters.includes(c);
                const count = clusterCounts.get(c) || 0;
                return (
                  <div
                    key={c}
                    className={`inline-flex items-center rounded border overflow-hidden ${
                      isExcluded ? 'border-slate-200 bg-slate-100 opacity-60' : 'border-slate-300 bg-white'
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => {
                        setExcludedClusters((prev) => prev.filter((x) => x !== c));
                        setClusterFilter((prev) => (prev === c ? 'ALL' : c));
                      }}
                      title="Click to isolate this cluster on the canvas"
                      className={`px-2 py-0.5 text-[11px] font-medium cursor-pointer ${
                        isIsolated ? 'bg-[#0F2942] text-white' : 'text-slate-800 hover:bg-slate-100'
                      }`}
                    >
                      {c} <span className="font-mono text-[10px] opacity-75">({count})</span>
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        setExcludedClusters((prev) =>
                          prev.includes(c) ? prev.filter((x) => x !== c) : [...prev, c]
                        )
                      }
                      title={isExcluded ? `Show cluster ${c}` : `Hide cluster ${c} from canvas`}
                      className={`px-1.5 py-0.5 text-[10px] border-l border-slate-200 cursor-pointer ${
                        isExcluded ? 'bg-red-700 text-white' : 'bg-slate-50 text-slate-600 hover:bg-slate-100'
                      }`}
                    >
                      {isExcluded ? 'Hidden' : 'Hide'}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setCollapsedClusters((prev) => (isCollapsed ? prev.filter((x) => x !== c) : [...prev, c]));
                        setClusterMorphTick((t) => t + 1);
                      }}
                      title={isCollapsed ? `Expand ${c}` : `Collapse ${c} into summary node`}
                      className={`px-1.5 py-0.5 text-[10px] border-l border-slate-200 cursor-pointer ${
                        isCollapsed ? 'bg-slate-800 text-white' : 'bg-slate-50 text-slate-600 hover:bg-slate-100'
                      }`}
                    >
                      {isCollapsed ? 'Expand' : 'Collapse'}
                    </button>
                  </div>
                );
              })}
            </div>

            <div className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => {
                  setSpatialClusterGrouping((prev) => !prev);
                  setClusterMorphTick((t) => t + 1);
                }}
                title="Animate entities into spatial cluster pods or standard flow topology"
                className={`px-2 py-0.5 text-[11px] border rounded font-medium cursor-pointer transition-colors ${
                  spatialClusterGrouping
                    ? 'bg-cyan-800 text-white border-cyan-900'
                    : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-100'
                }`}
              >
                {spatialClusterGrouping ? 'Spatial Cluster Pods: ON' : 'Group by Cluster Pods'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setCollapsedClusters(allClusters);
                  setClusterMorphTick((t) => t + 1);
                }}
                className="px-2 py-0.5 text-[11px] bg-white border border-slate-300 rounded hover:bg-slate-100 text-slate-700 cursor-pointer"
              >
                Collapse All Clusters
              </button>
              <button
                type="button"
                onClick={() => {
                  setCollapsedClusters([]);
                  setClusterMorphTick((t) => t + 1);
                }}
                className="px-2 py-0.5 text-[11px] bg-white border border-slate-300 rounded hover:bg-slate-100 text-slate-700 cursor-pointer"
              >
                Expand All
              </button>
              <button
                type="button"
                onClick={() => fitView({ padding: 0.18, duration: 280 })}
                className="px-2 py-0.5 text-[11px] bg-blue-50 border border-blue-200 rounded hover:bg-blue-100 text-blue-900 font-medium cursor-pointer"
              >
                Fit Cluster View
              </button>
            </div>
          </div>
        )}

        {/* Relationship Type Toggles & Domain Presets Bar */}
        {mode !== 'timeline' && activeRelationshipTypes.length > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-2 pt-1.5 border-t border-slate-200/80">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] font-semibold text-slate-700 mr-1">Relationship Type Toggles:</span>
              <button
                type="button"
                onClick={() => applyRelationshipPreset('ALL')}
                className={`px-2 py-0.5 rounded text-[11px] font-medium border cursor-pointer ${
                  hiddenRelTypes.length === 0
                    ? 'bg-[#0F2942] text-white border-[#0F2942]'
                    : 'bg-white text-slate-600 border-slate-300 hover:bg-slate-100'
                }`}
              >
                Show All ({relationships.length})
              </button>
              <button
                type="button"
                onClick={() => applyRelationshipPreset('FINANCIAL')}
                className="px-2 py-0.5 rounded text-[11px] font-medium border bg-white text-slate-700 border-slate-300 hover:bg-slate-100 cursor-pointer"
              >
                Financial Links Only
              </button>
              <button
                type="button"
                onClick={() => applyRelationshipPreset('INFRASTRUCTURE')}
                className="px-2 py-0.5 rounded text-[11px] font-medium border bg-white text-slate-700 border-slate-300 hover:bg-slate-100 cursor-pointer"
              >
                Infrastructure &amp; DNS Only
              </button>
              <button
                type="button"
                onClick={() => applyRelationshipPreset('COMMS_ATTRIBUTION')}
                className="px-2 py-0.5 rounded text-[11px] font-medium border bg-white text-slate-700 border-slate-300 hover:bg-slate-100 cursor-pointer"
              >
                Comms &amp; Attribution Only
              </button>
              <button
                type="button"
                onClick={() => applyRelationshipPreset('INVERT')}
                className="px-2 py-0.5 rounded text-[11px] font-medium border bg-white text-slate-600 border-slate-300 hover:bg-slate-100 cursor-pointer"
              >
                Invert
              </button>
              <span className="text-slate-300 mx-0.5">|</span>
              {activeRelationshipTypes.map(([relType, count]) => {
                const isHidden = hiddenRelTypes.includes(relType);
                const label = RELATIONSHIP_TYPE_LABELS[relType] || relType;
                return (
                  <button
                    key={relType}
                    type="button"
                    onClick={() =>
                      setHiddenRelTypes((prev) =>
                        prev.includes(relType) ? prev.filter((t) => t !== relType) : [...prev, relType]
                      )
                    }
                    className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-mono border transition-colors cursor-pointer ${
                      !isHidden
                        ? 'bg-blue-50 text-blue-900 border-blue-300 font-semibold'
                        : 'bg-slate-100 text-slate-400 border-slate-200 line-through'
                    }`}
                  >
                    <span>{label}</span>
                    <span className="text-[10px] opacity-75">({count})</span>
                  </button>
                );
              })}
            </div>
          </div>
        )}
      </div>

      {/* Analytical Non-Attribution Caution Banner */}
      <div className="bg-amber-50/70 border-b border-amber-200 px-4 py-1.5 flex items-center justify-between gap-2 text-[11px] text-amber-950 shrink-0">
        <span className="flex items-center gap-1.5">
          <ShieldAlert className="w-3.5 h-3.5 text-amber-700 shrink-0" />
          Analytical Notice: Shared infrastructure, telephone numbers, or financial accounts indicate correlation and are never conclusive proof of common ownership or criminal involvement.
        </span>
        {bannerMsg && (
          <span className="font-medium text-blue-900 bg-white px-2 py-0.5 rounded border border-blue-200 flex items-center gap-2">
            {bannerMsg}
            <button onClick={() => setBannerMsg(null)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
              <X className="w-3 h-3" />
            </button>
          </span>
        )}
      </div>

      {/* Main Split Workspace */}
      <div className="flex-1 flex min-h-0 overflow-hidden relative">
        {/* Left Tree Sidebar when in Tree Mode (or expandable branch organizer) */}
        {mode === 'tree' && (
          <aside className="w-80 bg-white border-r border-slate-200 flex flex-col shrink-0 overflow-hidden">
            <div className="p-3.5 border-b border-slate-200 space-y-2">
              <h3 className="text-xs font-semibold text-slate-900">Hierarchical Investigation Tree</h3>
              <p className="text-[11px] text-slate-500">
                Presentation of the underlying graph without duplicating database entities. Expand/collapse branches or add custom branches.
              </p>
              <div className="flex gap-1.5">
                <input
                  value={newBranchName}
                  onChange={(e) => setNewBranchName(e.target.value)}
                  placeholder="Add custom branch..."
                  className="flex-1 px-2 py-1 text-xs border border-slate-300 rounded"
                />
                <button
                  onClick={handleAddCustomBranch}
                  className="px-2.5 py-1 text-xs font-medium bg-slate-900 text-white rounded cursor-pointer"
                >
                  Add
                </button>
              </div>
            </div>
            <div className="flex-1 overflow-y-auto p-2 space-y-1">
              {allBranches.map((branch) => {
                const branchEnts = visibleEntities.filter((e) => e.tree_branch === branch);
                const isOpen = expandedBranches[branch] ?? true;
                return (
                  <div key={branch} className="border border-slate-200 rounded-md overflow-hidden">
                    <button
                      onClick={() => setExpandedBranches((prev) => ({ ...prev, [branch]: !isOpen }))}
                      className="w-full px-2.5 py-2 bg-slate-50 hover:bg-slate-100 flex items-center justify-between text-xs font-semibold text-slate-800 cursor-pointer"
                    >
                      <span className="flex items-center gap-1.5 truncate">
                        {isOpen ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                        {branch}
                      </span>
                      <span className="font-mono text-[11px] text-slate-500">{branchEnts.length}</span>
                    </button>
                    {isOpen && (
                      <div className="divide-y divide-slate-100 bg-white">
                        {branchEnts.map((ent) => {
                          const meta = ENTITY_TYPE_CATALOG[ent.entity_type];
                          return (
                            <button
                              key={ent.id}
                              onClick={() => {
                                setSelectedEntityId(ent.id);
                                setSelectedRelId(null);
                              }}
                              className={`w-full text-left px-3 py-2 flex items-start gap-2 hover:bg-blue-50/50 transition-colors cursor-pointer ${
                                selectedEntityId === ent.id ? 'bg-blue-50' : ''
                              }`}
                            >
                              <span style={{ color: meta?.color }} className="mt-0.5 shrink-0">
                                <EntityIcon type={ent.entity_type} className="w-3.5 h-3.5" />
                              </span>
                              <div className="min-w-0 flex-1">
                                <div className="text-xs font-medium text-slate-900 truncate">{ent.label}</div>
                                <div className="text-[11px] font-mono text-slate-500 truncate">{ent.value}</div>
                              </div>
                            </button>
                          );
                        })}
                        {branchEnts.length === 0 && (
                          <div className="px-3 py-2 text-[11px] text-slate-400">No entities assigned to this branch.</div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </aside>
        )}

        {/* Center Canvas (React Flow for Tree/Graph/Radial/Financial OR Multi-Lane Chronological Timeline) */}
        <div className="flex-1 min-w-0 relative" ref={canvasWrapperRef}>
          {loading ? (
            <div className="h-full flex items-center justify-center text-sm text-slate-500">Loading investigation graph...</div>
          ) : mode === 'timeline' ? (
            <div className="h-full overflow-y-auto p-6 space-y-6 bg-slate-50">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-base font-semibold text-slate-900">Chronological Investigation Timeline</h2>
                  <p className="text-xs text-slate-500 mt-0.5">
                    Multi-lane progression linking incident events, malicious infrastructure, communications, financial transfers, evidence sealing, and external referrals.
                  </p>
                </div>
                <span className="text-xs font-mono text-slate-600">{timeline.length} dated events</span>
              </div>

              {/* Swimlanes */}
              <div className="space-y-4">
                {['INFRASTRUCTURE', 'COMMUNICATION', 'INCIDENT', 'FINANCIAL', 'EVIDENCE', 'TAKEDOWN', 'LAW_ENFORCEMENT'].map((lane) => {
                  const laneEvents = timeline.filter((t) => t.lane === lane);
                  if (laneEvents.length === 0) return null;
                  return (
                    <div key={lane} className="bg-white border border-slate-200 rounded-lg overflow-hidden">
                      <div className="px-4 py-2 bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-700 flex items-center justify-between">
                        <span>{lane.replace('_', ' ')}</span>
                        <span className="font-mono text-slate-500">{laneEvents.length}</span>
                      </div>
                      <div className="p-4 flex gap-3 overflow-x-auto">
                        {laneEvents.map((ev) => (
                          <div
                            key={ev.id}
                            onClick={() => {
                              if (ev.entity_id) {
                                setSelectedEntityId(ev.entity_id);
                                setSelectedRelId(null);
                              }
                            }}
                            className={`min-w-[260px] max-w-[300px] p-3 rounded-md border border-slate-200 bg-slate-50/70 hover:border-blue-400 transition-colors ${
                              ev.entity_id ? 'cursor-pointer' : ''
                            }`}
                          >
                            <div className="text-[11px] font-mono text-blue-700 font-semibold tabular-nums">
                              {ev.event_timestamp.slice(0, 16).replace('T', ' ')}
                            </div>
                            <div className="text-xs font-semibold text-slate-900 mt-1">{ev.title}</div>
                            <p className="text-[11px] text-slate-600 mt-1 leading-relaxed">{ev.description}</p>
                            <div className="text-[10px] font-mono text-slate-500 mt-2">Status: {ev.verification_status}</div>
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          ) : (
            <ReactFlow
              nodes={rfNodes}
              edges={rfEdges}
              nodeTypes={nodeTypes}
              onNodesChange={onNodesChange}
              onEdgesChange={onEdgesChange}
              onNodeDragStart={() => pushUndoSnapshot()}
              onNodeDragStop={handleNodeDragStop}
              onConnect={handleConnect}
              onNodeClick={(_, node) => {
                setSelectedEntityId(node.id);
                setSelectedRelId(null);
                setContextMenu(null);
              }}
              onEdgeClick={(_, edge) => {
                setSelectedRelId(edge.id);
                setSelectedEntityId(null);
                setContextMenu(null);
              }}
              onPaneClick={() => {
                setContextMenu(null);
              }}
              onNodeContextMenu={(event, node) => {
                event.preventDefault();
                const ent = (node.data as any).entity as InvestigationEntity;
                setContextMenu({ x: event.clientX, y: event.clientY, entity: ent });
              }}
              fitView
              minZoom={0.2}
              maxZoom={2}
            >
              <Background variant={BackgroundVariant.Dots} gap={18} size={1} color="#CBD5E1" />
              <Controls position="bottom-left" />
              <MiniMap
                position="bottom-right"
                nodeColor={(n) => {
                  const ent = (n.data as any)?.entity as InvestigationEntity | undefined;
                  return ent ? ENTITY_TYPE_CATALOG[ent.entity_type]?.color || '#334155' : '#334155';
                }}
              />
            </ReactFlow>
          )}

          {/* Financial Flow Summary Strip */}
          {mode === 'financial' && investigation && (
            <div className="absolute top-3 left-3 bg-white/95 border border-slate-200 rounded-lg px-4 py-2.5 shadow-sm text-xs flex items-center gap-5 font-mono tabular-nums">
              <div>
                <span className="font-sans text-slate-500 block text-[10px]">Reported Loss</span>
                <span className="font-semibold text-slate-900">ZAR {Number(investigation.reported_loss_zar).toLocaleString()}</span>
              </div>
              <div>
                <span className="font-sans text-slate-500 block text-[10px]">Verified Loss</span>
                <span className="font-semibold text-red-700">ZAR {Number(investigation.verified_loss_zar).toLocaleString()}</span>
              </div>
              <div>
                <span className="font-sans text-slate-500 block text-[10px]">Confirmed Recovered</span>
                <span className="font-semibold text-emerald-700">ZAR {Number(investigation.recovered_funds_zar).toLocaleString()}</span>
              </div>
            </div>
          )}

          {/* On-Canvas Cluster & Relationship Quick-Toggle HUD */}
          {mode !== 'timeline' && (
            <div className="absolute top-3 right-3 z-10 max-w-xs bg-white/95 backdrop-blur-xs border border-slate-200 rounded-lg shadow-sm text-xs overflow-hidden">
              <div className="px-3 py-2 bg-slate-900 text-white flex items-center justify-between gap-3">
                <span className="font-semibold text-[11px] flex items-center gap-1.5">
                  <Layers className="w-3.5 h-3.5 text-cyan-400" />
                  Canvas Cluster &amp; Edge Controls
                </span>
                <button
                  type="button"
                  onClick={() => setShowCanvasFilterHud((v) => !v)}
                  className="text-[10px] font-mono text-slate-300 hover:text-white cursor-pointer"
                >
                  {showCanvasFilterHud ? 'Minimise' : 'Expand'}
                </button>
              </div>
              {showCanvasFilterHud && (
                <div className="p-3 space-y-2.5 max-h-72 overflow-y-auto">
                  <div>
                    <div className="flex items-center justify-between mb-1">
                      <span className="text-[10px] font-mono uppercase text-slate-500 font-semibold">
                        Active Clusters ({allClusters.length})
                      </span>
                      <button
                        type="button"
                        onClick={() => {
                          setSpatialClusterGrouping((prev) => !prev);
                          setClusterMorphTick((t) => t + 1);
                        }}
                        className={`px-1.5 py-0.5 rounded text-[10px] font-medium border cursor-pointer transition-colors ${
                          spatialClusterGrouping
                            ? 'bg-cyan-800 text-white border-cyan-900'
                            : 'bg-slate-50 text-slate-700 border-slate-200 hover:bg-slate-100'
                        }`}
                      >
                        {spatialClusterGrouping ? 'Cluster Pods: ON' : 'Cluster Pods'}
                      </button>
                    </div>
                    <div className="flex flex-wrap gap-1">
                      <button
                        type="button"
                        onClick={() => {
                          setClusterFilter('ALL');
                          setExcludedClusters([]);
                          setClusterMorphTick((t) => t + 1);
                        }}
                        className={`px-2 py-0.5 rounded text-[10px] font-medium border cursor-pointer ${
                          clusterFilter === 'ALL' && excludedClusters.length === 0
                            ? 'bg-[#0F2942] text-white border-[#0F2942]'
                            : 'bg-slate-50 text-slate-700 border-slate-200'
                        }`}
                      >
                        All
                      </button>
                      {allClusters.map((c) => {
                        const active = clusterFilter === c;
                        return (
                          <button
                            key={c}
                            type="button"
                            onClick={() => setClusterFilter((prev) => (prev === c ? 'ALL' : c))}
                            className={`px-2 py-0.5 rounded text-[10px] font-medium border cursor-pointer ${
                              active
                                ? 'bg-[#0F2942] text-white border-[#0F2942]'
                                : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-50'
                            }`}
                          >
                            {c} ({clusterCounts.get(c) || 0})
                          </button>
                        );
                      })}
                    </div>
                  </div>
                  <div className="border-t border-slate-100 pt-2">
                    <div className="text-[10px] font-mono uppercase text-slate-500 font-semibold mb-1">
                      Relationship Types ({activeRelationshipTypes.length})
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {activeRelationshipTypes.map(([relType, count]) => {
                        const isHidden = hiddenRelTypes.includes(relType);
                        const label = RELATIONSHIP_TYPE_LABELS[relType] || relType;
                        return (
                          <button
                            key={relType}
                            type="button"
                            onClick={() =>
                              setHiddenRelTypes((prev) =>
                                prev.includes(relType) ? prev.filter((t) => t !== relType) : [...prev, relType]
                              )
                            }
                            className={`px-1.5 py-0.5 rounded text-[10px] font-mono border cursor-pointer ${
                              !isHidden
                                ? 'bg-blue-50 text-blue-900 border-blue-200 font-semibold'
                                : 'bg-slate-100 text-slate-400 border-slate-200 line-through'
                            }`}
                          >
                            {label} ({count})
                          </button>
                        );
                      })}
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Context-Sensitive Right-Click Menu */}
          {contextMenu && (
            <div
              style={{ left: Math.min(contextMenu.x, window.innerWidth - 220), top: Math.min(contextMenu.y, window.innerHeight - 240) }}
              className="fixed z-50 w-52 bg-white border border-slate-200 rounded-lg shadow-lg py-1 text-xs"
            >
              <div className="px-3 py-1.5 border-b border-slate-100 font-semibold text-slate-900 truncate">
                {contextMenu.entity.label}
              </div>
              <button
                onClick={() => {
                  setSelectedEntityId(contextMenu.entity.id);
                  setSelectedRelId(null);
                  setContextMenu(null);
                }}
                className="w-full text-left px-3 py-1.5 hover:bg-slate-100 text-slate-700 cursor-pointer"
              >
                Inspect Properties &amp; Evidence
              </button>
              <button
                onClick={() => {
                  setNewRel((p) => ({ ...p, source_entity_id: contextMenu.entity.id }));
                  setShowAddRel(true);
                  setContextMenu(null);
                }}
                className="w-full text-left px-3 py-1.5 hover:bg-slate-100 text-slate-700 cursor-pointer"
              >
                Link Relationship From Here
              </button>
              <button
                onClick={() => {
                  setRadialCenterId(contextMenu.entity.id);
                  setMode('radial');
                  setContextMenu(null);
                }}
                className="w-full text-left px-3 py-1.5 hover:bg-slate-100 text-slate-700 cursor-pointer"
              >
                Center Radial Map on Entity
              </button>
              <button
                onClick={() => {
                  onCreateTakedownFromEntity(contextMenu.entity);
                  setContextMenu(null);
                }}
                className="w-full text-left px-3 py-1.5 hover:bg-red-50 text-red-700 font-medium cursor-pointer"
              >
                Generate Abuse / Takedown Report
              </button>
              <button
                onClick={() => handleDeleteEntity(contextMenu.entity.id)}
                className="w-full text-left px-3 py-1.5 hover:bg-red-50 text-red-700 border-t border-slate-100 cursor-pointer"
              >
                Remove Entity from Graph
              </button>
            </div>
          )}
        </div>

        {/* Right-Side Node / Relationship Inspector Drawer */}
        {(selectedEntity || selectedRel) && (
          <aside className="w-96 bg-white border-l border-slate-200 flex flex-col shrink-0 overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
              <h3 className="text-xs font-semibold text-slate-900">
                {selectedEntity ? 'Entity Properties & Evidence' : 'Evidence-Based Relationship'}
              </h3>
              <button
                onClick={() => {
                  setSelectedEntityId(null);
                  setSelectedRelId(null);
                }}
                className="text-slate-400 hover:text-slate-700 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-4 space-y-4 text-xs">
              {selectedEntity && (
                <>
                  <div className="p-3 bg-slate-50 border border-slate-200 rounded-md space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5 font-semibold" style={{ color: ENTITY_TYPE_CATALOG[selectedEntity.entity_type]?.color }}>
                        <EntityIcon type={selectedEntity.entity_type} className="w-4 h-4" />
                        <span>{ENTITY_TYPE_CATALOG[selectedEntity.entity_type]?.label}</span>
                      </div>
                      {onToggleEntityBookmark && (
                        <button
                          type="button"
                          onClick={() => onToggleEntityBookmark(selectedEntity)}
                          title={bookmarkedEntityIds?.has(selectedEntity.id) ? 'Remove bookmark' : 'Star node to bookmarks'}
                          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[11px] font-medium cursor-pointer ${
                            bookmarkedEntityIds?.has(selectedEntity.id)
                              ? 'bg-amber-50 border-amber-300 text-amber-800'
                              : 'bg-white border-slate-200 text-slate-600 hover:border-amber-300 hover:text-amber-700'
                          }`}
                        >
                          <Star
                            className={`w-3 h-3 ${
                              bookmarkedEntityIds?.has(selectedEntity.id) ? 'fill-amber-400 text-amber-500' : ''
                            }`}
                          />
                          {bookmarkedEntityIds?.has(selectedEntity.id) ? 'Starred' : 'Star'}
                        </button>
                      )}
                    </div>
                    <div className="text-sm font-semibold text-slate-900">{selectedEntity.label}</div>
                    <div className="font-mono text-slate-700 break-all">{selectedEntity.value}</div>
                    <div className="text-[11px] text-slate-500 pt-1">
                      ID: <span className="font-mono">{selectedEntity.id}</span> · Created {selectedEntity.created_at.slice(0, 10)}
                    </div>
                  </div>

                  {/* Quick Takedown Trigger */}
                  <button
                    onClick={() => onCreateTakedownFromEntity(selectedEntity)}
                    className="w-full inline-flex items-center justify-center gap-1.5 py-2 text-xs font-medium text-red-700 bg-red-50 border border-red-200 hover:bg-red-100 rounded-md cursor-pointer"
                  >
                    <Flag className="w-3.5 h-3.5" />
                    Create Abuse / Takedown Complaint for This Entity
                  </button>

                  {/* Cross-Case Related Investigations (Authorised Only) */}
                  {selectedEntity.related_cases && selectedEntity.related_cases.length > 0 && (
                    <div className="p-3 bg-amber-50 border border-amber-200 rounded-md space-y-1.5">
                      <p className="font-semibold text-amber-950">Cross-Case Indicator Overlap ({selectedEntity.related_cases.length})</p>
                      {selectedEntity.related_cases.map((rc) => (
                        <button
                          key={rc.id}
                          onClick={() => onSelectRelatedCase(rc.id)}
                          className="block w-full text-left text-xs text-blue-800 hover:underline font-medium cursor-pointer"
                        >
                          {rc.case_ref} — {rc.title}
                        </button>
                      ))}
                    </div>
                  )}

                  <div className="grid grid-cols-2 gap-2.5">
                    <div>
                      <label className="block font-medium text-slate-600 mb-1">Confidence</label>
                      <select value={editConf} onChange={(e) => setEditConf(e.target.value as ConfidenceLevel)} className="w-full px-2 py-1.5 border border-slate-300 rounded bg-white">
                        <option value="HIGH">High</option>
                        <option value="MEDIUM">Medium</option>
                        <option value="LOW">Low</option>
                      </select>
                    </div>
                    <div>
                      <label className="block font-medium text-slate-600 mb-1">Verification Status</label>
                      <select value={editStatus} onChange={(e) => setEditStatus(e.target.value as VerificationStatus)} className="w-full px-2 py-1.5 border border-slate-300 rounded bg-white">
                        <option value="CONFIRMED">Confirmed</option>
                        <option value="VERIFIED">Verified</option>
                        <option value="SUSPECTED">Suspected</option>
                        <option value="UNVERIFIED">Unverified</option>
                        <option value="DISPUTED">Disputed</option>
                      </select>
                    </div>
                  </div>

                  <div>
                    <label className="block font-medium text-slate-600 mb-1">Investigation Tree Branch</label>
                    <select value={editBranch} onChange={(e) => setEditBranch(e.target.value)} className="w-full px-2 py-1.5 border border-slate-300 rounded bg-white">
                      {allBranches.map((b) => (
                        <option key={b} value={b}>
                          {b}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div>
                    <label className="block font-medium text-slate-600 mb-1">Cluster / Group Name (for collapsible grouping)</label>
                    <input value={editCluster} onChange={(e) => setEditCluster(e.target.value)} placeholder="e.g. Hosting Cluster A" className="w-full px-2.5 py-1.5 border border-slate-300 rounded" />
                  </div>

                  <div>
                    <label className="block font-medium text-slate-600 mb-1">Node Tags (comma-separated)</label>
                    <input value={editTags} onChange={(e) => setEditTags(e.target.value)} placeholder="ioc, phishing, recurring" className="w-full px-2.5 py-1.5 border border-slate-300 rounded" />
                  </div>

                  <div>
                    <label className="block font-medium text-slate-600 mb-1">Investigator Notes</label>
                    <textarea rows={3} value={editNotes} onChange={(e) => setEditNotes(e.target.value)} className="w-full px-2.5 py-1.5 border border-slate-300 rounded" />
                  </div>

                  <div>
                    <label className="block font-medium text-slate-600 mb-1">Attached Supporting Evidence ({editEvIds.length})</label>
                    <div className="border border-slate-200 rounded p-2 space-y-1.5 max-h-32 overflow-y-auto">
                      {evidence.map((ev) => (
                        <label key={ev.id} className="flex items-start gap-2 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={editEvIds.includes(ev.id)}
                            onChange={(e) =>
                              setEditEvIds((prev) => (e.target.checked ? [...prev, ev.id] : prev.filter((x) => x !== ev.id)))
                            }
                          />
                          <span className="leading-tight">
                            <span className="font-mono font-semibold text-slate-800">{ev.evidence_ref}</span> — {ev.title}
                          </span>
                        </label>
                      ))}
                    </div>
                  </div>

                  <div className="flex items-center gap-2 pt-2 border-t border-slate-200">
                    <button
                      onClick={handleSaveEntityInspector}
                      className="flex-1 py-2 text-xs font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-md cursor-pointer"
                    >
                      Save Entity Changes
                    </button>
                    <button
                      onClick={() => handleDeleteEntity(selectedEntity.id)}
                      className="p-2 text-red-700 bg-white border border-red-200 hover:bg-red-50 rounded-md cursor-pointer"
                      title="Delete Entity"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </>
              )}

              {selectedRel && (
                <>
                  <div className="p-3 bg-slate-50 border border-slate-200 rounded-md space-y-1">
                    <div className="font-mono text-[11px] text-slate-500">Relationship ID: {selectedRel.id}</div>
                    <div className="font-semibold text-slate-900">
                      {entities.find((e) => e.id === selectedRel.source_entity_id)?.label} →{' '}
                      {entities.find((e) => e.id === selectedRel.target_entity_id)?.label}
                    </div>
                    <div className="text-[11px] text-slate-600">
                      Investigator: {selectedRel.investigator_name || selectedRel.investigator_id}
                    </div>
                    <div className="text-[11px] font-mono text-slate-500">
                      Discovered: {selectedRel.discovered_at.slice(0, 10)} · Verified: {selectedRel.last_verified_at?.slice(0, 10) || 'Unverified'}
                    </div>
                  </div>

                  <div>
                    <label className="block font-medium text-slate-600 mb-1">Relationship Classification</label>
                    <select value={editRelType} onChange={(e) => setEditRelType(e.target.value as RelationshipTypeCode)} className="w-full px-2 py-1.5 border border-slate-300 rounded bg-white">
                      {Object.entries(RELATIONSHIP_TYPE_LABELS).map(([k, lbl]) => (
                        <option key={k} value={k}>
                          {lbl}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="grid grid-cols-2 gap-2.5">
                    <div>
                      <label className="block font-medium text-slate-600 mb-1">Confidence</label>
                      <select value={editRelConf} onChange={(e) => setEditRelConf(e.target.value as ConfidenceLevel)} className="w-full px-2 py-1.5 border border-slate-300 rounded bg-white">
                        <option value="HIGH">High</option>
                        <option value="MEDIUM">Medium</option>
                        <option value="LOW">Low</option>
                      </select>
                    </div>
                    <div>
                      <label className="block font-medium text-slate-600 mb-1">Verification Status</label>
                      <select value={editRelStatus} onChange={(e) => setEditRelStatus(e.target.value as VerificationStatus)} className="w-full px-2 py-1.5 border border-slate-300 rounded bg-white">
                        <option value="CONFIRMED">Confirmed</option>
                        <option value="VERIFIED">Verified</option>
                        <option value="SUSPECTED">Suspected</option>
                        <option value="UNVERIFIED">Unverified</option>
                        <option value="DISPUTED">Disputed</option>
                      </select>
                    </div>
                  </div>

                  <div>
                    <label className="block font-medium text-slate-600 mb-1">Graph Edge Annotation</label>
                    <input value={editRelAnnot} onChange={(e) => setEditRelAnnot(e.target.value)} className="w-full px-2.5 py-1.5 border border-slate-300 rounded" />
                  </div>

                  <div>
                    <label className="block font-medium text-slate-600 mb-1">Investigator Explanation</label>
                    <textarea rows={3} value={editRelExpl} onChange={(e) => setEditRelExpl(e.target.value)} className="w-full px-2.5 py-1.5 border border-slate-300 rounded" />
                  </div>

                  <div>
                    <label className="block font-medium text-slate-600 mb-1">Supporting Evidence References ({editRelEvIds.length})</label>
                    <div className="border border-slate-200 rounded p-2 space-y-1.5 max-h-32 overflow-y-auto">
                      {evidence.map((ev) => (
                        <label key={ev.id} className="flex items-start gap-2 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={editRelEvIds.includes(ev.id)}
                            onChange={(e) =>
                              setEditRelEvIds((prev) => (e.target.checked ? [...prev, ev.id] : prev.filter((x) => x !== ev.id)))
                            }
                          />
                          <span>
                            <span className="font-mono font-semibold">{ev.evidence_ref}</span> — {ev.title}
                          </span>
                        </label>
                      ))}
                    </div>
                  </div>

                  <div className="flex items-center gap-2 pt-2 border-t border-slate-200">
                    <button
                      onClick={handleSaveRelInspector}
                      className="flex-1 py-2 text-xs font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-md cursor-pointer"
                    >
                      Update Relationship
                    </button>
                    <button
                      onClick={() => handleDeleteRel(selectedRel.id)}
                      className="p-2 text-red-700 bg-white border border-red-200 hover:bg-red-50 rounded-md cursor-pointer"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </>
              )}
            </div>
          </aside>
        )}
      </div>

      {/* Add Entity Modal */}
      {showAddEntity && (
        <div className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4">
          <form onSubmit={handleCreateEntity} className="bg-white border border-slate-200 rounded-lg w-full max-w-lg p-6 space-y-3.5 shadow-xl">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <h3 className="text-sm font-semibold text-slate-900">Add Investigation Entity</h3>
              <button type="button" onClick={() => setShowAddEntity(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <label className="block font-medium text-slate-700 mb-1">Entity Type (29 supported)</label>
                <select
                  value={newEnt.entity_type}
                  onChange={(e) => {
                    const code = e.target.value as EntityTypeCode;
                    const meta = ENTITY_TYPE_CATALOG[code];
                    setNewEnt({ ...newEnt, entity_type: code, is_sensitive: meta.sensitiveDefault, tree_branch: meta.category === 'Evidence & Findings' ? 'Findings' : meta.category });
                  }}
                  className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white"
                >
                  {Object.values(ENTITY_TYPE_CATALOG).map((m) => (
                    <option key={m.code} value={m.code}>{m.label}</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">Investigation Tree Branch</label>
                <select value={newEnt.tree_branch} onChange={(e) => setNewEnt({ ...newEnt, tree_branch: e.target.value })} className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white">
                  {allBranches.map((b) => <option key={b} value={b}>{b}</option>)}
                </select>
              </div>
            </div>
            <div className="text-xs">
              <label className="block font-medium text-slate-700 mb-1">Display Label *</label>
              <input required value={newEnt.label} onChange={(e) => setNewEnt({ ...newEnt, label: e.target.value })} placeholder="e.g. fake-sars-portal.example" className="w-full px-3 py-1.5 border border-slate-300 rounded" />
            </div>
            <div className="text-xs">
              <label className="block font-medium text-slate-700 mb-1">Indicator / Identifier Value *</label>
              <input required value={newEnt.value} onChange={(e) => setNewEnt({ ...newEnt, value: e.target.value })} placeholder="Exact domain, IP, phone, wallet, or account number" className="w-full px-3 py-1.5 border border-slate-300 rounded font-mono" />
            </div>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <label className="block font-medium text-slate-700 mb-1">Confidence</label>
                <select value={newEnt.confidence_level} onChange={(e) => setNewEnt({ ...newEnt, confidence_level: e.target.value as ConfidenceLevel })} className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white">
                  <option value="HIGH">High</option>
                  <option value="MEDIUM">Medium</option>
                  <option value="LOW">Low</option>
                </select>
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">Verification Status</label>
                <select value={newEnt.verification_status} onChange={(e) => setNewEnt({ ...newEnt, verification_status: e.target.value as VerificationStatus })} className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white">
                  <option value="CONFIRMED">Confirmed</option>
                  <option value="VERIFIED">Verified</option>
                  <option value="SUSPECTED">Suspected</option>
                  <option value="UNVERIFIED">Unverified</option>
                </select>
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <label className="block font-medium text-slate-700 mb-1">Cluster Group (Optional)</label>
                <input value={newEnt.cluster_group} onChange={(e) => setNewEnt({ ...newEnt, cluster_group: e.target.value })} placeholder="Hosting Cluster A" className="w-full px-2.5 py-1.5 border border-slate-300 rounded" />
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">Tags (comma-separated)</label>
                <input value={newEnt.tags} onChange={(e) => setNewEnt({ ...newEnt, tags: e.target.value })} placeholder="ioc, phishing" className="w-full px-2.5 py-1.5 border border-slate-300 rounded" />
              </div>
            </div>
            <label className="flex items-center gap-2 text-xs text-slate-700">
              <input type="checkbox" checked={newEnt.is_sensitive} onChange={(e) => setNewEnt({ ...newEnt, is_sensitive: e.target.checked })} />
              Mark as POPIA Sensitive (masked unless authorised reveal is active)
            </label>
            <div className="flex justify-end gap-2 pt-2 border-t border-slate-200">
              <button type="button" onClick={() => setShowAddEntity(false)} className="px-3 py-1.5 text-xs border border-slate-300 rounded-md cursor-pointer">Cancel</button>
              <button type="submit" className="px-4 py-1.5 text-xs font-medium text-white bg-[#0F2942] rounded-md cursor-pointer">Add Entity</button>
            </div>
          </form>
        </div>
      )}

      {/* Add Evidence-Based Relationship Modal */}
      {showAddRel && (
        <div className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4">
          <form onSubmit={handleCreateRel} className="bg-white border border-slate-200 rounded-lg w-full max-w-lg p-6 space-y-3.5 shadow-xl text-xs">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <h3 className="text-sm font-semibold text-slate-900">Establish Evidence-Based Relationship</h3>
              <button type="button" onClick={() => setShowAddRel(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block font-medium text-slate-700 mb-1">Source Entity *</label>
                <select required value={newRel.source_entity_id} onChange={(e) => setNewRel({ ...newRel, source_entity_id: e.target.value })} className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white">
                  <option value="">Select source...</option>
                  {entities.map((e) => <option key={e.id} value={e.id}>{e.label} ({e.entity_type})</option>)}
                </select>
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">Destination Entity *</label>
                <select required value={newRel.target_entity_id} onChange={(e) => setNewRel({ ...newRel, target_entity_id: e.target.value })} className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white">
                  <option value="">Select destination...</option>
                  {entities.map((e) => <option key={e.id} value={e.id}>{e.label} ({e.entity_type})</option>)}
                </select>
              </div>
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Relationship Classification</label>
              <select value={newRel.relationship_type} onChange={(e) => setNewRel({ ...newRel, relationship_type: e.target.value as RelationshipTypeCode })} className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white">
                {Object.entries(RELATIONSHIP_TYPE_LABELS).map(([k, lbl]) => <option key={k} value={k}>{lbl}</option>)}
              </select>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block font-medium text-slate-700 mb-1">Confidence Level</label>
                <select value={newRel.confidence_level} onChange={(e) => setNewRel({ ...newRel, confidence_level: e.target.value as ConfidenceLevel })} className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white">
                  <option value="HIGH">High</option>
                  <option value="MEDIUM">Medium</option>
                  <option value="LOW">Low</option>
                </select>
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">Verification Status</label>
                <select value={newRel.verification_status} onChange={(e) => setNewRel({ ...newRel, verification_status: e.target.value as VerificationStatus })} className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white">
                  <option value="CONFIRMED">Confirmed (Solid Line)</option>
                  <option value="VERIFIED">Verified (Solid Line)</option>
                  <option value="SUSPECTED">Suspected (Dashed Amber)</option>
                  <option value="UNVERIFIED">Unverified (Dotted Gray)</option>
                </select>
              </div>
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Investigator Explanation *</label>
              <textarea required rows={2} value={newRel.explanation} onChange={(e) => setNewRel({ ...newRel, explanation: e.target.value })} placeholder="Document the evidentiary basis for this link..." className="w-full px-2.5 py-1.5 border border-slate-300 rounded" />
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Supporting Evidence References</label>
              <div className="border border-slate-200 rounded p-2 max-h-28 overflow-y-auto space-y-1">
                {evidence.map((ev) => (
                  <label key={ev.id} className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={newRel.evidence_ids.includes(ev.id)}
                      onChange={(e) =>
                        setNewRel((p) => ({
                          ...p,
                          evidence_ids: e.target.checked ? [...p.evidence_ids, ev.id] : p.evidence_ids.filter((x) => x !== ev.id),
                        }))
                      }
                    />
                    <span className="truncate">{ev.evidence_ref}: {ev.title}</span>
                  </label>
                ))}
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2 border-t border-slate-200">
              <button type="button" onClick={() => setShowAddRel(false)} className="px-3 py-1.5 border border-slate-300 rounded-md cursor-pointer">Cancel</button>
              <button type="submit" className="px-4 py-1.5 font-medium text-white bg-[#0F2942] rounded-md cursor-pointer">Save Relationship</button>
            </div>
          </form>
        </div>
      )}

      {/* Save & Revert Graph Snapshot Modal */}
      {showSnapshotModal && (
        <div className="fixed inset-0 z-50 bg-slate-900/55 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg w-full max-w-xl p-6 space-y-4 shadow-xl text-xs">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">Graph Snapshots — Save &amp; Revert View</h3>
                <p className="text-[11px] text-slate-500">
                  Records exact node coordinates, zoom level, pan offset, and collapsed clusters in the database with SHA-256 integrity sealing.
                </p>
              </div>
              <button onClick={() => setShowSnapshotModal(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleSaveSnapshot} className="p-3.5 bg-slate-50 border border-slate-200 rounded-md space-y-2.5">
              <div className="flex items-center justify-between text-[11px] font-mono text-slate-600">
                <span>Current View: {mode.toUpperCase()} ({rfNodes.length} nodes)</span>
                <span>Zoom: {Math.round((mode === 'timeline' ? 1 : getViewport().zoom) * 100)}%</span>
              </div>
              <div className="flex gap-2">
                <input
                  value={snapshotNameInput}
                  onChange={(e) => setSnapshotNameInput(e.target.value)}
                  placeholder={`e.g. ${investigation?.case_ref || 'Case'} — Hosting Cluster Focus`}
                  className="flex-1 px-3 py-1.5 border border-slate-300 rounded bg-white text-slate-900"
                />
                <button
                  type="submit"
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 font-medium text-white bg-[#0B192C] hover:bg-[#152D4A] rounded-md whitespace-nowrap cursor-pointer"
                >
                  <Camera className="w-3.5 h-3.5" />
                  Save Graph Snapshot
                </button>
              </div>
            </form>

            <div className="space-y-2 max-h-72 overflow-y-auto">
              <div className="font-semibold text-slate-700">Saved Snapshots ({snapshots.length})</div>
              {snapshots.length === 0 ? (
                <div className="p-6 text-center border border-dashed border-slate-200 rounded-md text-slate-400">
                  No snapshots saved yet. Save the current layout &amp; zoom state above to enable quick view reversion.
                </div>
              ) : (
                snapshots.map((s) => (
                  <div
                    key={s.id}
                    className="p-3 border border-slate-200 rounded-md flex items-center justify-between gap-3 hover:bg-slate-50"
                  >
                    <div className="min-w-0">
                      <div className="font-semibold text-slate-900 truncate">{s.snapshot_name}</div>
                      <div className="text-[11px] font-mono text-slate-500 tabular-nums mt-0.5">
                        {String(s.mode || 'graph').toUpperCase()} · Zoom {Math.round(((s.viewport?.zoom as number) || 1) * 100)}% ·{' '}
                        {s.node_count ?? 0} nodes · {String(s.created_at || '').slice(0, 16).replace('T', ' ')}
                      </div>
                      <div className="text-[10px] font-mono text-slate-400 truncate">
                        SHA-256: {String(s.sha256_hash || '').slice(0, 24)}… · By {s.created_by_name || s.created_by}
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        onClick={() => handleRevertSnapshot(s.id)}
                        className="px-3 py-1.5 font-medium text-white bg-cyan-700 hover:bg-cyan-800 rounded-md whitespace-nowrap cursor-pointer"
                      >
                        Revert to View
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDeleteSnapshot(s.id)}
                        title="Delete snapshot"
                        className="p-1.5 text-slate-400 hover:text-red-600 rounded cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* Graph Export Engine Modal (High-Res PNG/SVG with Metadata + POPIA-Sanitised Server Formats) */}
      {showExportModal && (
        <div className="fixed inset-0 z-50 bg-slate-900/55 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg w-full max-w-2xl p-6 space-y-4 shadow-xl text-xs">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">Export Graph — Current View &amp; POPIA-Sanitised Formats</h3>
                <p className="text-[11px] text-slate-500">
                  Export the live graph view as high-resolution PNG or vector SVG with case metadata, or download server-sanitised exchange files.
                </p>
              </div>
              <button onClick={() => setShowExportModal(false)} className="text-slate-400 hover:text-slate-700 cursor-pointer"><X className="w-4 h-4" /></button>
            </div>

            {/* Current View Exports with Metadata */}
            <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-md space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-600">
                <span>
                  Case: <strong className="text-slate-900">{investigation?.case_ref}</strong> · Mode: {mode.toUpperCase()} · Zoom:{' '}
                  {Math.round((mode === 'timeline' ? 1 : getViewport().zoom) * 100)}%
                </span>
                <span>{rfNodes.length} nodes · {visibleRelationships.length} edges</span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                <button
                  disabled={exportingMedia !== null}
                  onClick={handleExportCurrentViewPng}
                  className="p-3 bg-white border border-cyan-300 hover:border-cyan-600 hover:bg-cyan-50/40 rounded-md text-left cursor-pointer disabled:opacity-50"
                >
                  <div className="font-semibold text-slate-900">
                    {exportingMedia === 'png' ? 'Rendering High-Res PNG...' : 'High-Res PNG (Full View)'}
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5">
                    2x raster image with Case Ref, Timestamp, Zoom %, Legend &amp; Notice
                  </div>
                </button>
                <button
                  disabled={exportingMedia !== null}
                  onClick={handleExportCurrentViewSvg}
                  className="p-3 bg-white border border-cyan-300 hover:border-cyan-600 hover:bg-cyan-50/40 rounded-md text-left cursor-pointer disabled:opacity-50"
                >
                  <div className="font-semibold text-slate-900">
                    {exportingMedia === 'svg' ? 'Building Vector SVG...' : 'Vector SVG (Full View)'}
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5">
                    Scalable vector diagram from live coordinates + XML metadata
                  </div>
                </button>
                <button
                  disabled={exportingMedia !== null || !selectedEntity}
                  title={
                    selectedEntity
                      ? `Export branch anchored at ${selectedEntity.label}`
                      : 'Select any node on the canvas to export its branch'
                  }
                  onClick={handleExportSelectedBranchSvg}
                  className="p-3 bg-white border border-cyan-300 hover:border-cyan-600 hover:bg-cyan-50/40 rounded-md text-left cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
                >
                  <div className="font-semibold text-slate-900">
                    {exportingMedia === 'branch-svg' ? 'Building Branch SVG...' : 'Selected Branch (SVG)'}
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5 truncate">
                    {selectedEntity
                      ? `${selectedEntity.tree_branch || selectedEntity.label} subgraph`
                      : 'Select a node first to export its branch'}
                  </div>
                </button>
              </div>
            </div>

            {/* Server-Side POPIA Sanitised Data & Report Exports */}
            <div className="space-y-2.5">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-medium text-slate-700 mb-1">Server Export Scope</label>
                  <select value={exportScope} onChange={(e) => setExportScope(e.target.value as any)} className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white">
                    <option value="ALL">Complete Investigation ({entities.length} nodes)</option>
                    <option value="FILTERED">Current Filtered View ({visibleEntities.length} nodes)</option>
                    {selectedEntity && (
                      <option value="BRANCH">
                        Selected Branch ({selectedEntity.tree_branch || selectedEntity.label})
                      </option>
                    )}
                  </select>
                </div>
                <div>
                  <label className="block font-medium text-slate-700 mb-1">Server-Side Redaction Profile</label>
                  <select value={exportProfileId} onChange={(e) => setExportProfileId(e.target.value)} className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white">
                    <option value="red-provider">Provider Minimisation (Strip All Victim PII)</option>
                    <option value="red-saps">SAPS / Hawks Authorised Referral</option>
                    <option value="red-bank">Bank / FIC Financial Referral</option>
                    <option value="red-public">Public Advisory (Maximum Redaction)</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1">
                <button onClick={() => handleServerGraphExport('svg')} className="p-2.5 border border-slate-200 hover:border-blue-500 hover:bg-blue-50/40 rounded-md text-left cursor-pointer">
                  <div className="font-semibold text-slate-900">Sanitised SVG</div>
                  <div className="text-[11px] text-slate-500">Server redacted</div>
                </button>
                <button onClick={() => handleServerGraphExport('pdf')} className="p-2.5 border border-slate-200 hover:border-blue-500 hover:bg-blue-50/40 rounded-md text-left cursor-pointer">
                  <div className="font-semibold text-slate-900">Landscape PDF</div>
                  <div className="text-[11px] text-slate-500">Report appendix</div>
                </button>
                <button onClick={() => handleServerGraphExport('html')} className="p-2.5 border border-slate-200 hover:border-blue-500 hover:bg-blue-50/40 rounded-md text-left cursor-pointer">
                  <div className="font-semibold text-slate-900">Interactive HTML</div>
                  <div className="text-[11px] text-slate-500">Offline viewer</div>
                </button>
                <button onClick={() => handleServerGraphExport('graphml')} className="p-2.5 border border-slate-200 hover:border-blue-500 hover:bg-blue-50/40 rounded-md text-left cursor-pointer">
                  <div className="font-semibold text-slate-900">GraphML (XML)</div>
                  <div className="text-[11px] text-slate-500">Maltego / i2</div>
                </button>
                <button onClick={() => handleServerGraphExport('json')} className="p-2.5 border border-slate-200 hover:border-blue-500 hover:bg-blue-50/40 rounded-md text-left cursor-pointer">
                  <div className="font-semibold text-slate-900">Structured JSON</div>
                  <div className="text-[11px] text-slate-500">Graph model</div>
                </button>
                <button onClick={() => handleServerGraphExport('csv-nodes')} className="p-2.5 border border-slate-200 hover:border-blue-500 hover:bg-blue-50/40 rounded-md text-left cursor-pointer">
                  <div className="font-semibold text-slate-900">CSV Nodes</div>
                  <div className="text-[11px] text-slate-500">Entity register</div>
                </button>
                <button onClick={() => handleServerGraphExport('csv-edges')} className="p-2.5 border border-slate-200 hover:border-blue-500 hover:bg-blue-50/40 rounded-md text-left cursor-pointer">
                  <div className="font-semibold text-slate-900">CSV Edges</div>
                  <div className="text-[11px] text-slate-500">Relationships</div>
                </button>
                <button onClick={() => handleServerGraphExport('stix')} className="p-2.5 border border-slate-200 hover:border-blue-500 hover:bg-blue-50/40 rounded-md text-left cursor-pointer">
                  <div className="font-semibold text-slate-900">STIX 2.1</div>
                  <div className="text-[11px] text-slate-500">CTI bundle</div>
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export function MappingWorkspace(props: Props) {
  return (
    <ReactFlowProvider>
      <MappingWorkspaceInner {...props} />
    </ReactFlowProvider>
  );
}

import {
  ArrowUpRight,
  Coins,
  Globe,
  Layers,
  Mail,
  Maximize2,
  Pause,
  Phone,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  Share2,
  ShieldAlert,
  UserX,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { apiFetch } from '../lib/api';
import { usePrivacyBlur } from '../lib/privacyContext';
import {
  GlobalEntityNetworkPayload,
  GlobalNetworkCaseNode,
  GlobalNetworkCategory,
  GlobalNetworkEntityNode,
  GlobalNetworkNode,
} from '../types/investigation';
import { SensitiveValue } from './SensitiveValue';

interface Props {
  refreshKey: number;
  onSelectInvestigation: (id: string) => void;
  onRunScan?: () => void;
  scanning?: boolean;
}

interface SimNode {
  id: string;
  x: number;
  y: number;
  vx: number;
  vy: number;
  pinned?: boolean;
}

const CATEGORY_STYLE: Record<
  GlobalNetworkCategory,
  { label: string; fill: string; stroke: string; badgeClass: string; icon: React.ComponentType<{ className?: string }> }
> = {
  PHONE_MESSAGING: {
    label: 'Phone & Messaging',
    fill: '#0284C7',
    stroke: '#38BDF8',
    badgeClass: 'bg-sky-50 text-sky-900 border-sky-200',
    icon: Phone,
  },
  EMAIL: {
    label: 'Email Addresses',
    fill: '#7C3AED',
    stroke: '#A78BFA',
    badgeClass: 'bg-violet-50 text-violet-900 border-violet-200',
    icon: Mail,
  },
  CRYPTO_FINANCIAL: {
    label: 'Crypto & Financial',
    fill: '#D97706',
    stroke: '#FBBF24',
    badgeClass: 'bg-amber-50 text-amber-900 border-amber-200',
    icon: Coins,
  },
  INFRASTRUCTURE: {
    label: 'Domains & Infra',
    fill: '#059669',
    stroke: '#34D399',
    badgeClass: 'bg-emerald-50 text-emerald-900 border-emerald-200',
    icon: Globe,
  },
  ACTOR_ORG: {
    label: 'Actors & Brands',
    fill: '#E11D48',
    stroke: '#FB7185',
    badgeClass: 'bg-rose-50 text-rose-900 border-rose-200',
    icon: UserX,
  },
};

function formatZar(val: number): string {
  return `ZAR ${Number(val || 0).toLocaleString('en-ZA', { maximumFractionDigits: 0 })}`;
}

function truncateLabel(text: string, max = 22): string {
  if (text.length <= max) return text;
  return `${text.slice(0, max - 1)}…`;
}

export function GlobalEntityNetworkView({
  refreshKey,
  onSelectInvestigation,
  onRunScan,
  scanning,
}: Props) {
  const { blurEnabled } = usePrivacyBlur();
  const [network, setNetwork] = useState<GlobalEntityNetworkPayload | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const [categoryFilter, setCategoryFilter] = useState<'ALL' | GlobalNetworkCategory>('ALL');
  const [clusterFilter, setClusterFilter] = useState<number | null>(null);
  const [search, setSearch] = useState('');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);
  const [physicsRunning, setPhysicsRunning] = useState<boolean>(true);

  // Viewport pan & zoom
  const [zoom, setZoom] = useState<number>(1);
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [panning, setPanning] = useState<{ startX: number; startY: number; origX: number; origY: number } | null>(null);
  const [draggingNodeId, setDraggingNodeId] = useState<string | null>(null);

  const svgRef = useRef<SVGSVGElement | null>(null);
  const simNodesRef = useRef<Map<string, SimNode>>(new Map());
  const [, setTick] = useState<number>(0);

  const CANVAS_W = 920;
  const CANVAS_H = 560;

  const loadNetwork = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await apiFetch<GlobalEntityNetworkPayload>('/api/correlations/network');
      setNetwork(data);
    } catch (err: any) {
      setError(err?.message || 'Unable to load global entity network.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadNetwork();
  }, [loadNetwork, refreshKey]);

  // Filter visible nodes and edges
  const { visibleNodes, visibleEdges } = useMemo(() => {
    if (!network) return { visibleNodes: [] as GlobalNetworkNode[], visibleEdges: [] as GlobalEntityNetworkPayload['edges'] };

    // Filter shared entities first
    const keptEntityIds = new Set<string>();
    for (const n of network.nodes) {
      if (n.kind !== 'ENTITY') continue;
      if (categoryFilter !== 'ALL' && n.category !== categoryFilter) continue;
      if (clusterFilter !== null && n.cluster_id !== clusterFilter) continue;
      keptEntityIds.add(n.id);
    }

    const filteredEdges = network.edges.filter((e) => keptEntityIds.has(e.source));
    const keptCaseIds = new Set<string>(filteredEdges.map((e) => e.target));

    const filteredNodes = network.nodes.filter((n) => {
      if (n.kind === 'ENTITY') return keptEntityIds.has(n.id);
      return keptCaseIds.has(n.id);
    });

    return { visibleNodes: filteredNodes, visibleEdges: filteredEdges };
  }, [network, categoryFilter, clusterFilter]);

  // Seed / reset positions when visible graph changes
  const seedSimulation = useCallback(
    (forceReset = false) => {
      const map = forceReset ? new Map<string, SimNode>() : new Map(simNodesRef.current);
      const total = Math.max(visibleNodes.length, 1);
      visibleNodes.forEach((node, idx) => {
        if (!map.has(node.id) || forceReset) {
          // Group clusters around separate centers so networks separate cleanly from frame 1
          const clusterOffsetAngle = ((node.cluster_id - 1) * 2.39996) % (Math.PI * 2);
          const clusterDist = (network?.clusters.length || 1) > 1 ? 155 : 0;
          const cx = CANVAS_W / 2 + Math.cos(clusterOffsetAngle) * clusterDist;
          const cy = CANVAS_H / 2 + Math.sin(clusterOffsetAngle) * clusterDist;
          const localAngle = (idx / total) * Math.PI * 2;
          const radius = node.kind === 'ENTITY' ? 55 : 115;
          map.set(node.id, {
            id: node.id,
            x: cx + Math.cos(localAngle) * radius,
            y: cy + Math.sin(localAngle) * radius,
            vx: 0,
            vy: 0,
            pinned: false,
          });
        }
      });
      // Prune removed nodes
      const activeIds = new Set(visibleNodes.map((n) => n.id));
      for (const k of Array.from(map.keys())) {
        if (!activeIds.has(k)) map.delete(k);
      }
      simNodesRef.current = map;
      setTick((t) => t + 1);
    },
    [visibleNodes, network?.clusters.length]
  );

  useEffect(() => {
    seedSimulation(false);
  }, [seedSimulation]);

  // Force-directed physics simulation loop (Coulomb repulsion + Hooke springs + gentle centering)
  useEffect(() => {
    if (!physicsRunning || visibleNodes.length === 0) return;

    let rafId = 0;
    let frame = 0;
    const nodeIndex = new Map(visibleNodes.map((n) => [n.id, n]));

    function step() {
      const map = simNodesRef.current;
      const arr = Array.from(map.values());
      const nCount = arr.length;
      if (nCount === 0) return;

      const REPULSION = 4200;
      const SPRING_LEN = 115;
      const SPRING_K = 0.045;
      const CENTER_GRAVITY = 0.012;
      const DAMPING = 0.82;

      // Pairwise repulsion
      for (let i = 0; i < nCount; i++) {
        const a = arr[i];
        for (let j = i + 1; j < nCount; j++) {
          const b = arr[j];
          let dx = a.x - b.x;
          let dy = a.y - b.y;
          let distSq = dx * dx + dy * dy;
          if (distSq < 1) {
            dx = (Math.random() - 0.5) * 4;
            dy = (Math.random() - 0.5) * 4;
            distSq = dx * dx + dy * dy + 1;
          }
          const dist = Math.sqrt(distSq);
          const force = Math.min(REPULSION / distSq, 14);
          const fx = (dx / dist) * force;
          const fy = (dy / dist) * force;
          if (!a.pinned) {
            a.vx += fx;
            a.vy += fy;
          }
          if (!b.pinned) {
            b.vx -= fx;
            b.vy -= fy;
          }
        }
      }

      // Edge spring attraction
      for (const edge of visibleEdges) {
        const s = map.get(edge.source);
        const t = map.get(edge.target);
        if (!s || !t) continue;
        const dx = t.x - s.x;
        const dy = t.y - s.y;
        const dist = Math.sqrt(dx * dx + dy * dy) || 1;
        const delta = dist - SPRING_LEN;
        const force = delta * SPRING_K;
        const fx = (dx / dist) * force;
        const fy = (dy / dist) * force;
        if (!s.pinned) {
          s.vx += fx;
          s.vy += fy;
        }
        if (!t.pinned) {
          t.vx -= fx;
          t.vy -= fy;
        }
      }

      // Gentle gravity toward center & velocity integration
      let totalEnergy = 0;
      for (const node of arr) {
        if (node.pinned) continue;
        const meta = nodeIndex.get(node.id);
        const pull = meta?.kind === 'ENTITY' ? CENTER_GRAVITY * 1.15 : CENTER_GRAVITY * 0.85;
        node.vx = (node.vx + (CANVAS_W / 2 - node.x) * pull) * DAMPING;
        node.vy = (node.vy + (CANVAS_H / 2 - node.y) * pull) * DAMPING;

        // Clamp velocity
        node.vx = Math.max(-18, Math.min(18, node.vx));
        node.vy = Math.max(-18, Math.min(18, node.vy));
        node.x += node.vx;
        node.y += node.vy;

        // Soft arena bounds
        node.x = Math.max(55, Math.min(CANVAS_W - 55, node.x));
        node.y = Math.max(48, Math.min(CANVAS_H - 48, node.y));
        totalEnergy += Math.abs(node.vx) + Math.abs(node.vy);
      }

      frame += 1;
      setTick(frame);

      // Keep running smoothly while moving or while user is dragging
      if (totalEnergy > 0.18 || frame < 140) {
        rafId = window.requestAnimationFrame(step);
      }
    }

    rafId = window.requestAnimationFrame(step);
    return () => window.cancelAnimationFrame(rafId);
  }, [visibleNodes, visibleEdges, physicsRunning]);

  // Highlighted neighborhood & search matching
  const searchLower = search.trim().toLowerCase();
  const focusNodeId = hoveredNodeId || selectedNodeId;

  const connectedToFocus = useMemo(() => {
    if (!focusNodeId) return null;
    const set = new Set<string>([focusNodeId]);
    for (const e of visibleEdges) {
      if (e.source === focusNodeId) set.add(e.target);
      if (e.target === focusNodeId) set.add(e.source);
    }
    return set;
  }, [focusNodeId, visibleEdges]);

  const searchMatchedIds = useMemo(() => {
    if (!searchLower) return null;
    const set = new Set<string>();
    for (const n of visibleNodes) {
      const hay =
        n.kind === 'CASE'
          ? `${n.case_ref} ${n.title} ${n.classification}`.toLowerCase()
          : `${n.label} ${n.value} ${n.entity_type}`.toLowerCase();
      if (hay.includes(searchLower)) set.add(n.id);
    }
    return set;
  }, [visibleNodes, searchLower]);

  const selectedNode = useMemo(
    () => visibleNodes.find((n) => n.id === selectedNodeId) || null,
    [visibleNodes, selectedNodeId]
  );

  const selectedNeighbors = useMemo(() => {
    if (!selectedNode) return [];
    const ids = new Set<string>();
    for (const e of visibleEdges) {
      if (e.source === selectedNode.id) ids.add(e.target);
      if (e.target === selectedNode.id) ids.add(e.source);
    }
    return visibleNodes.filter((n) => ids.has(n.id));
  }, [selectedNode, visibleEdges, visibleNodes]);

  // SVG coordinate conversion for accurate node dragging under pan/zoom
  function clientToGraph(clientX: number, clientY: number) {
    const svg = svgRef.current;
    if (!svg) return { x: CANVAS_W / 2, y: CANVAS_H / 2 };
    const rect = svg.getBoundingClientRect();
    const sx = ((clientX - rect.left) / rect.width) * CANVAS_W;
    const sy = ((clientY - rect.top) / rect.height) * CANVAS_H;
    return {
      x: (sx - pan.x) / zoom,
      y: (sy - pan.y) / zoom,
    };
  }

  function handlePointerMove(e: React.PointerEvent<SVGSVGElement>) {
    if (draggingNodeId) {
      const pt = clientToGraph(e.clientX, e.clientY);
      const sim = simNodesRef.current.get(draggingNodeId);
      if (sim) {
        sim.x = pt.x;
        sim.y = pt.y;
        sim.vx = 0;
        sim.vy = 0;
        sim.pinned = true;
        setTick((t) => t + 1);
      }
      return;
    }
    if (panning) {
      const dx = e.clientX - panning.startX;
      const dy = e.clientY - panning.startY;
      setPan({ x: panning.origX + dx, y: panning.origY + dy });
    }
  }

  function handlePointerUp() {
    if (draggingNodeId) {
      setDraggingNodeId(null);
    }
    if (panning) {
      setPanning(null);
    }
  }

  function handleWheel(e: React.WheelEvent<SVGSVGElement>) {
    e.preventDefault();
    const delta = e.deltaY < 0 ? 1.12 : 0.89;
    setZoom((z) => Math.max(0.45, Math.min(2.6, Number((z * delta).toFixed(2)))));
  }

  function handleResetView() {
    setZoom(1);
    setPan({ x: 0, y: 0 });
    setClusterFilter(null);
    setCategoryFilter('ALL');
    setSearch('');
    setSelectedNodeId(null);
    seedSimulation(true);
    setPhysicsRunning(true);
  }

  return (
    <div className="space-y-4">
      {/* Top KPI Summary Strip */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-px bg-slate-200 border border-slate-200 rounded-lg overflow-hidden">
        {[
          ['Authorised Cases', network?.stats.total_authorized_cases ?? 0, 'Within active clearance'],
          ['Networked Cases', network?.stats.linked_case_count ?? 0, 'Sharing ≥1 entity'],
          ['Shared Entity Hubs', network?.stats.shared_entity_count ?? 0, 'Phones, emails, wallets, infra'],
          ['Detected Clusters', network?.stats.cluster_count ?? 0, 'Connected case networks'],
          ['Cross-Case Links', network?.stats.total_connections ?? 0, 'Entity-to-case edges'],
        ].map(([label, val, note]) => (
          <div key={String(label)} className="bg-white px-4 py-3">
            <div className="text-[11px] font-medium text-slate-500">{label}</div>
            <div className="text-lg font-bold font-mono tabular-nums text-slate-900 mt-0.5">
              {val}
            </div>
            <div className="text-[10px] text-slate-400">{note}</div>
          </div>
        ))}
      </div>

      {/* Filter & Controls Toolbar */}
      <div className="bg-white border border-slate-200 rounded-lg p-3.5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          {/* Entity Category Filters */}
          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
            <button
              type="button"
              onClick={() => setCategoryFilter('ALL')}
              className={`px-2.5 py-1 rounded border font-medium cursor-pointer ${
                categoryFilter === 'ALL'
                  ? 'bg-[#0B192C] text-white border-[#0B192C]'
                  : 'bg-slate-50 text-slate-700 border-slate-200 hover:bg-slate-100'
              }`}
            >
              All Shared Entities
            </button>
            {(Object.keys(CATEGORY_STYLE) as GlobalNetworkCategory[]).map((cat) => {
              const cfg = CATEGORY_STYLE[cat];
              const Icon = cfg.icon;
              const active = categoryFilter === cat;
              return (
                <button
                  key={cat}
                  type="button"
                  onClick={() => setCategoryFilter(cat)}
                  className={`inline-flex items-center gap-1 px-2.5 py-1 rounded border font-medium cursor-pointer ${
                    active
                      ? 'bg-[#0B192C] text-white border-[#0B192C]'
                      : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
                  }`}
                >
                  <Icon className="w-3 h-3" />
                  {cfg.label}
                </button>
              );
            })}
          </div>

          {/* Search & Graph Physics Controls */}
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Locate phone, email, BTC, case..."
                className="pl-8 pr-3 py-1.5 text-xs border border-slate-300 rounded-md bg-white w-56"
              />
            </div>

            <button
              type="button"
              onClick={() => setPhysicsRunning((p) => !p)}
              title={physicsRunning ? 'Pause force physics' : 'Resume force physics'}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs border border-slate-300 rounded-md bg-white hover:bg-slate-50 text-slate-700 cursor-pointer"
            >
              {physicsRunning ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
              {physicsRunning ? 'Pause' : 'Simulate'}
            </button>

            <button
              type="button"
              onClick={() => {
                seedSimulation(true);
                setPhysicsRunning(true);
              }}
              title="Re-run force-directed layout"
              className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs border border-slate-300 rounded-md bg-white hover:bg-slate-50 text-slate-700 cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Re-layout
            </button>

            <button
              type="button"
              onClick={loadNetwork}
              disabled={loading}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs border border-slate-300 rounded-md bg-white hover:bg-slate-50 text-slate-700 cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </button>
          </div>
        </div>

        {/* Criminal Network Clusters Strip */}
        {network && network.clusters.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 pt-2.5 border-t border-slate-100 text-[11px]">
            <span className="font-semibold text-slate-600 inline-flex items-center gap-1">
              <Layers className="w-3.5 h-3.5 text-cyan-700" />
              Detected Networks:
            </span>
            <button
              type="button"
              onClick={() => setClusterFilter(null)}
              className={`px-2 py-0.5 rounded border font-mono cursor-pointer ${
                clusterFilter === null
                  ? 'bg-cyan-700 text-white border-cyan-700'
                  : 'bg-slate-50 text-slate-700 border-slate-200 hover:bg-slate-100'
              }`}
            >
              All ({network.clusters.length})
            </button>
            {network.clusters.map((cl) => (
              <button
                key={cl.cluster_id}
                type="button"
                onClick={() =>
                  setClusterFilter((cur) => (cur === cl.cluster_id ? null : cl.cluster_id))
                }
                className={`px-2.5 py-0.5 rounded border font-mono cursor-pointer ${
                  clusterFilter === cl.cluster_id
                    ? 'bg-cyan-700 text-white border-cyan-700'
                    : 'bg-white text-slate-700 border-slate-200 hover:border-cyan-400'
                }`}
              >
                Cluster #{cl.cluster_id}: {cl.case_count} cases · {cl.shared_entity_count} hub
                {cl.shared_entity_count === 1 ? '' : 's'}
                {cl.total_verified_loss_zar > 0
                  ? ` · ${formatZar(cl.total_verified_loss_zar)}`
                  : ''}
              </button>
            ))}
          </div>
        )}
      </div>

      {error && (
        <div className="p-3 bg-red-50 border border-red-200 rounded-md text-xs text-red-900">
          {error}
        </div>
      )}

      {/* Main Force-Directed Canvas + Right Node Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        {/* Force-Directed Graph Arena */}
        <div className="xl:col-span-8 bg-[#07111F] border border-slate-800 rounded-lg overflow-hidden relative">
          {/* Canvas Top Bar & Legend */}
          <div className="px-4 py-2.5 bg-[#0B192C] border-b border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-300">
            <div className="flex flex-wrap items-center gap-3">
              <span className="inline-flex items-center gap-1.5 font-semibold text-white">
                <Share2 className="w-3.5 h-3.5 text-cyan-400" />
                Global Entity Network (Force-Directed)
              </span>
              <span className="inline-flex items-center gap-1 text-[10px]">
                <span className="w-2.5 h-2.5 rounded-xs bg-slate-100 border border-cyan-400 inline-block" />
                Investigation Case
              </span>
              <span className="inline-flex items-center gap-1 text-[10px]">
                <span className="w-2.5 h-2.5 rounded-full bg-amber-500 inline-block" />
                Crypto / Bank
              </span>
              <span className="inline-flex items-center gap-1 text-[10px]">
                <span className="w-2.5 h-2.5 rounded-full bg-sky-500 inline-block" />
                Phone / Msg
              </span>
              <span className="inline-flex items-center gap-1 text-[10px]">
                <span className="w-2.5 h-2.5 rounded-full bg-violet-500 inline-block" />
                Email
              </span>
              <span className="inline-flex items-center gap-1 text-[10px]">
                <span className="w-2.5 h-2.5 rounded-full bg-emerald-500 inline-block" />
                Infra
              </span>
            </div>

            <div className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => setZoom((z) => Math.min(2.6, Number((z * 1.15).toFixed(2))))}
                title="Zoom in"
                className="p-1 rounded bg-slate-900 border border-slate-700 hover:bg-slate-800 text-slate-200 cursor-pointer"
              >
                <ZoomIn className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => setZoom((z) => Math.max(0.45, Number((z * 0.85).toFixed(2))))}
                title="Zoom out"
                className="p-1 rounded bg-slate-900 border border-slate-700 hover:bg-slate-800 text-slate-200 cursor-pointer"
              >
                <ZoomOut className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={handleResetView}
                title="Reset zoom & filters"
                className="p-1 rounded bg-slate-900 border border-slate-700 hover:bg-slate-800 text-slate-200 cursor-pointer"
              >
                <Maximize2 className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          {visibleNodes.length === 0 ? (
            <div className="h-[520px] flex flex-col items-center justify-center p-8 text-center space-y-3 text-slate-300">
              <Share2 className="w-10 h-10 text-cyan-500/50" />
              <div className="text-sm font-semibold text-white">
                {loading
                  ? 'Mapping Global Entity Network...'
                  : 'No Shared Cross-Case Entities Detected Yet'}
              </div>
              <p className="text-xs text-slate-400 max-w-md leading-relaxed">
                The Global Entity Network automatically lights up whenever two or more authorised investigations share a common telephone number, WhatsApp handle, email address, Bitcoin/cryptocurrency wallet, bank account, domain, or IP address.
              </p>
              {onRunScan && !loading && (
                <button
                  type="button"
                  onClick={onRunScan}
                  disabled={scanning}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-cyan-600 hover:bg-cyan-500 text-white rounded-md cursor-pointer disabled:opacity-50"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${scanning ? 'animate-spin' : ''}`} />
                  Run Correlation Scan Now
                </button>
              )}
            </div>
          ) : (
            <svg
              ref={svgRef}
              viewBox={`0 0 ${CANVAS_W} ${CANVAS_H}`}
              onPointerDown={(e) => {
                if ((e.target as Element).tagName === 'svg') {
                  setSelectedNodeId(null);
                  setPanning({
                    startX: e.clientX,
                    startY: e.clientY,
                    origX: pan.x,
                    origY: pan.y,
                  });
                }
              }}
              onPointerMove={handlePointerMove}
              onPointerUp={handlePointerUp}
              onPointerLeave={handlePointerUp}
              onWheel={handleWheel}
              className="w-full h-[540px] select-none cursor-grab active:cursor-grabbing"
            >
              <defs>
                <pattern id="sa-net-grid" width="36" height="36" patternUnits="userSpaceOnUse">
                  <path
                    d="M 36 0 L 0 0 0 36"
                    fill="none"
                    stroke="rgba(148,163,184,0.08)"
                    strokeWidth="1"
                  />
                </pattern>
                <filter id="sa-node-glow" x="-40%" y="-40%" width="180%" height="180%">
                  <feGaussianBlur stdDeviation="4" result="blur" />
                  <feMerge>
                    <feMergeNode in="blur" />
                    <feMergeNode in="SourceGraphic" />
                  </feMerge>
                </filter>
              </defs>

              <rect width={CANVAS_W} height={CANVAS_H} fill="url(#sa-net-grid)" />

              <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
                {/* Edges */}
                {visibleEdges.map((edge) => {
                  const s = simNodesRef.current.get(edge.source);
                  const t = simNodesRef.current.get(edge.target);
                  if (!s || !t) return null;
                  const isHighlighted =
                    !connectedToFocus ||
                    (connectedToFocus.has(edge.source) && connectedToFocus.has(edge.target));
                  const strokeColor =
                    edge.correlation_status === 'APPROVED'
                      ? '#34D399'
                      : edge.correlation_status === 'REJECTED'
                      ? '#F87171'
                      : '#38BDF8';
                  return (
                    <line
                      key={edge.id}
                      x1={s.x}
                      y1={s.y}
                      x2={t.x}
                      y2={t.y}
                      stroke={strokeColor}
                      strokeWidth={isHighlighted ? 2 : 1}
                      strokeOpacity={isHighlighted ? 0.72 : 0.14}
                      strokeDasharray={edge.correlation_status === 'PROPOSED' ? '4 3' : undefined}
                    />
                  );
                })}

                {/* Nodes */}
                {visibleNodes.map((node) => {
                  const pos = simNodesRef.current.get(node.id);
                  if (!pos) return null;

                  const isSelected = selectedNodeId === node.id;
                  const isSearchHit = searchMatchedIds ? searchMatchedIds.has(node.id) : false;
                  const isDimmed =
                    (connectedToFocus && !connectedToFocus.has(node.id)) ||
                    (searchMatchedIds && searchMatchedIds.size > 0 && !searchMatchedIds.has(node.id));

                  if (node.kind === 'CASE') {
                    const sevColor =
                      node.severity === 'CRITICAL'
                        ? '#EF4444'
                        : node.severity === 'HIGH'
                        ? '#F59E0B'
                        : '#38BDF8';
                    return (
                      <g
                        key={node.id}
                        transform={`translate(${pos.x}, ${pos.y})`}
                        opacity={isDimmed ? 0.22 : 1}
                        onPointerDown={(e) => {
                          e.stopPropagation();
                          setSelectedNodeId(node.id);
                          setDraggingNodeId(node.id);
                        }}
                        onDoubleClick={(e) => {
                          e.stopPropagation();
                          onSelectInvestigation(node.investigation_id);
                        }}
                        onMouseEnter={() => setHoveredNodeId(node.id)}
                        onMouseLeave={() => setHoveredNodeId(null)}
                        className="cursor-pointer"
                      >
                        {(isSelected || isSearchHit) && (
                          <rect
                            x={-48}
                            y={-22}
                            width={96}
                            height={44}
                            rx={8}
                            fill="none"
                            stroke="#22D3EE"
                            strokeWidth={2.5}
                            filter="url(#sa-node-glow)"
                          />
                        )}
                        <rect
                          x={-44}
                          y={-18}
                          width={88}
                          height={36}
                          rx={6}
                          fill="#0F2942"
                          stroke={isSelected ? '#22D3EE' : '#64748B'}
                          strokeWidth={1.5}
                        />
                        <circle cx={-33} cy={-7} r={3.5} fill={sevColor} />
                        <text
                          x={-24}
                          y={-4}
                          fill="#F8FAFC"
                          fontSize="9.5"
                          fontFamily="IBM Plex Mono, monospace"
                          fontWeight="600"
                        >
                          {truncateLabel(node.case_ref, 12)}
                        </text>
                        <text
                          x={-36}
                          y={9}
                          fill="#94A3B8"
                          fontSize="8"
                          fontFamily="Public Sans, sans-serif"
                        >
                          {truncateLabel(node.title, 15)}
                        </text>
                      </g>
                    );
                  }

                  // Shared Entity Node
                  const cfg = CATEGORY_STYLE[node.category];
                  const radius = Math.min(26, 13 + node.case_count * 2.5);
                  const shouldBlurLabel = blurEnabled && node.is_sensitive;

                  return (
                    <g
                      key={node.id}
                      transform={`translate(${pos.x}, ${pos.y})`}
                      opacity={isDimmed ? 0.2 : 1}
                      onPointerDown={(e) => {
                        e.stopPropagation();
                        setSelectedNodeId(node.id);
                        setDraggingNodeId(node.id);
                      }}
                      onMouseEnter={() => setHoveredNodeId(node.id)}
                      onMouseLeave={() => setHoveredNodeId(null)}
                      className="cursor-pointer"
                    >
                      {(node.case_count >= 3 || isSelected || isSearchHit) && (
                        <circle
                          r={radius + 6}
                          fill="none"
                          stroke={cfg.stroke}
                          strokeWidth={isSelected ? 2.5 : 1.5}
                          strokeOpacity={0.65}
                          filter="url(#sa-node-glow)"
                        />
                      )}
                      <circle
                        r={radius}
                        fill={cfg.fill}
                        stroke={isSelected ? '#FFFFFF' : cfg.stroke}
                        strokeWidth={isSelected ? 2.5 : 1.6}
                      />
                      <text
                        y={3.5}
                        textAnchor="middle"
                        fill="#FFFFFF"
                        fontSize="10"
                        fontFamily="IBM Plex Mono, monospace"
                        fontWeight="700"
                      >
                        {node.case_count}x
                      </text>
                      <text
                        y={radius + 13}
                        textAnchor="middle"
                        fill="#E2E8F0"
                        fontSize="9.5"
                        fontFamily="IBM Plex Mono, monospace"
                        style={shouldBlurLabel ? { filter: 'blur(4px)' } : undefined}
                      >
                        {truncateLabel(node.value, 24)}
                      </text>
                      <text
                        y={radius + 23}
                        textAnchor="middle"
                        fill="#94A3B8"
                        fontSize="7.5"
                        fontFamily="Public Sans, sans-serif"
                      >
                        {node.entity_type.replace(/_/g, ' ')}
                      </text>
                    </g>
                  );
                })}
              </g>
            </svg>
          )}

          <div className="px-4 py-2 bg-[#0B192C] border-t border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono text-slate-400">
            <span>
              Drag nodes to pin · Scroll to zoom ({Math.round(zoom * 100)}%) · Double-click any case node to open workspace
            </span>
            <span>
              Showing {visibleNodes.filter((n) => n.kind === 'ENTITY').length} shared hub
              {visibleNodes.filter((n) => n.kind === 'ENTITY').length === 1 ? '' : 's'} across{' '}
              {visibleNodes.filter((n) => n.kind === 'CASE').length} case
              {visibleNodes.filter((n) => n.kind === 'CASE').length === 1 ? '' : 's'}
            </span>
          </div>
        </div>

        {/* Right Node & Network Inspector */}
        <aside className="xl:col-span-4 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 bg-slate-50">
            <h3 className="text-xs font-semibold text-slate-900">
              {selectedNode
                ? selectedNode.kind === 'ENTITY'
                  ? 'Shared Entity Hub Inspector'
                  : 'Connected Case Inspector'
                : 'Network Inspector'}
            </h3>
            <p className="text-[11px] text-slate-500 mt-0.5">
              {selectedNode
                ? `Network Cluster #${selectedNode.cluster_id}`
                : 'Click any node in the force-directed graph to inspect shared links.'}
            </p>
          </div>

          <div className="p-4 space-y-4 text-xs">
            {!selectedNode ? (
              <div className="space-y-3 text-slate-600">
                <p className="leading-relaxed">
                  Select a glowing circular <strong>shared entity hub</strong> (phone number, email, Bitcoin wallet, bank account, or domain) to inspect every investigation linked to it, or select a <strong>case node</strong> to trace all cross-case overlaps.
                </p>
                {network && network.nodes.filter((n) => n.kind === 'ENTITY').length > 0 && (
                  <div className="space-y-1.5 pt-2 border-t border-slate-100">
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      Highest-Degree Shared Hubs
                    </div>
                    {(
                      network.nodes.filter((n) => n.kind === 'ENTITY') as GlobalNetworkEntityNode[]
                    )
                      .sort((a, b) => b.case_count - a.case_count)
                      .slice(0, 6)
                      .map((hub) => (
                        <button
                          key={hub.id}
                          type="button"
                          onClick={() => setSelectedNodeId(hub.id)}
                          className="w-full text-left p-2 rounded border border-slate-200 hover:border-cyan-500 bg-slate-50/70 flex items-center justify-between gap-2 cursor-pointer"
                        >
                          <div className="min-w-0">
                            <div className="text-[10px] uppercase font-mono text-slate-500">
                              {hub.entity_type.replace(/_/g, ' ')}
                            </div>
                            <div className="font-mono text-[11px] font-semibold text-slate-900 truncate">
                              <SensitiveValue
                                value={hub.value}
                                itemKey={`net-hub-${hub.id}`}
                                entityType={hub.entity_type}
                              />
                            </div>
                          </div>
                          <span className="font-mono text-[11px] font-bold text-amber-800 shrink-0">
                            {hub.case_count} cases
                          </span>
                        </button>
                      ))}
                  </div>
                )}
              </div>
            ) : selectedNode.kind === 'ENTITY' ? (
              <div className="space-y-3.5">
                <div className="space-y-1">
                  <span
                    className={`inline-flex items-center gap-1 px-2 py-0.5 text-[10px] font-semibold uppercase border rounded ${
                      CATEGORY_STYLE[selectedNode.category].badgeClass
                    }`}
                  >
                    {selectedNode.entity_type.replace(/_/g, ' ')}
                  </span>
                  <div className="font-mono text-sm font-bold text-slate-900 break-all pt-1">
                    <SensitiveValue
                      value={selectedNode.value}
                      itemKey={`net-sel-${selectedNode.id}`}
                      entityType={selectedNode.entity_type}
                    />
                  </div>
                  <div className="text-[11px] text-slate-500">
                    Appears across <strong className="text-slate-900">{selectedNode.case_count}</strong>{' '}
                    authorised investigations
                  </div>
                </div>

                <div className="space-y-1.5 pt-2 border-t border-slate-100">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    Linked Investigations ({selectedNeighbors.length})
                  </div>
                  {(selectedNeighbors as GlobalNetworkCaseNode[]).map((c) => (
                    <div
                      key={c.id}
                      className="p-2.5 rounded border border-slate-200 bg-slate-50 flex items-start justify-between gap-2"
                    >
                      <div className="min-w-0">
                        <div className="font-mono text-[11px] font-semibold text-blue-700">
                          {c.case_ref}
                        </div>
                        <div className="font-medium text-slate-900 leading-snug mt-0.5">
                          {c.title}
                        </div>
                        <div className="text-[10px] text-slate-500 mt-0.5">
                          {c.severity} · {c.workflow_stage.replace(/_/g, ' ')}
                          {c.verified_loss_zar > 0 ? ` · ${formatZar(c.verified_loss_zar)}` : ''}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => onSelectInvestigation(c.investigation_id)}
                        className="inline-flex items-center gap-1 px-2 py-1 text-[10px] font-semibold bg-[#0B192C] text-white rounded hover:bg-[#152D4A] shrink-0 cursor-pointer"
                      >
                        Open
                        <ArrowUpRight className="w-3 h-3" />
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <div className="space-y-3.5">
                <div className="space-y-1">
                  <div className="font-mono text-xs font-bold text-blue-700">
                    {selectedNode.case_ref}
                  </div>
                  <div className="text-sm font-semibold text-slate-900">{selectedNode.title}</div>
                  <div className="text-[11px] text-slate-600">
                    {selectedNode.severity} · {selectedNode.workflow_stage.replace(/_/g, ' ')}
                  </div>
                  {selectedNode.verified_loss_zar > 0 && (
                    <div className="font-mono text-xs font-semibold text-red-700">
                      Verified Loss: {formatZar(selectedNode.verified_loss_zar)}
                    </div>
                  )}
                  <button
                    type="button"
                    onClick={() => onSelectInvestigation(selectedNode.investigation_id)}
                    className="mt-2 w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-[#0B192C] hover:bg-[#152D4A] rounded-md cursor-pointer"
                  >
                    Open Investigation Workspace
                    <ArrowUpRight className="w-3.5 h-3.5 text-cyan-400" />
                  </button>
                </div>

                <div className="space-y-1.5 pt-2 border-t border-slate-100">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    Shared Entities Bridging This Case ({selectedNeighbors.length})
                  </div>
                  {(selectedNeighbors as GlobalNetworkEntityNode[]).map((ent) => (
                    <button
                      key={ent.id}
                      type="button"
                      onClick={() => setSelectedNodeId(ent.id)}
                      className="w-full text-left p-2 rounded border border-slate-200 hover:border-cyan-500 bg-slate-50 flex items-center justify-between gap-2 cursor-pointer"
                    >
                      <div className="min-w-0">
                        <div className="text-[10px] font-mono uppercase text-slate-500">
                          {ent.entity_type.replace(/_/g, ' ')}
                        </div>
                        <div className="font-mono text-[11px] font-semibold text-slate-900 truncate">
                          <SensitiveValue
                            value={ent.value}
                            itemKey={`net-cnb-${ent.id}`}
                            entityType={ent.entity_type}
                          />
                        </div>
                      </div>
                      <span className="font-mono text-[10px] font-semibold text-cyan-800 shrink-0">
                        {ent.case_count} cases
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            )}

            <div className="pt-3 border-t border-slate-100 flex items-start gap-2 text-[11px] text-slate-500">
              <ShieldAlert className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
              <span>
                Analytical overlap only — shared phone numbers, wallets, emails, or infrastructure highlight investigative leads and require formal corroboration before attribution.
              </span>
            </div>
          </div>
        </aside>
      </div>
    </div>
  );
}

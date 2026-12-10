import {
  Eye,
  EyeOff,
  Flag,
  FolderOpen,
  GitBranch,
  Info,
  LayoutDashboard,
  Link2,
  Network,
  Scale,
  Settings,
  ShieldCheck,
  Sparkles,
  Terminal,
} from 'lucide-react';
import React, { Suspense, lazy, useCallback, useEffect, useState } from 'react';
import { GlobalHeaderSearch, GlobalSearchNavContext } from './components/GlobalHeaderSearch';
import { InvestigationLibrary } from './components/InvestigationLibrary';
import { DatabaseStatus } from './components/DatabaseStatus';
import { NotificationToastStack } from './components/NotificationToastStack';
import { RecordingBlurHeaderButton, ScreenBlurBoxesOverlay } from './components/RecordingBlurControls';
import { SAFlagStripe, SAShieldBanner, SAShieldLogo } from './components/SAShieldLogo';
import { apiFetch, setApiContext } from './lib/api';
import { PrivacyBlurProvider, usePrivacyBlur } from './lib/privacyContext';
import { ThemeProvider, useThemeSettings } from './lib/themeContext';
import { ToastProvider } from './lib/toastContext';
import { DashboardMetrics, Investigation, InvestigationEntity, InvestigatorUser } from './types/investigation';

const AboutUsView = lazy(() => import('./components/AboutUsView').then((m) => ({ default: m.AboutUsView })));
const AIAssistantPanel = lazy(() => import('./components/AIAssistantPanel').then((m) => ({ default: m.AIAssistantPanel })));
const AuditComplianceView = lazy(() => import('./components/AuditComplianceView').then((m) => ({ default: m.AuditComplianceView })));
const CommandCentre = lazy(() => import('./components/CommandCentre').then((m) => ({ default: m.CommandCentre })));
const CorrelationCentre = lazy(() => import('./components/CorrelationCentre').then((m) => ({ default: m.CorrelationCentre })));
const InvestigationWorkspace = lazy(() => import('./components/InvestigationWorkspace').then((m) => ({ default: m.InvestigationWorkspace })));
const MappingWorkspace = lazy(() => import('./components/MappingWorkspace').then((m) => ({ default: m.MappingWorkspace })));
const OsintConsoleView = lazy(() => import('./components/OsintConsoleView').then((m) => ({ default: m.OsintConsoleView })));
const ReportExportWizard = lazy(() => import('./components/ReportExportWizard').then((m) => ({ default: m.ReportExportWizard })));
import { SettingsView } from './components/SettingsView';
import { ForensicChainStudioView } from './components/ForensicChainStudioView';
const OsintSpiderNetworkView = lazy(() => import('./components/OsintSpiderNetworkView').then((m) => ({ default: m.OsintSpiderNetworkView })));
const TakedownCentre = lazy(() => import('./components/TakedownCentre').then((m) => ({ default: m.TakedownCentre })));

function ModuleLoadingFallback() {
  return (
    <div className="p-8 max-w-5xl mx-auto">
      <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-3 animate-pulse">
        <div className="h-4 w-48 bg-slate-200 rounded" />
        <div className="h-3 w-80 bg-slate-100 rounded" />
        <div className="h-32 w-full bg-slate-100 rounded" />
      </div>
    </div>
  );
}

type NavView =
  | 'library'
  | 'workspace'
  | 'forensic_chain'
  | 'dashboard'
  | 'map'
  | 'spider'
  | 'correlations'
  | 'osint'
  | 'takedowns'
  | 'exports'
  | 'ai'
  | 'audit'
  | 'settings'
  | 'about';

interface ParsedRoute {
  view: NavView;
  caseRef: string | null;
  tab?: string;
  highlight?: string;
  entityId?: string;
}

function parseLocation(): ParsedRoute {
  const pathname = window.location.pathname || '/';
  const params = new URLSearchParams(window.location.search);
  const tab = params.get('tab') || undefined;
  const highlight = params.get('highlight') || undefined;
  const entityId = params.get('entityId') || undefined;

  const invMatch = pathname.match(/^\/investigations\/([^/]+)\/?$/i);
  if (invMatch) {
    return { view: 'workspace', caseRef: decodeURIComponent(invMatch[1]), tab, highlight, entityId };
  }
  if (pathname === '/' || pathname === '/investigations' || pathname === '/investigations/') {
    return { view: 'library', caseRef: null };
  }
  if (pathname.startsWith('/command-centre')) return { view: 'dashboard', caseRef: null };
  if (pathname.startsWith('/forensic-chain')) return { view: 'forensic_chain', caseRef: null };
  if (pathname.startsWith('/map')) return { view: 'map', caseRef: null };
  if (pathname.startsWith('/spider')) return { view: 'spider', caseRef: null };
  if (pathname.startsWith('/correlations')) return { view: 'correlations', caseRef: null };
  if (pathname.startsWith('/osint')) return { view: 'osint', caseRef: null };
  if (pathname.startsWith('/takedowns')) return { view: 'takedowns', caseRef: null };
  if (pathname.startsWith('/exports')) return { view: 'exports', caseRef: null };
  if (pathname.startsWith('/ai')) return { view: 'ai', caseRef: null };
  if (pathname.startsWith('/audit')) return { view: 'audit', caseRef: null };
  if (pathname.startsWith('/settings')) return { view: 'settings', caseRef: null };
  if (pathname.startsWith('/about')) return { view: 'about', caseRef: null };

  return { view: 'library', caseRef: null };
}

function pathForView(
  v: NavView,
  caseRef?: string | null,
  tab?: string,
  searchContext?: GlobalSearchNavContext
): string {
  switch (v) {
    case 'library':
      return '/investigations';
    case 'workspace': {
      const qs = new URLSearchParams();
      if (tab) qs.set('tab', tab);
      if (searchContext?.highlightTerm) qs.set('highlight', searchContext.highlightTerm);
      if (searchContext?.targetEntityId) qs.set('entityId', searchContext.targetEntityId);
      const qStr = qs.toString();
      return `/investigations/${encodeURIComponent(caseRef || '')}${qStr ? `?${qStr}` : ''}`;
    }
    case 'dashboard':
      return '/command-centre';
    case 'forensic_chain':
      return '/forensic-chain';
    case 'map':
      return '/map';
    case 'spider':
      return '/spider';
    case 'correlations':
      return '/correlations';
    case 'osint':
      return '/osint';
    case 'takedowns':
      return '/takedowns';
    case 'exports':
      return '/exports';
    case 'ai':
      return '/ai';
    case 'audit':
      return '/audit';
    case 'settings':
      return '/settings';
    case 'about':
      return '/about';
  }
}

function AppShell() {
  const initialRoute = parseLocation();
  const { profile: userSettings } = useThemeSettings();
  const {
    blurEnabled,
    recordingMode,
    openCardsAsReportInRecording,
    toggleGlobalBlur,
    individuallyRevealedCount,
    blurAll,
    autoRemaskNotice,
    clearAutoRemaskNotice,
    registerAutoRemaskListener,
  } = usePrivacyBlur();

  const [users, setUsers] = useState<InvestigatorUser[]>([]);
  const [activeUserId, setActiveUserId] = useState<string>('usr-lead');
  const [revealSensitive, setRevealSensitive] = useState<boolean>(false);

  const [view, setView] = useState<NavView>(initialRoute.view);
  const [activeCaseIdentifier, setActiveCaseIdentifier] = useState<string | null>(initialRoute.caseRef);
  const [workspaceInitialTab, setWorkspaceInitialTab] = useState<string | undefined>(initialRoute.tab);
  const [workspaceHighlightTerm, setWorkspaceHighlightTerm] = useState<string | undefined>(initialRoute.highlight);
  const [workspaceTargetEntityId, setWorkspaceTargetEntityId] = useState<string | undefined>(initialRoute.entityId);
  const [selectedInvestigationId, setSelectedInvestigationId] = useState<string>('');
  const [takedownPrefill, setTakedownPrefill] = useState<{ investigationId: string; entity: InvestigationEntity } | null>(null);

  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);
  const [campaigns, setCampaigns] = useState<any[]>([]);
  const [overdueTakedowns, setOverdueTakedowns] = useState<any[]>([]);
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [refreshKey, setRefreshKey] = useState<number>(0);

  const activeUser = users.find((u) => u.id === activeUserId) || null;

  const navigate = useCallback(
    (nextView: NavView, nextCaseRef?: string | null, nextTab?: string, searchContext?: GlobalSearchNavContext) => {
      const url = pathForView(nextView, nextCaseRef, nextTab, searchContext);
      if (window.location.pathname + window.location.search !== url) {
        window.history.pushState({}, '', url);
      }
      setView(nextView);
      if (nextView === 'workspace') {
        setActiveCaseIdentifier(nextCaseRef || null);
        setWorkspaceInitialTab(nextTab);
        setWorkspaceHighlightTerm(searchContext?.highlightTerm || undefined);
        setWorkspaceTargetEntityId(searchContext?.targetEntityId || undefined);
      } else {
        setWorkspaceInitialTab(undefined);
        setWorkspaceHighlightTerm(undefined);
        setWorkspaceTargetEntityId(undefined);
      }
    },
    []
  );

  const clearWorkspaceHighlight = useCallback(() => {
    setWorkspaceHighlightTerm(undefined);
    setWorkspaceTargetEntityId(undefined);
    if (view === 'workspace' && activeCaseIdentifier) {
      const url = pathForView('workspace', activeCaseIdentifier, workspaceInitialTab);
      if (window.location.pathname + window.location.search !== url) {
        window.history.replaceState({}, '', url);
      }
    }
  }, [view, activeCaseIdentifier, workspaceInitialTab]);

  // Listen for browser back/forward navigation
  useEffect(() => {
    function handlePopState() {
      const parsed = parseLocation();
      setView(parsed.view);
      setActiveCaseIdentifier(parsed.caseRef);
      setWorkspaceInitialTab(parsed.tab);
      setWorkspaceHighlightTerm(parsed.highlight);
      setWorkspaceTargetEntityId(parsed.entityId);
    }
    window.addEventListener('popstate', handlePopState);
    return () => window.removeEventListener('popstate', handlePopState);
  }, []);

  // Enforce sensitive reveal reset whenever switching to a user without permission
  useEffect(() => {
    const u = users.find((x) => x.id === activeUserId);
    const effectiveReveal = Boolean(u?.can_view_sensitive && revealSensitive);
    if (!u?.can_view_sensitive && revealSensitive) {
      setRevealSensitive(false);
    }
    setApiContext(activeUserId, effectiveReveal);
  }, [activeUserId, revealSensitive, users]);

  // Automatic re-masking on 5-minute inactivity timeout
  useEffect(() => {
    return registerAutoRemaskListener(() => {
      setRevealSensitive(false);
    });
  }, [registerAutoRemaskListener]);

  // Automatically re-mask sensitive data whenever switching investigations or switching RBAC investigator session
  useEffect(() => {
    setRevealSensitive((prev) => {
      if (prev) {
        blurAll('Sensitive fields automatically re-masked upon switching investigation context.');
        return false;
      }
      return prev;
    });
  }, [activeCaseIdentifier, activeUserId, blurAll]);

  const loadCoreData = useCallback(async () => {
    try {
      const [usersRes, dashRes, invRes] = await Promise.all([
        apiFetch<{ users: InvestigatorUser[] }>('/api/users'),
        apiFetch<any>('/api/dashboard'),
        apiFetch<{ investigations: Investigation[] }>('/api/investigations'),
      ]);
      setUsers(usersRes.users);
      setMetrics(dashRes.metrics);
      setCampaigns(dashRes.campaigns || []);
      setOverdueTakedowns(dashRes.overdueTakedowns || []);
      setInvestigations(invRes.investigations || []);

      if (invRes.investigations.length > 0 && !invRes.investigations.some((i) => i.id === selectedInvestigationId)) {
        setSelectedInvestigationId(invRes.investigations[0].id);
      }
    } catch {
      // handled gracefully in child views
    }
  }, [selectedInvestigationId]);

  useEffect(() => {
    setApiContext(activeUserId, revealSensitive);
    loadCoreData();
    setRefreshKey((k) => k + 1);
  }, [activeUserId, revealSensitive]);

  function handleGlobalRefresh() {
    loadCoreData();
    setRefreshKey((k) => k + 1);
  }

  function openWorkspaceByIdOrRef(idOrRef: string, tab?: string, searchContext?: GlobalSearchNavContext) {
    const matched = investigations.find(
      (i) => i.id === idOrRef || i.case_ref.toUpperCase() === idOrRef.toUpperCase()
    );
    const canonicalRef = matched?.case_ref || idOrRef;
    if (matched) {
      setSelectedInvestigationId(matched.id);
    }
    navigate('workspace', canonicalRef, tab, searchContext);
  }

  function handleSelectInvestigation(id: string, targetTab: 'detail' | 'map' | 'export' = 'detail') {
    const matched = investigations.find((i) => i.id === id || i.case_ref === id);
    if (matched) setSelectedInvestigationId(matched.id);
    const ref = matched?.case_ref || id;
    if (targetTab === 'map') {
      navigate('workspace', ref, 'mapping');
    } else if (targetTab === 'export') {
      navigate('workspace', ref, 'reports');
    } else {
      navigate('workspace', ref, 'overview');
    }
  }

  function handleOpenTakedownFromEntity(entity: InvestigationEntity) {
    setTakedownPrefill({ investigationId: entity.investigation_id, entity });
    navigate('takedowns');
  }

  const activeCase =
    investigations.find(
      (i) =>
        (activeCaseIdentifier &&
          (i.case_ref.toUpperCase() === activeCaseIdentifier.toUpperCase() || i.id === activeCaseIdentifier)) ||
        i.id === selectedInvestigationId
    ) ||
    investigations[0] ||
    null;

  const navItems: { id: NavView; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
    { id: 'library', label: 'Investigations', icon: FolderOpen },
    { id: 'forensic_chain', label: 'Chain & Obtainability', icon: ShieldCheck },
    { id: 'spider', label: 'Investigations Spider Network', icon: Network },
    { id: 'dashboard', label: 'Command Centre', icon: LayoutDashboard },
    { id: 'map', label: 'Visual Mapping Engine', icon: GitBranch },
    { id: 'correlations', label: 'Correlation Centre', icon: Link2 },
    { id: 'osint', label: 'OSINT Console', icon: Terminal },
    { id: 'takedowns', label: 'Takedown Centre', icon: Flag },
    { id: 'exports', label: 'SAPS & Export Studio', icon: Scale },
    { id: 'ai', label: 'AI Drafting Studio', icon: Sparkles },
    { id: 'audit', label: 'Security & Audit', icon: ShieldCheck },
    { id: 'settings', label: 'Settings', icon: Settings },
    { id: 'about', label: 'About SA Shield NPO', icon: Info },
  ];

  const viewTitles: Record<NavView, string> = {
    library: 'Investigation Library',
    workspace: activeCaseIdentifier ? `Workspace / ${activeCaseIdentifier}` : 'Investigation Workspace',
    forensic_chain: 'Victim-Side Chain Recorder, Obtainability Boundary Mapper, Provider KB & Parser Harness',
    dashboard: 'Command Centre',
    map: activeCase ? `Visual Mapping Engine / ${activeCase.case_ref}` : 'Visual Mapping Engine',
    spider: 'OSINT Analyst Spider Network & Dossier Workspace',
    correlations: 'Cross-Case Correlation Centre',
    osint: 'OSINT Console (Parrot Sec OS Desktop Tools)',
    takedowns: 'Takedown & Abuse Reporting Centre',
    exports: 'SAPS Referral & Export Studio',
    ai: 'AI-Assisted Drafting Studio',
    audit: 'Security, POPIA & Audit Ledger',
    settings: 'Settings, Profile & Built-in Database',
    about: 'About Us — SA Shield NPO',
  };

  const savedProfileFullName = [userSettings.first_name, userSettings.surname].filter(Boolean).join(' ').trim();

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      {/* Left Institutional Sidebar (Customisable via Settings) */}
      <aside
        style={{ backgroundColor: userSettings.sidebar_bg || '#0B192C' }}
        className="w-60 text-slate-200 border-r border-slate-800 flex flex-col shrink-0 sticky top-0 h-screen"
      >
        {/* Official SA Shield Emblem & Wordmark */}
        <button
          type="button"
          onClick={() => navigate('library')}
          className="px-4 py-3 border-b border-slate-800 flex flex-col gap-2 text-left hover:bg-slate-900/50 transition-colors cursor-pointer"
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <SAShieldLogo className="w-10 h-10" />
            <div className="min-w-0">
              <div className="font-bold text-sm tracking-tight text-white whitespace-nowrap leading-tight">
                SA SHIELD
              </div>
              <div
                style={{ color: userSettings.accent_color || '#22D3EE' }}
                className="text-[10px] font-mono tracking-wider uppercase truncate"
              >
                {savedProfileFullName || 'Investigator NPO'}
              </div>
            </div>
          </div>
          <SAFlagStripe className="h-[3px] w-full" />
        </button>

        {/* Quick Workspace Switcher */}
        <div className="px-3.5 py-3 border-b border-slate-800 bg-slate-950/40">
          <label className="block text-[10px] font-semibold text-slate-400 uppercase tracking-wider mb-1">
            Quick Open Case
          </label>
          <select
            value={activeCase?.id || ''}
            onChange={(e) => {
              const chosen = investigations.find((i) => i.id === e.target.value);
              if (chosen) {
                setSelectedInvestigationId(chosen.id);
                if (view === 'workspace' || view === 'library') {
                  navigate('workspace', chosen.case_ref, 'overview');
                }
              }
            }}
            className="w-full px-2 py-1.5 text-[11px] font-mono border border-slate-700 rounded bg-slate-900 text-slate-100"
          >
            {investigations.length === 0 && <option value="">No investigations</option>}
            {investigations.map((inv) => (
              <option key={inv.id} value={inv.id}>
                {inv.case_ref} — {inv.title.slice(0, 20)}
              </option>
            ))}
          </select>
        </div>

        {/* Primary Navigation */}
        <nav className="flex-1 px-2.5 py-3 space-y-0.5 overflow-y-auto">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive =
              view === item.id || (item.id === 'library' && view === 'workspace');
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => navigate(item.id)}
                className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  isActive
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                    : 'text-slate-300 hover:bg-slate-800/70 hover:text-white border border-transparent'
                }`}
              >
                <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-cyan-400' : 'text-slate-400'}`} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        {/* Investigator Session, Clearance & POPIA Sensitive View Control */}
        <div className="p-3.5 border-t border-slate-800 bg-slate-950/60 space-y-2.5 text-xs">
          <div>
            <label className="block text-[10px] font-semibold text-slate-400 uppercase tracking-wider mb-1">
              Active Investigator (RBAC)
            </label>
            <select
              value={activeUserId}
              onChange={(e) => setActiveUserId(e.target.value)}
              className="w-full px-2 py-1.5 text-xs border border-slate-700 rounded bg-slate-900 text-slate-100"
            >
              {users.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.full_name} ({u.role.replace(/_/g, ' ')})
                </option>
              ))}
            </select>
            {activeUser && (
              <div className="text-[10px] font-mono text-slate-400 mt-1">
                {activeUser.badge_number} · {activeUser.clearance_level}
              </div>
            )}
          </div>

          <button
            type="button"
            disabled={!activeUser?.can_view_sensitive}
            onClick={() => setRevealSensitive((v) => !v)}
            title={
              activeUser?.can_view_sensitive
                ? 'Toggle authorised viewing of POPIA sensitive fields (audited)'
                : 'Your role lacks sensitive data viewing permission'
            }
            className={`w-full inline-flex items-center justify-center gap-1.5 px-2.5 py-1.5 rounded border text-[11px] font-medium transition-colors whitespace-nowrap ${
              !activeUser?.can_view_sensitive
                ? 'bg-slate-900 text-slate-500 border-slate-800 cursor-not-allowed'
                : revealSensitive
                ? 'bg-amber-500/20 text-amber-200 border-amber-400/50 hover:bg-amber-500/30 cursor-pointer'
                : 'bg-slate-900 text-slate-200 border-slate-700 hover:bg-slate-800 cursor-pointer'
            }`}
          >
            {revealSensitive ? <Eye className="w-3.5 h-3.5" /> : <EyeOff className="w-3.5 h-3.5" />}
            {!activeUser?.can_view_sensitive
              ? 'Sensitive Data Masked'
              : revealSensitive
              ? 'Sensitive View Active (Audited)'
              : 'Mask Sensitive Data (POPIA)'}
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Clean Branded Institutional Top Header */}
        <header className="bg-white border-b border-slate-200 sticky top-0 z-30 shrink-0">
          <SAFlagStripe className="h-[3px] w-full rounded-none" />
          <div className="h-14 px-5 flex items-center justify-between gap-4">
            <div className="flex items-center gap-3 min-w-0">
              <button
                type="button"
                onClick={() => navigate('about')}
                title="About SA Shield NPO"
                className="inline-flex items-center gap-2 shrink-0 hover:opacity-90 transition-opacity cursor-pointer"
              >
                <SAShieldLogo className="w-8 h-8" />
                <div className="hidden sm:block text-left leading-tight">
                  <div className="text-xs font-bold tracking-tight text-slate-900">
                    SA SHIELD <span className="font-mono text-[10px] font-semibold text-emerald-700">NPO</span>
                  </div>
                  <div className="text-[9px] font-mono uppercase tracking-wider text-slate-500">
                    Stand Together Against Cybercrime
                  </div>
                </div>
              </button>
              <span className="text-slate-300 hidden sm:inline">|</span>
              <div className="text-xs font-medium text-slate-600 truncate hidden xl:block">
                <span className="text-slate-900 font-semibold">{viewTitles[view]}</span>
              </div>
            </div>

            {/* Global Cross-Case Search Bar (Case References, Titles, and Entities) */}
            <GlobalHeaderSearch
              onOpenCase={(caseRef, tab, searchContext) => openWorkspaceByIdOrRef(caseRef, tab, searchContext)}
            />

          <div className="flex items-center gap-2 shrink-0">
            {/* Video Recording & Selective Blur Studio */}
            <RecordingBlurHeaderButton />
            {/* Global Sensitive Information Blur / Reveal Toggle (IP, Mobile, Telephone, Email, Financial) */}
            <button
              type="button"
              onClick={toggleGlobalBlur}
              title="Blur or reveal sensitive information (IP addresses, mobile/telephone numbers, emails, WhatsApp, financial identifiers)"
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                blurEnabled
                  ? 'bg-cyan-50 text-cyan-950 border-cyan-300 hover:bg-cyan-100'
                  : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-50'
              }`}
            >
              {blurEnabled ? <Eye className="w-3.5 h-3.5 text-cyan-700" /> : <EyeOff className="w-3.5 h-3.5 text-slate-500" />}
              {blurEnabled ? 'Sensitive Info Blurred — Reveal All' : 'Blur Sensitive Info'}
            </button>
            {blurEnabled && individuallyRevealedCount > 0 && (
              <button
                type="button"
                onClick={() => blurAll()}
                className="px-2.5 py-1.5 text-[11px] font-medium text-cyan-900 bg-white border border-cyan-200 hover:bg-cyan-50 rounded-md whitespace-nowrap shrink-0 cursor-pointer"
              >
                Re-blur ({individuallyRevealedCount})
              </button>
            )}
            {view !== 'library' && (
              <button
                type="button"
                onClick={() => navigate('library')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 border border-slate-300 bg-white hover:bg-slate-50 rounded-md whitespace-nowrap shrink-0 cursor-pointer"
              >
                <FolderOpen className="w-3.5 h-3.5 text-cyan-700" />
                Investigation Library
              </button>
            )}
            {view !== 'workspace' && view !== 'map' && activeCase && (
              <button
                type="button"
                onClick={() => navigate('workspace', activeCase.case_ref, 'mapping')}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-[#0B192C] hover:bg-[#13294B] rounded-md whitespace-nowrap shrink-0 cursor-pointer"
              >
                <GitBranch className="w-3.5 h-3.5 text-cyan-400" />
                Open Investigation Map
              </button>
            )}
            {view === 'map' && (
              <button
                type="button"
                onClick={() => navigate('exports')}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-[#0B192C] hover:bg-[#13294B] rounded-md whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Scale className="w-3.5 h-3.5 text-cyan-400" />
                Export Referral Package
              </button>
            )}
          </div>
          </div>
        </header>

        {/* Automatic Re-masking Security Notice */}
        {autoRemaskNotice && (
          <div className="bg-amber-50 border-b border-amber-200 px-6 py-2 text-xs text-amber-950 flex items-center justify-between gap-4">
            <span>{autoRemaskNotice}</span>
            <button
              type="button"
              onClick={clearAutoRemaskNotice}
              className="text-amber-800 hover:text-amber-950 underline cursor-pointer shrink-0"
            >
              Dismiss
            </button>
          </div>
        )}

        {/* Active Module Viewport */}
        <main className="flex-1 min-w-0">
          <Suspense fallback={<ModuleLoadingFallback />}>
            {view === 'library' && (
              <InvestigationLibrary
                users={users}
                activeUser={activeUser}
                refreshKey={refreshKey}
                onOpenInvestigation={(inv, tab) => {
                  setSelectedInvestigationId(inv.id);
                  const resolvedTab = tab || (recordingMode && openCardsAsReportInRecording ? 'live_report' : 'overview');
                  navigate('workspace', inv.case_ref, resolvedTab);
                }}
                onGlobalRefresh={handleGlobalRefresh}
              />
            )}

            {view === 'workspace' && activeCaseIdentifier && (
              <InvestigationWorkspace
                caseIdentifier={activeCaseIdentifier}
                initialTab={workspaceInitialTab}
                highlightTerm={workspaceHighlightTerm}
                targetEntityId={workspaceTargetEntityId}
                onClearHighlight={clearWorkspaceHighlight}
                users={users}
                activeUser={activeUser}
                refreshKey={refreshKey}
                onBackToLibrary={() => navigate('library')}
                onOpenRelatedInvestigation={(refOrId) => openWorkspaceByIdOrRef(refOrId, 'overview')}
                onOpenTakedownPrefill={handleOpenTakedownFromEntity}
                onGlobalRefresh={handleGlobalRefresh}
              />
            )}

            {view === 'dashboard' && (
              <CommandCentre
                metrics={metrics}
                campaigns={campaigns}
                overdueTakedowns={overdueTakedowns}
                investigations={investigations}
                activeUser={activeUser}
                onSelectInvestigation={handleSelectInvestigation}
                onRefresh={handleGlobalRefresh}
                onNavigate={(v) => navigate(v as NavView)}
              />
            )}

            {view === 'map' &&
              (activeCase ? (
                <MappingWorkspace
                  investigationId={activeCase.id}
                  refreshKey={refreshKey}
                  onCreateTakedownFromEntity={handleOpenTakedownFromEntity}
                  onSelectRelatedCase={(id) => openWorkspaceByIdOrRef(id, 'overview')}
                  onGlobalRefresh={handleGlobalRefresh}
                />
              ) : (
                <div className="p-10 max-w-lg mx-auto text-center space-y-3">
                  <h2 className="text-sm font-semibold text-slate-900">No Investigation Selected for Mapping</h2>
                  <p className="text-xs text-slate-600">
                    Create your first investigation from the Investigation Library to build its interactive relationship graph, investigation tree, and financial transaction flow map.
                  </p>
                  <button
                    type="button"
                    onClick={() => navigate('library')}
                    className="px-4 py-2 text-xs font-medium bg-[#0B192C] text-white rounded-md cursor-pointer"
                  >
                    Open Investigation Library
                  </button>
                </div>
              ))}

            {view === 'forensic_chain' && (
              <ForensicChainStudioView
                investigations={investigations}
                activeInvestigationId={activeCase?.id || null}
                onSelectInvestigation={(id) => {
                  const inv = investigations.find((i) => i.id === id);
                  if (inv) setSelectedInvestigationId(inv.id);
                }}
                onGlobalRefresh={handleGlobalRefresh}
              />
            )}

            {view === 'spider' && (
              <OsintSpiderNetworkView
                investigations={investigations}
                activeInvestigationId={activeCase?.id || null}
                onSelectInvestigation={(id) => {
                  const inv = investigations.find((i) => i.id === id);
                  if (inv) setSelectedInvestigationId(inv.id);
                }}
                onGlobalRefresh={handleGlobalRefresh}
              />
            )}

            {view === 'correlations' && (
              <CorrelationCentre
                refreshKey={refreshKey}
                onSelectInvestigation={(id) => openWorkspaceByIdOrRef(id, 'overview')}
                onGlobalRefresh={handleGlobalRefresh}
              />
            )}

            {view === 'osint' && (
              <OsintConsoleView
                investigations={investigations}
                initialInvestigationId={activeCase?.id || null}
                onGlobalRefresh={handleGlobalRefresh}
              />
            )}

            {view === 'takedowns' && (
              <TakedownCentre
                investigations={investigations}
                prefillEntity={takedownPrefill}
                onClearPrefill={() => setTakedownPrefill(null)}
                refreshKey={refreshKey}
                onGlobalRefresh={handleGlobalRefresh}
              />
            )}

            {view === 'exports' && (
              <ReportExportWizard
                investigations={investigations}
                initialInvestigationId={activeCase?.id || null}
                activeUser={activeUser}
                refreshKey={refreshKey}
                onGlobalRefresh={handleGlobalRefresh}
              />
            )}

            {view === 'ai' && (
              <AIAssistantPanel
                investigations={investigations}
                initialInvestigationId={activeCase?.id || null}
              />
            )}

            {view === 'audit' && <AuditComplianceView users={users} refreshKey={refreshKey} />}

            {view === 'settings' && <SettingsView />}

            {view === 'about' && (
              <AboutUsView onNavigate={(target) => navigate(target)} />
            )}
          </Suspense>
        </main>

        {/* Professional Branded Institutional Footer (SA Shield NPO) */}
        {view !== 'map' && (
          <footer className="bg-white border-t border-slate-200 mt-auto shrink-0">
            <div className="max-w-7xl mx-auto px-6 py-4 space-y-3">
              <div className="flex flex-col lg:flex-row items-center justify-between gap-4">
                <div className="flex items-center gap-3">
                  <SAShieldLogo className="w-10 h-10" />
                  <div>
                    <div className="text-xs font-bold text-slate-900 tracking-tight">
                      SA Shield NPO <span className="font-normal text-slate-500">— Stand Together Against Cybercrime</span>
                    </div>
                    <div className="text-[11px] text-slate-500">
                      Non-Profit Digital Investigations, Community Scam Prevention &amp; POPIA-Compliant Evidence Platform
                    </div>
                  </div>
                </div>

                {/* Compact Official Community Banner Strip */}
                <button
                  type="button"
                  onClick={() => navigate('about')}
                  title="Learn more about SA Shield NPO"
                  className="w-full sm:w-80 lg:w-96 shrink-0 hover:opacity-95 transition-opacity cursor-pointer"
                >
                  <SAShieldBanner aspectClass="aspect-[16/5]" className="rounded-md" />
                </button>
              </div>

              <div className="pt-2.5 border-t border-slate-100 flex flex-wrap items-center justify-between gap-3 text-[11px] text-slate-500">
                <div className="flex flex-wrap items-center gap-3">
                  <button
                    type="button"
                    onClick={() => navigate('about')}
                    className="font-medium text-slate-700 hover:text-cyan-700 cursor-pointer"
                  >
                    About SA Shield NPO
                  </button>
                  <span className="text-slate-300">·</span>
                  <button
                    type="button"
                    onClick={() => navigate('library')}
                    className="hover:text-slate-900 cursor-pointer"
                  >
                    Investigations
                  </button>
                  <span className="text-slate-300">·</span>
                  <button
                    type="button"
                    onClick={() => navigate('osint')}
                    className="hover:text-slate-900 cursor-pointer"
                  >
                    OSINT Console
                  </button>
                  <span className="text-slate-300">·</span>
                  <button
                    type="button"
                    onClick={() => navigate('audit')}
                    className="hover:text-slate-900 cursor-pointer"
                  >
                    POPIA &amp; Audit Ledger
                  </button>
                  <span className="text-slate-300">·</span>
                  <button
                    type="button"
                    onClick={() => navigate('settings')}
                    className="hover:text-slate-900 cursor-pointer"
                  >
                    Settings
                  </button>
                </div>

                <div className="font-mono text-[10px] text-slate-400">
                  © {new Date().getFullYear()} SA Shield NPO · Built-in SQLite Forensic Storage · SHA-256 Chain of Custody
                </div>
              </div>
            </div>
            <SAFlagStripe className="h-[3px] w-full rounded-none" />
          </footer>
        )}
      </div>
      <ScreenBlurBoxesOverlay />
      <DatabaseStatus />
      <NotificationToastStack />
    </div>
  );
}

export default function App() {
  return (
    <ThemeProvider>
      <PrivacyBlurProvider>
        <ToastProvider>
          <AppShell />
        </ToastProvider>
      </PrivacyBlurProvider>
    </ThemeProvider>
  );
}

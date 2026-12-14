import { AlertTriangle, ArrowUpRight, CalendarClock, Download, FolderPlus, GitBranch, Columns3, List, Search, ShieldAlert } from 'lucide-react';
import React, { useState } from 'react';
import { apiDownload, apiFetch } from '../lib/api';
import { DashboardMetrics, Investigation, InvestigatorUser } from '../types/investigation';
import { CommandCentreKanbanBoard } from './CommandCentreKanbanBoard';
import { CommandCentreThreatTimeline30d } from './CommandCentreThreatTimeline30d';
import { CommandCentreGeoHeatmap } from './CommandCentreGeoHeatmap';
import { GlobalThreatFeed } from './GlobalThreatFeed';

interface Props {
  metrics: DashboardMetrics | null;
  campaigns: any[];
  overdueTakedowns: any[];
  investigations: Investigation[];
  activeUser: InvestigatorUser | null;
  onSelectInvestigation: (id: string, tab?: 'detail' | 'map' | 'export') => void;
  onRefresh: () => void;
  onNavigate: (view: string) => void;
}

function formatZar(val: number) {
  return `ZAR ${Number(val || 0).toLocaleString('en-ZA', { minimumFractionDigits: 0, maximumFractionDigits: 0 })}`;
}

export function CommandCentre({
  metrics,
  campaigns,
  overdueTakedowns,
  investigations,
  activeUser,
  onSelectInvestigation,
  onRefresh,
  onNavigate,
}: Props) {
  const [viewMode, setViewMode] = useState<'kanban' | 'timeline30d' | 'register'>('kanban');
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');
  const [showCreate, setShowCreate] = useState(false);
  const [creating, setCreating] = useState(false);
  const [exportingExecCaseId, setExportingExecCaseId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState({
    title: '',
    suspected_offence: 'Suspected Cyber Fraud (Cybercrimes Act 19 of 2020)',
    summary: '',
    incident_description: '',
    victim_name: '',
    victim_contact: '',
    victim_statement: '',
    saps_cas_number: '',
    reported_loss_zar: '',
    verified_loss_zar: '',
    access_level: 'STANDARD',
    confidentiality: 'CONFIDENTIAL',
  });

  const filtered = investigations.filter((inv) => {
    const matchesStatus = statusFilter === 'ALL' || inv.status === statusFilter;
    const q = search.trim().toLowerCase();
    const matchesQ =
      !q ||
      inv.case_ref.toLowerCase().includes(q) ||
      inv.title.toLowerCase().includes(q) ||
      (inv.saps_cas_number || '').toLowerCase().includes(q);
    return matchesStatus && matchesQ;
  });

  async function handleOneClickExecExport(inv: Investigation) {
    setExportingExecCaseId(inv.id);
    setError(null);
    try {
      const res = await apiFetch<{
        ok: boolean;
        export_ref: string;
        downloadUrl: string;
        filename: string;
      }>('/api/exports/executive-case-summary-pdf', {
        method: 'POST',
        body: JSON.stringify({
          investigation_id: inv.id,
          custom_investigator_notes: `Executive Command Centre Briefing Note for ${inv.case_ref} (${inv.title}): Verified loss ${formatZar(inv.verified_loss_zar)}. High-resolution 300 DPI entity relationship graph attached on Page 2.`,
          graph_layout_mode: 'CLUSTER_SWIMLANES',
          graph_dpi: 300,
        }),
      });
      await onRefresh();
      await apiDownload(res.downloadUrl, res.filename);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setExportingExecCaseId(null);
    }
  }

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!form.title.trim()) return;
    setCreating(true);
    setError(null);
    try {
      const created = await apiFetch<{ id: string; case_ref: string }>('/api/investigations', {
        method: 'POST',
        body: JSON.stringify({
          ...form,
          reported_loss_zar: Number(form.reported_loss_zar) || 0,
          verified_loss_zar: Number(form.verified_loss_zar) || 0,
        }),
      });
      setShowCreate(false);
      setForm({
        title: '',
        suspected_offence: 'Suspected Cyber Fraud (Cybercrimes Act 19 of 2020)',
        summary: '',
        incident_description: '',
        victim_name: '',
        victim_contact: '',
        victim_statement: '',
        saps_cas_number: '',
        reported_loss_zar: '',
        verified_loss_zar: '',
        access_level: 'STANDARD',
        confidentiality: 'CONFIDENTIAL',
      });
      await onRefresh();
      onSelectInvestigation(created.id, 'detail');
    } catch (err: any) {
      setError(err.message);
    } finally {
      setCreating(false);
    }
  }

  const statItems = metrics
    ? [
        { label: 'Active Scam Campaigns', value: String(metrics.active_scam_campaigns), note: 'Linked to authorised cases' },
        { label: 'Linked Investigations', value: String(metrics.linked_investigations), note: 'Assigned to campaigns' },
        { label: 'Unique Malicious Indicators', value: String(metrics.unique_malicious_indicators), note: 'Deduplicated across cases' },
        { label: 'Pending Takedown Requests', value: String(metrics.pending_takedown_requests), note: 'Draft / review / approved' },
        { label: 'Submitted Abuse Complaints', value: String(metrics.submitted_abuse_complaints), note: 'Dispatched to providers' },
        { label: 'Confirmed Disruptions', value: String(metrics.confirmed_infrastructure_disruptions), note: 'Verified by provider evidence', emphasis: 'text-emerald-700' },
        { label: 'Outstanding Provider Responses', value: String(metrics.outstanding_provider_responses), note: 'Awaiting substantive outcome', emphasis: metrics.outstanding_provider_responses > 0 ? 'text-amber-700' : undefined },
        { label: 'Law Enforcement Referrals', value: String(metrics.law_enforcement_referrals), note: 'SAPS / Hawks dossiers' },
        { label: 'Approved Evidence Packages', value: String(metrics.approved_evidence_packages), note: 'Four-eyes reviewed exports' },
        { label: 'Reported Financial Losses', value: formatZar(metrics.reported_financial_losses_zar), note: 'Unverified + verified claims' },
        { label: 'Verified Financial Losses', value: formatZar(metrics.verified_financial_losses_zar), note: 'Substantiated by PoP records', emphasis: 'text-red-700' },
        { label: 'Confirmed Recovered Funds', value: formatZar(metrics.recovered_funds_zar), note: 'Bank-confirmed recalls', emphasis: 'text-emerald-700' },
      ]
    : [];

  return (
    <div className="p-6 max-w-[1440px] mx-auto space-y-6">
      {/* Header Row */}
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-slate-200 pb-5">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 tracking-tight">Operational Command Centre</h1>
          <p className="text-sm text-slate-600 mt-1">
            Database-derived operational statistics, 30-day chronological threat campaign &amp; malware wave timeline, and investigation pipeline scoped to your clearance ({activeUser?.clearance_level ?? 'STANDARD'}).
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="inline-flex items-center p-1 bg-slate-100 border border-slate-200 rounded-lg text-xs">
            <button
              type="button"
              onClick={() => setViewMode('kanban')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap cursor-pointer ${
                viewMode === 'kanban'
                  ? 'bg-[#0B192C] text-white shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Columns3 className="w-3.5 h-3.5" />
              Stage Kanban Board
            </button>
            <button
              type="button"
              onClick={() => setViewMode('timeline30d')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap cursor-pointer ${
                viewMode === 'timeline30d'
                  ? 'bg-[#0B192C] text-white shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <CalendarClock className="w-3.5 h-3.5" />
              30-Day Threat Timeline
            </button>
            <button
              type="button"
              onClick={() => setViewMode('register')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap cursor-pointer ${
                viewMode === 'register'
                  ? 'bg-[#0B192C] text-white shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <List className="w-3.5 h-3.5" />
              Case Register
            </button>
          </div>
          <button
            onClick={() => setShowCreate(true)}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <FolderPlus className="w-4 h-4" />
            New Investigation
          </button>
        </div>
      </div>

      {/* Overdue Takedown Alert Banner (only shown if real overdue items exist in DB) */}
      {overdueTakedowns.length > 0 && (
        <div className="bg-amber-50 border border-amber-200 rounded-lg p-4 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-amber-700 shrink-0 mt-0.5" />
            <div>
              <p className="text-sm font-semibold text-amber-950">
                {overdueTakedowns.length} Overdue Provider Follow-Up{overdueTakedowns.length > 1 ? 's' : ''}
              </p>
              <p className="text-xs text-amber-900 mt-0.5">
                {overdueTakedowns
                  .map((t) => `${t.request_ref} (${t.provider_name} — ${t.reported_indicator}, due ${String(t.follow_up_deadline).slice(0, 10)})`)
                  .join(' · ')}
              </p>
            </div>
          </div>
          <button
            onClick={() => onNavigate('takedowns')}
            className="px-3 py-1.5 text-xs font-medium text-amber-950 bg-white border border-amber-300 hover:bg-amber-100 rounded-md whitespace-nowrap shrink-0 cursor-pointer"
          >
            Review in Takedown Centre
          </button>
        </div>
      )}

      {/* 12-Metric Database-Derived Operational Grid (flat hairline dividers, tabular-nums) */}
      <section aria-label="Operational Statistics">
        <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-4 gap-px bg-slate-200 border border-slate-200 rounded-lg overflow-hidden">
          {statItems.map((item) => (
            <div key={item.label} className="bg-white p-4">
              <p className="text-xs font-medium text-slate-500">{item.label}</p>
              <p className={`text-xl font-semibold font-mono tabular-nums mt-1.5 ${item.emphasis || 'text-slate-900'}`}>
                {item.value}
              </p>
              <p className="text-xs text-slate-500 mt-1">{item.note}</p>
            </div>
          ))}
        </div>
      </section>

      {/* 30-Day Chronological Threat Timeline — Fraud Campaigns & Malware Distribution Waves */}
      <CommandCentreThreatTimeline30d onSelectInvestigation={onSelectInvestigation} />

      {/* Real-Time South African Banking & Cyber Threat Feeds */}
      <GlobalThreatFeed
        investigations={investigations}
        onSelectInvestigation={onSelectInvestigation}
        onRefresh={onRefresh}
      />

      {/* Regional Cybercrime & Scam Call Hotspot Heatmap */}
      <CommandCentreGeoHeatmap onSelectInvestigation={onSelectInvestigation} />

      {/* Primary Investigation Progress Kanban Board */}
      {viewMode === 'kanban' && (
        <CommandCentreKanbanBoard
          investigations={investigations}
          onSelectInvestigation={onSelectInvestigation}
          onRefresh={onRefresh}
          onCreateNew={() => setShowCreate(true)}
        />
      )}

      {/* Main Split: Investigation Register + Active Campaigns */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Investigation Register (full width in register mode, or paired with campaigns below Kanban) */}
        <section className="xl:col-span-8 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900">Authorised Investigations Register</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Showing {filtered.length} of {investigations.length} accessible case{investigations.length !== 1 ? 's' : ''}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="w-4 h-4 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search ref, title, CAS..."
                  className="pl-8 pr-3 py-1.5 text-xs border border-slate-300 rounded-md bg-white text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600 w-52"
                />
              </div>
              <div className="flex items-center gap-1 p-0.5 bg-slate-100 rounded-md">
                {['ALL', 'OPEN', 'ACTIVE_ANALYSIS', 'REFERRED'].map((st) => (
                  <button
                    key={st}
                    onClick={() => setStatusFilter(st)}
                    className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap cursor-pointer ${
                      statusFilter === st ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {st === 'ALL' ? 'All' : st === 'ACTIVE_ANALYSIS' ? 'Analysis' : st.charAt(0) + st.slice(1).toLowerCase()}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                  <th className="py-2.5 px-4">Case Reference</th>
                  <th className="py-2.5 px-4">Investigation &amp; Status</th>
                  <th className="py-2.5 px-4 text-right">Verified Loss</th>
                  <th className="py-2.5 px-4 text-right">Graph / Ev.</th>
                  <th className="py-2.5 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-sm">
                {filtered.map((inv) => (
                  <tr key={inv.id} className="hover:bg-slate-50 transition-colors">
                    <td className="py-3 px-4 align-top whitespace-nowrap">
                      <button
                        onClick={() => onSelectInvestigation(inv.id, 'detail')}
                        className="font-mono text-xs font-semibold text-blue-700 hover:underline cursor-pointer"
                      >
                        {inv.case_ref}
                      </button>
                      <div className="text-xs text-slate-500 mt-0.5 font-mono">
                        {inv.saps_cas_number || 'No CAS logged'}
                      </div>
                    </td>
                    <td className="py-3 px-4 align-top">
                      <button
                        onClick={() => onSelectInvestigation(inv.id, 'detail')}
                        className="font-medium text-slate-900 hover:text-blue-700 text-left cursor-pointer"
                      >
                        {inv.title}
                      </button>
                      <div className="flex flex-wrap items-center gap-1.5 text-xs text-slate-500 mt-1">
                        <span className={inv.access_level === 'RESTRICTED' ? 'text-red-700 font-semibold' : 'text-slate-600'}>
                          {inv.confidentiality}
                        </span>
                        <span aria-hidden="true">·</span>
                        <span>{inv.status.replace('_', ' ')}</span>
                        {inv.campaign_names && inv.campaign_names.length > 0 && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="text-slate-700">{inv.campaign_names[0]}</span>
                          </>
                        )}
                      </div>
                    </td>
                    <td className="py-3 px-4 align-top text-right whitespace-nowrap font-mono tabular-nums text-xs">
                      <div className="font-semibold text-slate-900">{formatZar(inv.verified_loss_zar)}</div>
                      {inv.recovered_funds_zar > 0 && (
                        <div className="text-emerald-700">Rec: {formatZar(inv.recovered_funds_zar)}</div>
                      )}
                    </td>
                    <td className="py-3 px-4 align-top text-right whitespace-nowrap font-mono tabular-nums text-xs text-slate-600">
                      {inv.entity_count ?? 0} nodes / {inv.evidence_count ?? 0} ev.
                    </td>
                    <td className="py-3 px-4 align-top text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          onClick={() => handleOneClickExecExport(inv)}
                          disabled={exportingExecCaseId === inv.id}
                          title="One-Click Executive Case Summary PDF (with Custom Notes & 300 DPI Entity Relationship Graph)"
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-100 rounded-md cursor-pointer disabled:opacity-50"
                        >
                          <Download className="w-3.5 h-3.5" />
                          {exportingExecCaseId === inv.id ? 'Exporting...' : 'Exec PDF'}
                        </button>
                        <button
                          onClick={() => onSelectInvestigation(inv.id, 'map')}
                          title="Open Visual Investigation Map"
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-100 rounded-md cursor-pointer"
                        >
                          <GitBranch className="w-3.5 h-3.5" />
                          Map
                        </button>
                        <button
                          onClick={() => onSelectInvestigation(inv.id, 'detail')}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-md cursor-pointer"
                        >
                          Open
                          <ArrowUpRight className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
                {filtered.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-10 text-center text-sm text-slate-500">
                      No authorised investigations match the current filter.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>

        {/* Active Scam Campaigns + Governance Notice */}
        <section className="xl:col-span-4 space-y-5">
          <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900">Tracked Scam Campaigns</h2>
              <button
                onClick={() => onNavigate('correlations')}
                className="text-xs font-medium text-blue-700 hover:underline cursor-pointer"
              >
                Correlation Centre
              </button>
            </div>
            <div className="divide-y divide-slate-100">
              {campaigns.map((c) => (
                <div key={c.id} className="p-4">
                  <div className="flex items-center justify-between gap-2 text-xs text-slate-500 font-mono">
                    <span>{c.campaign_code}</span>
                    <span className="font-sans font-medium text-slate-700">{c.case_count} linked case{c.case_count === 1 ? '' : 's'}</span>
                  </div>
                  <p className="text-sm font-semibold text-slate-900 mt-1">{c.name}</p>
                  <p className="text-xs text-slate-600 mt-1">{c.impersonated_brand} · {c.primary_tactic}</p>
                </div>
              ))}
            </div>
          </div>

          <div className="bg-white border border-slate-200 rounded-lg p-5">
            <div className="flex items-start gap-3">
              <ShieldAlert className="w-5 h-5 text-[#0F2942] shrink-0 mt-0.5" />
              <div className="space-y-1.5">
                <h3 className="text-sm font-semibold text-slate-900">Evidentiary &amp; POPIA Discipline</h3>
                <p className="text-xs text-slate-600 leading-relaxed">
                  Shared infrastructure, telephone numbers, or financial accounts indicate analytical overlap and are never presented as conclusive proof of common ownership or criminal involvement.
                </p>
                <p className="text-xs text-slate-600 leading-relaxed">
                  Restricted investigations are strictly isolated from standard-clearance analysts across graphs, correlations, and exports. Four-eyes reviewer sign-off is enforced before external disclosure.
                </p>
              </div>
            </div>
          </div>
        </section>
      </div>

      {/* Create Investigation Modal */}
      {showCreate && (
        <div className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg w-full max-w-2xl max-h-[90vh] overflow-y-auto shadow-xl">
            <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900">Create New Investigation</h2>
              <button onClick={() => setShowCreate(false)} className="text-sm text-slate-500 hover:text-slate-900 cursor-pointer">
                Close
              </button>
            </div>
            <form onSubmit={handleCreate} className="p-6 space-y-4">
              {error && <div className="p-3 bg-red-50 border border-red-200 text-xs text-red-800 rounded-md">{error}</div>}
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">Investigation Title *</label>
                <input
                  required
                  value={form.title}
                  onChange={(e) => setForm({ ...form, title: e.target.value })}
                  placeholder="e.g. Impersonated Bank OTP Phishing — Pretoria (Synthetic)"
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                />
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">Access Control Level</label>
                  <select
                    value={form.access_level}
                    onChange={(e) => setForm({ ...form, access_level: e.target.value, confidentiality: e.target.value === 'RESTRICTED' ? 'RESTRICTED' : 'CONFIDENTIAL' })}
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md bg-white"
                  >
                    <option value="STANDARD">Standard Case Access</option>
                    <option value="RESTRICTED">Restricted Clearance Only</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">SAPS CAS Number (Optional)</label>
                  <input
                    value={form.saps_cas_number}
                    onChange={(e) => setForm({ ...form, saps_cas_number: e.target.value })}
                    placeholder="CAS 000/11/2026"
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md font-mono"
                  />
                </div>
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">Suspected Nature of Offence (Working Classification)</label>
                <input
                  value={form.suspected_offence}
                  onChange={(e) => setForm({ ...form, suspected_offence: e.target.value })}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                />
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">Executive Summary</label>
                <textarea
                  rows={2}
                  value={form.summary}
                  onChange={(e) => setForm({ ...form, summary: e.target.value })}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                />
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">Reporting Person (POPIA Masked by Default)</label>
                  <input
                    value={form.victim_name}
                    onChange={(e) => setForm({ ...form, victim_name: e.target.value })}
                    placeholder="Synthetic victim name"
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">Reporting Person Contact</label>
                  <input
                    value={form.victim_contact}
                    onChange={(e) => setForm({ ...form, victim_contact: e.target.value })}
                    placeholder="+27 82 555 0100"
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                  />
                </div>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">Reported Financial Loss (ZAR)</label>
                  <input
                    type="number"
                    min="0"
                    value={form.reported_loss_zar}
                    onChange={(e) => setForm({ ...form, reported_loss_zar: e.target.value })}
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md font-mono"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">Verified Financial Loss (ZAR)</label>
                  <input
                    type="number"
                    min="0"
                    value={form.verified_loss_zar}
                    onChange={(e) => setForm({ ...form, verified_loss_zar: e.target.value })}
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md font-mono"
                  />
                </div>
              </div>
              <div className="flex justify-end gap-2 pt-3 border-t border-slate-200">
                <button
                  type="button"
                  onClick={() => setShowCreate(false)}
                  className="px-4 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={creating}
                  className="px-4 py-2 text-sm font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-md disabled:opacity-50 cursor-pointer"
                >
                  {creating ? 'Creating...' : 'Create Investigation'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

import { Check, Flag, FolderPlus, ListChecks, RefreshCw, Share2, ShieldAlert, X } from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { apiFetch } from '../lib/api';
import { CorrelationMatch } from '../types/investigation';
import { GlobalEntityNetworkView } from './GlobalEntityNetworkView';
import { SensitiveValue } from './SensitiveValue';

interface Props {
  refreshKey: number;
  onSelectInvestigation: (id: string) => void;
  onGlobalRefresh: () => void;
}

export function CorrelationCentre({ refreshKey, onSelectInvestigation, onGlobalRefresh }: Props) {
  const [activeTab, setActiveTab] = useState<'network' | 'queue'>('network');
  const [networkRefreshKey, setNetworkRefreshKey] = useState(0);
  const [matches, setMatches] = useState<CorrelationMatch[]>([]);
  const [recurring, setRecurring] = useState<any[]>([]);
  const [campaigns, setCampaigns] = useState<any[]>([]);
  const [statusFilter, setStatusFilter] = useState<'ALL' | 'PROPOSED' | 'APPROVED' | 'REJECTED'>('ALL');
  const [scanning, setScanning] = useState(false);
  const [noteById, setNoteById] = useState<Record<string, string>>({});
  const [feedback, setFeedback] = useState<string | null>(null);

  // Create Scam Campaign modal state
  const [campaignModalMatch, setCampaignModalMatch] = useState<CorrelationMatch | null>(null);
  const [campName, setCampName] = useState('');
  const [campDesc, setCampDesc] = useState('');
  const [creatingCampaign, setCreatingCampaign] = useState(false);

  async function loadData() {
    try {
      const res = await apiFetch<any>('/api/correlations');
      setMatches(res.matches || []);
      setRecurring(res.recurringIndicators || []);
      setCampaigns(res.campaigns || []);
    } catch (err: any) {
      setFeedback(err.message);
    }
  }

  useEffect(() => {
    loadData();
  }, [refreshKey]);

  async function handleRunScan() {
    setScanning(true);
    setFeedback(null);
    try {
      const res = await apiFetch<any>('/api/correlations/scan', { method: 'POST' });
      setMatches(res.matches || []);
      setRecurring(res.recurringIndicators || []);
      setCampaigns(res.campaigns || []);
      setNetworkRefreshKey((k) => k + 1);
      setFeedback(`Cross-case correlation scan completed (${res.discoveredCount} new proposed link${res.discoveredCount === 1 ? '' : 's'}).`);
    } catch (err: any) {
      setFeedback(err.message);
    } finally {
      setScanning(false);
    }
  }

  async function handleReview(matchId: string, decision: 'APPROVED' | 'REJECTED') {
    try {
      await apiFetch(`/api/correlations/${matchId}/review`, {
        method: 'POST',
        body: JSON.stringify({ decision, notes: noteById[matchId] || '' }),
      });
      setFeedback(`Correlation ${decision.toLowerCase()} and recorded in audit log.`);
      await loadData();
      onGlobalRefresh();
    } catch (err: any) {
      setFeedback(err.message);
    }
  }

  async function handleRequestFollowUp(match: CorrelationMatch) {
    try {
      await apiFetch(`/api/correlations/${match.id}/follow-up`, {
        method: 'PATCH',
        body: JSON.stringify({
          requested: !match.follow_up_requested,
          notes: noteById[match.id] || match.follow_up_notes || 'Further technical verification requested by investigator.',
        }),
      });
      setFeedback(
        match.follow_up_requested
          ? `Cleared follow-up flag on correlation ${match.indicator_type}.`
          : `Flagged correlation between ${match.source_case_ref} and ${match.target_case_ref} for further investigation.`
      );
      await loadData();
    } catch (err: any) {
      setFeedback(err.message);
    }
  }

  function openCreateCampaign(match: CorrelationMatch) {
    setCampaignModalMatch(match);
    setCampName(`Linked Campaign — ${match.indicator_type.replace(/_/g, ' ')}`);
    setCampDesc(
      `Investigator-approved campaign grouping cases sharing ${match.indicator_type} indicator (${match.source_case_ref}, ${match.target_case_ref}). Attribution remains unconfirmed pending formal verification.`
    );
  }

  async function handleCreateCampaign(e: React.FormEvent) {
    e.preventDefault();
    if (!campaignModalMatch || !campName.trim()) return;
    setCreatingCampaign(true);
    try {
      const res = await apiFetch<{ id: string; campaign_code: string }>('/api/campaigns', {
        method: 'POST',
        body: JSON.stringify({
          name: campName.trim(),
          description: campDesc.trim(),
          investigation_ids: [campaignModalMatch.source_investigation_id, campaignModalMatch.target_investigation_id],
          correlation_match_id: campaignModalMatch.id,
        }),
      });
      setFeedback(`Created scam campaign ${res.campaign_code} ("${campName.trim()}") linking both investigations.`);
      setCampaignModalMatch(null);
      await loadData();
      onGlobalRefresh();
    } catch (err: any) {
      setFeedback(err.message);
    } finally {
      setCreatingCampaign(false);
    }
  }

  const filtered = matches.filter((m) => statusFilter === 'ALL' || m.status === statusFilter);

  return (
    <div className="p-6 max-w-[1440px] mx-auto space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-slate-200 pb-5">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 tracking-tight">Cross-Case Intelligence Correlation Centre</h1>
          <p className="text-sm text-slate-600 mt-1">
            Interactive Global Entity Network and automated indicator overlap discovery across authorised investigations.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="inline-flex items-center p-1 bg-slate-100 border border-slate-200 rounded-lg text-xs">
            <button
              type="button"
              onClick={() => setActiveTab('network')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md font-medium transition-colors cursor-pointer ${
                activeTab === 'network'
                  ? 'bg-[#0B192C] text-white shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Share2 className="w-3.5 h-3.5" />
              Global Entity Network
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('queue')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md font-medium transition-colors cursor-pointer ${
                activeTab === 'queue'
                  ? 'bg-[#0B192C] text-white shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <ListChecks className="w-3.5 h-3.5" />
              Correlation Queue ({matches.length})
            </button>
          </div>
          <button
            onClick={handleRunScan}
            disabled={scanning}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-lg whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-4 h-4 ${scanning ? 'animate-spin' : ''}`} />
            {scanning ? 'Scanning Authorised Cases...' : 'Run Correlation Scan'}
          </button>
        </div>
      </div>

      {feedback && (
        <div className="bg-blue-50 border border-blue-200 text-blue-950 px-4 py-2.5 rounded-md text-xs flex items-center justify-between">
          <span>{feedback}</span>
          <button onClick={() => setFeedback(null)} className="underline cursor-pointer">Dismiss</button>
        </div>
      )}

      {/* TAB 1: GLOBAL ENTITY NETWORK (FORCE-DIRECTED GRAPH) */}
      {activeTab === 'network' && (
        <GlobalEntityNetworkView
          refreshKey={refreshKey + networkRefreshKey}
          onSelectInvestigation={onSelectInvestigation}
          onRunScan={handleRunScan}
          scanning={scanning}
        />
      )}

      {/* TAB 2: CORRELATION QUEUE, RECURRING INDICATORS & CAMPAIGNS */}
      {activeTab === 'queue' && (
      <div className="space-y-6">
      {/* Evidentiary Safeguard Notice */}
      <div className="bg-amber-50 border border-amber-200 rounded-lg p-3.5 flex items-start gap-2.5 text-xs text-amber-950">
        <ShieldAlert className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
        <span>
          Shared domains, hosting IPs, telephone numbers, DNS infrastructure, scam message fingerprints, or mule accounts are investigative correlation leads — never conclusive proof of common ownership or criminal attribution. Restricted cases outside your clearance are excluded automatically.
        </span>
      </div>

      {/* Top Row: Recurring Indicators + Linked Campaigns */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <section className="lg:col-span-7 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200">
            <h2 className="text-sm font-semibold text-slate-900">Recurring Indicators Across Multiple Victim Reports ({recurring.length})</h2>
          </div>
          <div className="divide-y divide-slate-100">
            {recurring.map((r, idx) => (
              <div key={idx} className="px-5 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div>
                  <div className="text-slate-500 font-medium">{r.indicator_type}</div>
                  <div className="font-mono font-semibold text-slate-900 mt-0.5">
                    <SensitiveValue value={r.indicator_value} itemKey={`corr-rec-${idx}`} entityType={r.indicator_type} />
                  </div>
                </div>
                <div className="text-right">
                  <div className="font-mono font-semibold text-amber-800">{r.case_count} investigations</div>
                  <div className="flex flex-wrap justify-end gap-2 mt-1">
                    {r.cases?.map((c: any) => (
                      <button
                        key={c.id}
                        onClick={() => onSelectInvestigation(c.id)}
                        className="font-mono text-blue-700 hover:underline cursor-pointer"
                      >
                        {c.case_ref}
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            ))}
            {recurring.length === 0 && (
              <div className="p-6 text-xs text-slate-500 text-center">No recurring indicators detected across currently authorised cases.</div>
            )}
          </div>
        </section>

        <section className="lg:col-span-5 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200">
            <h2 className="text-sm font-semibold text-slate-900">Suspected Linked Scam Campaigns ({campaigns.length})</h2>
          </div>
          <div className="divide-y divide-slate-100">
            {campaigns.map((c) => (
              <div key={c.id} className="p-4 text-xs space-y-1">
                <div className="flex items-center justify-between font-mono text-slate-500">
                  <span>{c.campaign_code} · {c.status}</span>
                  <span className="font-sans font-semibold text-slate-800">{c.linked_case_count} linked cases</span>
                </div>
                <div className="text-sm font-semibold text-slate-900">{c.name}</div>
                <div className="text-slate-600">{c.description}</div>
              </div>
            ))}
            {campaigns.length === 0 && (
              <div className="p-6 text-xs text-slate-500 text-center">No linked scam campaigns created yet. Use "Create Campaign" on any verified correlation below.</div>
            )}
          </div>
        </section>
      </div>

      {/* Proposed & Reviewed Relationships Table */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Discovered Cross-Case Correlations ({filtered.length})</h2>
            <p className="text-xs text-slate-500 mt-0.5">Review supporting evidence, request follow-up, create a scam campaign, or explicitly approve / reject proposed links.</p>
          </div>
          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
            {(['ALL', 'PROPOSED', 'APPROVED', 'REJECTED'] as const).map((st) => (
              <button
                key={st}
                onClick={() => setStatusFilter(st)}
                className={`px-3 py-1 text-xs font-medium rounded transition-colors cursor-pointer ${
                  statusFilter === st ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {st === 'ALL' ? 'All' : st.charAt(0) + st.slice(1).toLowerCase()}
              </button>
            ))}
          </div>
        </div>

        <div className="divide-y divide-slate-100">
          {filtered.map((m) => (
            <div key={m.id} className="p-5 flex flex-col xl:flex-row xl:items-center justify-between gap-4">
              <div className="space-y-1.5 flex-1 min-w-0">
                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 font-mono">
                  <span className="font-semibold text-slate-900">{m.indicator_type}</span>
                  <span>·</span>
                  <span>Confidence: {m.confidence_level}</span>
                  <span>·</span>
                  <span
                    className={
                      m.status === 'APPROVED'
                        ? 'text-emerald-700 font-semibold'
                        : m.status === 'REJECTED'
                        ? 'text-red-700 font-semibold'
                        : 'text-amber-700 font-semibold'
                    }
                  >
                    {m.status}
                  </span>
                  {m.follow_up_requested && (
                    <>
                      <span>·</span>
                      <span className="text-cyan-800 font-sans font-semibold">Further Investigation Requested</span>
                    </>
                  )}
                  {m.campaign_name && (
                    <>
                      <span>·</span>
                      <span className="font-sans text-slate-700">Campaign: {m.campaign_name}</span>
                    </>
                  )}
                </div>
                <div className="font-mono text-sm font-semibold text-slate-900 break-all">
                  <SensitiveValue value={m.indicator_value} itemKey={`corr-match-${m.id}`} entityType={m.indicator_type} />
                </div>
                <p className="text-xs text-slate-600">{m.match_reason}</p>
                <div className="flex flex-wrap items-center gap-2 text-xs pt-1">
                  <button
                    onClick={() => onSelectInvestigation(m.source_investigation_id)}
                    className="font-mono font-semibold text-blue-700 hover:underline cursor-pointer"
                  >
                    {m.source_case_ref}
                  </button>
                  <span className="text-slate-400">↔</span>
                  <button
                    onClick={() => onSelectInvestigation(m.target_investigation_id)}
                    className="font-mono font-semibold text-blue-700 hover:underline cursor-pointer"
                  >
                    {m.target_case_ref}
                  </button>
                </div>
                {m.review_notes && (
                  <p className="text-xs text-slate-500 italic">Reviewer note: {m.review_notes}</p>
                )}
                {m.follow_up_requested && m.follow_up_notes && (
                  <p className="text-xs text-cyan-900">Follow-up directive: {m.follow_up_notes}</p>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <input
                  value={noteById[m.id] || ''}
                  onChange={(e) => setNoteById((p) => ({ ...p, [m.id]: e.target.value }))}
                  placeholder="Rationale / follow-up note..."
                  className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md w-48"
                />
                <button
                  onClick={() => handleReview(m.id, 'APPROVED')}
                  className="inline-flex items-center justify-center gap-1 px-3 py-1.5 text-xs font-medium text-white bg-emerald-700 hover:bg-emerald-800 rounded-md cursor-pointer"
                >
                  <Check className="w-3.5 h-3.5" />
                  Approve
                </button>
                <button
                  onClick={() => handleReview(m.id, 'REJECTED')}
                  className="inline-flex items-center justify-center gap-1 px-3 py-1.5 text-xs font-medium text-red-700 bg-white border border-red-300 hover:bg-red-50 rounded-md cursor-pointer"
                >
                  <X className="w-3.5 h-3.5" />
                  Reject
                </button>
                <button
                  onClick={() => handleRequestFollowUp(m)}
                  className={`inline-flex items-center justify-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-md border cursor-pointer ${
                    m.follow_up_requested
                      ? 'bg-cyan-50 text-cyan-900 border-cyan-300'
                      : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-50'
                  }`}
                >
                  <Flag className="w-3.5 h-3.5" />
                  {m.follow_up_requested ? 'Follow-up Flagged' : 'Request Follow-Up'}
                </button>
                <button
                  onClick={() => openCreateCampaign(m)}
                  className="inline-flex items-center justify-center gap-1 px-2.5 py-1.5 text-xs font-medium text-white bg-[#0B192C] hover:bg-[#152D4A] rounded-md cursor-pointer"
                >
                  <FolderPlus className="w-3.5 h-3.5 text-cyan-400" />
                  Create Campaign
                </button>
              </div>
            </div>
          ))}
          {filtered.length === 0 && (
            <div className="p-8 text-center text-sm text-slate-500">No correlation matches in this status category.</div>
          )}
        </div>
      </section>
      </div>
      )}

      {/* Create Scam Campaign Modal */}
      {campaignModalMatch && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4">
          <form onSubmit={handleCreateCampaign} className="bg-white border border-slate-200 rounded-lg w-full max-w-lg p-6 space-y-4 shadow-xl text-xs">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">Create Linked Scam Campaign</h3>
                <p className="text-[11px] font-mono text-slate-500">
                  Grouping {campaignModalMatch.source_case_ref} + {campaignModalMatch.target_case_ref} (individual case workspaces preserved)
                </p>
              </div>
              <button type="button" onClick={() => setCampaignModalMatch(null)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Campaign Name *</label>
              <input
                required
                value={campName}
                onChange={(e) => setCampName(e.target.value)}
                className="w-full px-3 py-2 border border-slate-300 rounded-md"
              />
            </div>
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Analytical Scope &amp; Limitations</label>
              <textarea
                rows={3}
                value={campDesc}
                onChange={(e) => setCampDesc(e.target.value)}
                className="w-full px-3 py-2 border border-slate-300 rounded-md"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2 border-t border-slate-200">
              <button type="button" onClick={() => setCampaignModalMatch(null)} className="px-3.5 py-1.5 border border-slate-300 rounded-md cursor-pointer">
                Cancel
              </button>
              <button
                type="submit"
                disabled={creatingCampaign}
                className="px-4 py-1.5 font-medium text-white bg-[#0B192C] hover:bg-[#152D4A] rounded-md cursor-pointer disabled:opacity-50"
              >
                {creatingCampaign ? 'Creating...' : 'Create Campaign'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}

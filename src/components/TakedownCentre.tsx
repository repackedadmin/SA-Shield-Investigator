import { AlertTriangle, Building2, CheckCircle2, FileText, Flag, Plus, RotateCcw, Send, ShieldAlert } from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { apiFetch } from '../lib/api';
import {
  Investigation,
  InvestigationEntity,
  ProviderEntry,
  ProviderTemplate,
  TAKEDOWN_LIFECYCLE,
  TAKEDOWN_REQUEST_TYPE_LABELS,
  TakedownRequest,
  TakedownRequestType,
  TakedownStatus,
} from '../types/investigation';
import { SensitiveValue } from './SensitiveValue';

interface Props {
  investigations: Investigation[];
  prefillEntity: { investigationId: string; entity: InvestigationEntity } | null;
  onClearPrefill: () => void;
  refreshKey: number;
  onGlobalRefresh: () => void;
}

export function TakedownCentre({ investigations, prefillEntity, onClearPrefill, refreshKey, onGlobalRefresh }: Props) {
  const [tab, setTab] = useState<'requests' | 'create' | 'directory'>('requests');
  const [takedowns, setTakedowns] = useState<TakedownRequest[]>([]);
  const [providers, setProviders] = useState<ProviderEntry[]>([]);
  const [templates, setTemplates] = useState<ProviderTemplate[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Create form state
  const [invId, setInvId] = useState(investigations[0]?.id || '');
  const [caseEntities, setCaseEntities] = useState<InvestigationEntity[]>([]);
  const [caseEvidence, setCaseEvidence] = useState<any[]>([]);
  const [entityId, setEntityId] = useState('');
  const [providerId, setProviderId] = useState('');
  const [reqType, setReqType] = useState<TakedownRequestType>('PHISHING_WEBSITE_TAKEDOWN');
  const [reportedIndicator, setReportedIndicator] = useState('');
  const [maliciousUrls, setMaliciousUrls] = useState('');
  const [impersonatedOrg, setImpersonatedOrg] = useState('');
  const [activityDesc, setActivityDesc] = useState('');
  const [techAnalysis, setTechAnalysis] = useState('');
  const [riskAssessment, setRiskAssessment] = useState('HIGH — Active credential harvesting / consumer fraud risk.');
  const [requestedMitigation, setRequestedMitigation] = useState(
    'SA Shield respectfully requests investigation of the reported indicator and suspension, removal, or other appropriate mitigation under the recipient’s Acceptable Use Policy. Final determination rests solely with the provider.'
  );
  const [selectedEvIds, setSelectedEvIds] = useState<string[]>([]);

  // Lifecycle transition state
  const [nextStatus, setNextStatus] = useState<TakedownStatus>('REVIEW_REQUIRED');
  const [statusNotes, setStatusNotes] = useState('');
  const [ticketRef, setTicketRef] = useState('');
  const [mitigationEv, setMitigationEv] = useState('');
  const [closureReason, setClosureReason] = useState('');

  // Correspondence form
  const [corrDir, setCorrDir] = useState<'OUTBOUND' | 'INBOUND'>('INBOUND');
  const [corrSummary, setCorrSummary] = useState('');

  // Provider Directory filter + add provider
  const [provSearch, setProvSearch] = useState('');
  const [newProv, setNewProv] = useState({
    name: '',
    category: 'HOSTING',
    abuse_email: '',
    abuse_url: '',
    required_info: '',
    supported_formats: 'PDF, TXT, CSV',
    escalation_channel: '',
    source_url: '',
    verification_status: 'UNVERIFIED_PLACEHOLDER',
  });

  async function loadAll() {
    try {
      const [tdRes, provRes] = await Promise.all([
        apiFetch<{ takedowns: TakedownRequest[] }>('/api/takedowns'),
        apiFetch<{ providers: ProviderEntry[]; templates: ProviderTemplate[] }>('/api/providers'),
      ]);
      setTakedowns(tdRes.takedowns);
      setProviders(provRes.providers);
      setTemplates(provRes.templates);
      if (!selectedId && tdRes.takedowns.length > 0) {
        setSelectedId(tdRes.takedowns[0].id);
      }
    } catch (err: any) {
      setError(err.message);
    }
  }

  useEffect(() => {
    loadAll();
  }, [refreshKey]);

  // Load entities & non-sensitive takedown-approved evidence when invId changes
  useEffect(() => {
    if (!invId) return;
    apiFetch<any>(`/api/investigations/${invId}`)
      .then((res) => {
        setCaseEntities(res.entities || []);
        const eligibleEv = (res.evidence || []).filter((e: any) => !e.is_sensitive && e.approved_for_takedown);
        setCaseEvidence(eligibleEv);
        setSelectedEvIds(eligibleEv.map((e: any) => e.id));
      })
      .catch(() => {});
  }, [invId]);

  // Handle graph-entity prefill jump
  useEffect(() => {
    if (prefillEntity) {
      setTab('create');
      setInvId(prefillEntity.investigationId);
      setEntityId(prefillEntity.entity.id);
      setReportedIndicator(prefillEntity.entity.value);
      if (prefillEntity.entity.entity_type === 'domain' || prefillEntity.entity.entity_type === 'subdomain') {
        setReqType('FRAUDULENT_DOMAIN_SUSPENSION');
        setMaliciousUrls(`https://${prefillEntity.entity.value}/`);
      } else if (prefillEntity.entity.entity_type === 'ip_address') {
        setReqType('MALICIOUS_HOSTING_INVESTIGATION');
      } else if (prefillEntity.entity.entity_type === 'telephone_number') {
        setReqType('SMS_ABUSE_COMPLAINT');
      } else if (prefillEntity.entity.entity_type === 'whatsapp_account') {
        setReqType('WHATSAPP_SCAM_REPORT');
      } else if (prefillEntity.entity.entity_type === 'bank_account') {
        setReqType('BANK_FRAUD_REFERRAL');
      } else if (prefillEntity.entity.entity_type === 'crypto_wallet') {
        setReqType('CRYPTO_EXCHANGE_FRAUD_REFERRAL');
      }
      setActivityDesc(`Observed fraudulent indicator (${prefillEntity.entity.entity_type}: ${prefillEntity.entity.label}) documented in investigation graph.`);
      setTechAnalysis(prefillEntity.entity.notes || 'Indicator verified via sealed passive technical capture.');
      onClearPrefill();
    }
  }, [prefillEntity, onClearPrefill]);

  const selectedTd = takedowns.find((t) => t.id === selectedId) || null;

  async function handleCreateTakedown(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setFeedback(null);
    const chosenProv = providers.find((p) => p.id === providerId);
    try {
      const res = await apiFetch<{ id: string; request_ref: string }>('/api/takedowns', {
        method: 'POST',
        body: JSON.stringify({
          investigation_id: invId,
          entity_id: entityId || null,
          provider_id: providerId || null,
          provider_name: chosenProv?.name || 'Manual Provider Entry (Verify Contact)',
          request_type: reqType,
          reported_indicator: reportedIndicator,
          malicious_urls: maliciousUrls,
          impersonated_org: impersonatedOrg,
          activity_description: activityDesc,
          technical_analysis: techAnalysis,
          risk_assessment: riskAssessment,
          requested_mitigation: requestedMitigation,
          approved_evidence_ids: selectedEvIds,
        }),
      });
      setFeedback(`Created POPIA-minimised takedown draft ${res.request_ref}.`);
      setTab('requests');
      setSelectedId(res.id);
      await loadAll();
      onGlobalRefresh();
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function handleStatusTransition(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedTd) return;
    setError(null);
    setFeedback(null);
    try {
      await apiFetch(`/api/takedowns/${selectedTd.id}/status`, {
        method: 'PATCH',
        body: JSON.stringify({
          status: nextStatus,
          notes: statusNotes,
          ticket_reference: ticketRef || undefined,
          mitigation_evidence: mitigationEv || undefined,
          closure_reason: closureReason || undefined,
        }),
      });
      setFeedback(`${selectedTd.request_ref} moved to ${nextStatus}.`);
      setStatusNotes('');
      setMitigationEv('');
      setClosureReason('');
      await loadAll();
      onGlobalRefresh();
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function handleReopen(td: TakedownRequest) {
    setError(null);
    try {
      await apiFetch(`/api/takedowns/${td.id}/status`, {
        method: 'PATCH',
        body: JSON.stringify({
          status: 'UNDER_REVIEW',
          notes: 'Request reopened by investigator due to reappearing infrastructure or newly acquired evidence.',
        }),
      });
      setFeedback(`Reopened ${td.request_ref} to UNDER_REVIEW.`);
      await loadAll();
      onGlobalRefresh();
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function handleLogCorrespondence(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedTd || !corrSummary.trim()) return;
    try {
      await apiFetch(`/api/takedowns/${selectedTd.id}/correspondence`, {
        method: 'POST',
        body: JSON.stringify({ direction: corrDir, summary: corrSummary }),
      });
      setCorrSummary('');
      setFeedback('Correspondence logged.');
      await loadAll();
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function handleAddProvider(e: React.FormEvent) {
    e.preventDefault();
    if (!newProv.name.trim()) return;
    try {
      await apiFetch('/api/providers', { method: 'POST', body: JSON.stringify(newProv) });
      setNewProv({
        name: '',
        category: 'HOSTING',
        abuse_email: '',
        abuse_url: '',
        required_info: '',
        supported_formats: 'PDF, TXT, CSV',
        escalation_channel: '',
        source_url: '',
        verification_status: 'UNVERIFIED_PLACEHOLDER',
      });
      setFeedback('Provider added to Abuse Directory.');
      await loadAll();
    } catch (err: any) {
      setError(err.message);
    }
  }

  function applyProviderTemplate(tpl: ProviderTemplate) {
    const rendered = tpl.body_template
      .replace(/\{\{INDICATOR\}\}/g, reportedIndicator || '[INDICATOR]')
      .replace(/\{\{IMPERSONATED_ORG\}\}/g, impersonatedOrg || '[TARGET ORGANISATION]')
      .replace(/\{\{URLS\}\}/g, maliciousUrls || '[MALICIOUS URLS]')
      .replace(/\{\{ACTIVITY\}\}/g, activityDesc || '[OBSERVED ACTIVITY]')
      .replace(/\{\{TECHNICAL\}\}/g, techAnalysis || '[TECHNICAL FINDINGS]');
    setRequestedMitigation(rendered);
  }

  const nowIso = new Date().toISOString();

  return (
    <div className="p-6 max-w-[1440px] mx-auto space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-slate-200 pb-5">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 tracking-tight">Takedown &amp; Abuse Reporting Centre</h1>
          <p className="text-sm text-slate-600 mt-1">
            Generate POPIA-minimised abuse complaints from investigation entities, track provider lifecycles, and manage the verified Provider Abuse Directory.
          </p>
        </div>
        <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg">
          {[
            { id: 'requests', label: `Takedown Tracker (${takedowns.length})` },
            { id: 'create', label: 'New Abuse Complaint' },
            { id: 'directory', label: `Provider Directory (${providers.length})` },
          ].map((t) => (
            <button
              key={t.id}
              onClick={() => setTab(t.id as any)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap cursor-pointer ${
                tab === t.id ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div className="bg-red-50 border border-red-200 text-red-900 px-4 py-3 rounded-md text-xs flex items-center justify-between">
          <span>{error}</span>
          <button onClick={() => setError(null)} className="underline cursor-pointer">Dismiss</button>
        </div>
      )}
      {feedback && (
        <div className="bg-emerald-50 border border-emerald-200 text-emerald-900 px-4 py-2.5 rounded-md text-xs flex items-center justify-between">
          <span>{feedback}</span>
          <button onClick={() => setFeedback(null)} className="underline cursor-pointer">Dismiss</button>
        </div>
      )}

      {/* TAB 1: TAKEDOWN TRACKER */}
      {tab === 'requests' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          <div className="xl:col-span-5 bg-white border border-slate-200 rounded-lg overflow-hidden divide-y divide-slate-100">
            <div className="px-4 py-3 bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-700">
              Active &amp; Historical Takedown Requests
            </div>
            {takedowns.map((td) => {
              const isOverdue =
                ['SUBMITTED', 'ACKNOWLEDGED', 'UNDER_REVIEW'].includes(td.status) &&
                td.follow_up_deadline &&
                td.follow_up_deadline < nowIso;
              return (
                <button
                  key={td.id}
                  onClick={() => {
                    setSelectedId(td.id);
                    setTicketRef(td.ticket_reference || '');
                  }}
                  className={`w-full text-left p-4 hover:bg-slate-50 transition-colors cursor-pointer ${
                    selectedId === td.id ? 'bg-blue-50/60' : ''
                  }`}
                >
                  <div className="flex items-center justify-between text-xs font-mono">
                    <span className="font-semibold text-slate-900">{td.request_ref} · {td.case_ref}</span>
                    <span
                      className={
                        td.status === 'MITIGATED'
                          ? 'text-emerald-700 font-semibold'
                          : isOverdue
                          ? 'text-red-700 font-semibold'
                          : 'text-slate-700 font-medium'
                      }
                    >
                      {td.status.replace('_', ' ')}
                    </span>
                  </div>
                  <div className="text-sm font-semibold text-slate-900 mt-1 font-mono">
                    <SensitiveValue value={td.reported_indicator} itemKey={`td-list-${td.id}`} compact />
                  </div>
                  <div className="text-xs text-slate-600 mt-0.5">{td.provider_name}</div>
                  <div className="text-[11px] text-slate-500 mt-1 flex items-center justify-between">
                    <span>{TAKEDOWN_REQUEST_TYPE_LABELS[td.request_type] || td.request_type}</span>
                    {isOverdue && (
                      <span className="text-red-700 font-semibold inline-flex items-center gap-1">
                        <AlertTriangle className="w-3 h-3" /> Follow-up Overdue
                      </span>
                    )}
                  </div>
                </button>
              );
            })}
          </div>

          <div className="xl:col-span-7 space-y-5">
            {selectedTd ? (
              <>
                <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
                  <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-100 pb-4">
                    <div>
                      <div className="text-xs font-mono text-slate-500">
                        {selectedTd.request_ref} · {selectedTd.classification} · Ticket: {selectedTd.ticket_reference || 'Pending'}
                      </div>
                      <h2 className="text-lg font-semibold text-slate-900 mt-1 font-mono">
                        <SensitiveValue value={selectedTd.reported_indicator} itemKey={`td-detail-${selectedTd.id}`} />
                      </h2>
                      <p className="text-xs text-slate-600 mt-0.5">
                        Recipient: <span className="font-semibold text-slate-800">{selectedTd.provider_name}</span> · Investigator: {selectedTd.investigator_name} · Reviewer: {selectedTd.reviewer_name || 'Pending Four-Eyes Review'}
                      </p>
                    </div>
                    {['MITIGATED', 'REJECTED', 'UNRESOLVED', 'CLOSED'].includes(selectedTd.status) && (
                      <button
                        onClick={() => handleReopen(selectedTd)}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-amber-900 bg-amber-50 border border-amber-300 hover:bg-amber-100 rounded-md cursor-pointer"
                      >
                        <RotateCcw className="w-3.5 h-3.5" />
                        Reopen Request
                      </button>
                    )}
                  </div>

                  {/* Lifecycle Visual Progress */}
                  <div className="flex flex-wrap gap-1 text-[10px] font-mono">
                    {TAKEDOWN_LIFECYCLE.map((st) => (
                      <span
                        key={st}
                        className={`px-2 py-0.5 rounded border ${
                          selectedTd.status === st
                            ? 'bg-[#0F2942] text-white border-[#0F2942] font-semibold'
                            : 'bg-slate-50 text-slate-500 border-slate-200'
                        }`}
                      >
                        {st.replace('_', ' ')}
                      </span>
                    ))}
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                    <div>
                      <p className="font-semibold text-slate-500">Observed Timestamp</p>
                      <p className="font-mono text-slate-800 mt-0.5">{selectedTd.observed_at}</p>
                    </div>
                    <div>
                      <p className="font-semibold text-slate-500">Impersonated Organisation</p>
                      <p className="text-slate-800 mt-0.5">{selectedTd.impersonated_org || 'Not specified'}</p>
                    </div>
                    <div className="md:col-span-2">
                      <p className="font-semibold text-slate-500">Malicious URLs</p>
                      <pre className="mt-0.5 font-mono text-[11px] bg-slate-50 p-2.5 rounded border border-slate-200 whitespace-pre-wrap">{selectedTd.malicious_urls || 'None listed'}</pre>
                    </div>
                    <div className="md:col-span-2">
                      <p className="font-semibold text-slate-500">Observed Activity &amp; Technical Analysis</p>
                      <p className="text-slate-700 mt-0.5 leading-relaxed">{selectedTd.activity_description}</p>
                      <p className="text-slate-600 mt-1 leading-relaxed">{selectedTd.technical_analysis}</p>
                    </div>
                    <div className="md:col-span-2">
                      <p className="font-semibold text-slate-500">Requested Mitigation Action</p>
                      <p className="text-slate-700 mt-0.5 whitespace-pre-wrap">{selectedTd.requested_mitigation}</p>
                    </div>
                    {selectedTd.mitigation_evidence && (
                      <div className="md:col-span-2 p-3 bg-emerald-50 border border-emerald-200 rounded text-emerald-950">
                        <p className="font-semibold flex items-center gap-1.5"><CheckCircle2 className="w-3.5 h-3.5" /> Confirmed Mitigation Evidence</p>
                        <p className="mt-1">{selectedTd.mitigation_evidence}</p>
                      </div>
                    )}
                  </div>

                  {/* Lifecycle Transition Form */}
                  <form onSubmit={handleStatusTransition} className="pt-4 border-t border-slate-200 space-y-3 text-xs">
                    <h3 className="font-semibold text-slate-900">Advance Lifecycle Status (Four-Eyes Enforced on Approval)</h3>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label className="block font-medium text-slate-600 mb-1">Next Status</label>
                        <select value={nextStatus} onChange={(e) => setNextStatus(e.target.value as TakedownStatus)} className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white">
                          {TAKEDOWN_LIFECYCLE.map((st) => <option key={st} value={st}>{st.replace('_', ' ')}</option>)}
                        </select>
                      </div>
                      <div>
                        <label className="block font-medium text-slate-600 mb-1">Provider Ticket Reference</label>
                        <input value={ticketRef} onChange={(e) => setTicketRef(e.target.value)} placeholder="e.g. CF-2026-9910" className="w-full px-2.5 py-1.5 border border-slate-300 rounded font-mono" />
                      </div>
                    </div>
                    {nextStatus === 'MITIGATED' && (
                      <div>
                        <label className="block font-medium text-red-700 mb-1">
                          Provider Mitigation Confirmation Evidence * (Website unreachability alone does NOT confirm provider suspension)
                        </label>
                        <textarea required rows={2} value={mitigationEv} onChange={(e) => setMitigationEv(e.target.value)} placeholder="Quote provider confirmation email / WHOIS clientHold verification..." className="w-full px-2.5 py-1.5 border border-red-300 rounded" />
                      </div>
                    )}
                    {nextStatus === 'CLOSED' && (
                      <div>
                        <label className="block font-medium text-slate-600 mb-1">Closure Reason</label>
                        <input value={closureReason} onChange={(e) => setClosureReason(e.target.value)} className="w-full px-2.5 py-1.5 border border-slate-300 rounded" />
                      </div>
                    )}
                    <div>
                      <label className="block font-medium text-slate-600 mb-1">Transition Notes</label>
                      <input value={statusNotes} onChange={(e) => setStatusNotes(e.target.value)} placeholder="Review / submission / escalation notes..." className="w-full px-2.5 py-1.5 border border-slate-300 rounded" />
                    </div>
                    <button type="submit" className="px-4 py-2 font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-md cursor-pointer">
                      Record Status Transition
                    </button>
                  </form>
                </div>

                {/* Correspondence & Audit History */}
                <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4 text-xs">
                  <h3 className="text-sm font-semibold text-slate-900">Provider Correspondence Log</h3>
                  <div className="space-y-2">
                    {selectedTd.correspondence?.map((c: any) => (
                      <div key={c.id} className="p-2.5 bg-slate-50 border border-slate-200 rounded">
                        <div className="font-mono text-[11px] text-slate-500">
                          {c.direction} · {String(c.recorded_at).slice(0, 16).replace('T', ' ')} · {c.recorded_by_name}
                        </div>
                        <div className="text-slate-800 mt-0.5">{c.summary}</div>
                      </div>
                    ))}
                  </div>
                  <form onSubmit={handleLogCorrespondence} className="flex flex-wrap gap-2 pt-2 border-t border-slate-100">
                    <select value={corrDir} onChange={(e) => setCorrDir(e.target.value as any)} className="px-2.5 py-1.5 border border-slate-300 rounded bg-white">
                      <option value="INBOUND">Inbound Reply</option>
                      <option value="OUTBOUND">Outbound Follow-up</option>
                    </select>
                    <input value={corrSummary} onChange={(e) => setCorrSummary(e.target.value)} placeholder="Log correspondence summary..." className="flex-1 px-3 py-1.5 border border-slate-300 rounded" />
                    <button type="submit" className="inline-flex items-center gap-1 px-3 py-1.5 font-medium text-white bg-slate-900 rounded cursor-pointer">
                      <Send className="w-3 h-3" /> Log
                    </button>
                  </form>
                </div>
              </>
            ) : (
              <div className="bg-white border border-slate-200 rounded-lg p-8 text-center text-sm text-slate-500">
                Select a takedown request to view its lifecycle and correspondence history.
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 2: CREATE POPIA-MINIMISED ABUSE COMPLAINT */}
      {tab === 'create' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          <form onSubmit={handleCreateTakedown} className="xl:col-span-8 bg-white border border-slate-200 rounded-lg p-6 space-y-4 text-xs">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <div>
                <h2 className="text-base font-semibold text-slate-900">Generate Infrastructure Abuse / Takedown Complaint</h2>
                <p className="text-slate-500 mt-0.5">Auto-populated from approved investigation findings. Sensitive victim PII is strictly excluded.</p>
              </div>
              <Flag className="w-5 h-5 text-red-700" />
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Source Investigation *</label>
                <select value={invId} onChange={(e) => setInvId(e.target.value)} className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white">
                  {investigations.map((inv) => <option key={inv.id} value={inv.id}>{inv.case_ref} — {inv.title}</option>)}
                </select>
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Select Entity from Investigation Graph</label>
                <select
                  value={entityId}
                  onChange={(e) => {
                    setEntityId(e.target.value);
                    const found = caseEntities.find((x) => x.id === e.target.value);
                    if (found) setReportedIndicator(found.value);
                  }}
                  className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white"
                >
                  <option value="">Manual indicator entry...</option>
                  {caseEntities.filter((e) => !e.is_masked).map((e) => (
                    <option key={e.id} value={e.id}>[{e.entity_type}] {e.label} — {e.value}</option>
                  ))}
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Request Type (13 Supported)</label>
                <select value={reqType} onChange={(e) => setReqType(e.target.value as TakedownRequestType)} className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white">
                  {Object.entries(TAKEDOWN_REQUEST_TYPE_LABELS).map(([k, lbl]) => <option key={k} value={k}>{lbl}</option>)}
                </select>
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Recipient Organisation (Provider Directory)</label>
                <select value={providerId} onChange={(e) => setProviderId(e.target.value)} className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white">
                  <option value="">Select recipient provider...</option>
                  {providers.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.category}) — [{p.verification_status}]
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Reported Domain / IP / Number / Identifier *</label>
                <input required value={reportedIndicator} onChange={(e) => setReportedIndicator(e.target.value)} className="w-full px-3 py-2 border border-slate-300 rounded-md font-mono" />
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Impersonated Organisation (Where Identified)</label>
                <input value={impersonatedOrg} onChange={(e) => setImpersonatedOrg(e.target.value)} placeholder="e.g. South African Revenue Service (SARS)" className="w-full px-3 py-2 border border-slate-300 rounded-md" />
              </div>
            </div>

            <div>
              <label className="block font-semibold text-slate-700 mb-1">Relevant Malicious URLs</label>
              <textarea rows={2} value={maliciousUrls} onChange={(e) => setMaliciousUrls(e.target.value)} className="w-full px-3 py-2 border border-slate-300 rounded-md font-mono" />
            </div>

            <div>
              <label className="block font-semibold text-slate-700 mb-1">Description of Observed Malicious Activity *</label>
              <textarea required rows={3} value={activityDesc} onChange={(e) => setActivityDesc(e.target.value)} className="w-full px-3 py-2 border border-slate-300 rounded-md" />
            </div>

            <div>
              <label className="block font-semibold text-slate-700 mb-1">Technical Analysis &amp; IoCs</label>
              <textarea rows={2} value={techAnalysis} onChange={(e) => setTechAnalysis(e.target.value)} className="w-full px-3 py-2 border border-slate-300 rounded-md" />
            </div>

            <div>
              <label className="block font-semibold text-slate-700 mb-1">Requested Mitigation Actions (Recipient Determines Outcome)</label>
              <textarea rows={4} value={requestedMitigation} onChange={(e) => setRequestedMitigation(e.target.value)} className="w-full px-3 py-2 border border-slate-300 rounded-md" />
            </div>

            <div>
              <label className="block font-semibold text-slate-700 mb-1">Non-Sensitive Evidence Approved for Abuse Disclosure ({selectedEvIds.length})</label>
              <div className="border border-slate-200 rounded-md p-2.5 space-y-1.5 bg-slate-50">
                {caseEvidence.map((ev) => (
                  <label key={ev.id} className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={selectedEvIds.includes(ev.id)}
                      onChange={(e) =>
                        setSelectedEvIds((prev) => (e.target.checked ? [...prev, ev.id] : prev.filter((x) => x !== ev.id)))
                      }
                    />
                    <span className="font-mono font-semibold">{ev.evidence_ref}</span>
                    <span>{ev.title}</span>
                  </label>
                ))}
                {caseEvidence.length === 0 && (
                  <p className="text-slate-500">No non-sensitive takedown-approved evidence items exist on this case (sensitive victim proofs are automatically filtered out).</p>
                )}
              </div>
            </div>

            <div className="flex justify-end pt-3 border-t border-slate-200">
              <button type="submit" className="px-5 py-2 font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-md cursor-pointer">
                Create Takedown Request Draft
              </button>
            </div>
          </form>

          {/* Configurable Provider Report Templates Sidebar */}
          <div className="xl:col-span-4 bg-white border border-slate-200 rounded-lg p-5 space-y-3 text-xs">
            <div className="flex items-center gap-2">
              <FileText className="w-4 h-4 text-[#0F2942]" />
              <h3 className="text-sm font-semibold text-slate-900">Configurable Provider Templates</h3>
            </div>
            <p className="text-slate-500">
              Independent SA Shield templates for registrars, hosts, CDNs, telcos, and banks. Not officially endorsed by recipients.
            </p>
            <div className="space-y-2.5">
              {templates.map((tpl) => (
                <div key={tpl.id} className="p-3 border border-slate-200 rounded-md space-y-1.5">
                  <div className="font-semibold text-slate-900">{tpl.name}</div>
                  <div className="text-[11px] text-slate-500">{tpl.provider_category} · {tpl.disclaimer}</div>
                  <button
                    type="button"
                    onClick={() => applyProviderTemplate(tpl)}
                    className="text-blue-700 font-medium hover:underline cursor-pointer"
                  >
                    Apply Template to Draft
                  </button>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: PROVIDER ABUSE DIRECTORY */}
      {tab === 'directory' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          <div className="xl:col-span-8 bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-slate-900">Provider Abuse Directory</h2>
                <p className="text-xs text-slate-500 mt-0.5">Unverified or outdated contacts are explicitly flagged. Never rely on unverified abuse emails without confirmation.</p>
              </div>
              <input
                value={provSearch}
                onChange={(e) => setProvSearch(e.target.value)}
                placeholder="Search organisation or category..."
                className="px-3 py-1.5 text-xs border border-slate-300 rounded-md w-56"
              />
            </div>
            <div className="divide-y divide-slate-100">
              {providers
                .filter((p) => !provSearch.trim() || `${p.name} ${p.category}`.toLowerCase().includes(provSearch.toLowerCase()))
                .map((p) => (
                  <div key={p.id} className="p-4 space-y-1.5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Building2 className="w-4 h-4 text-slate-500" />
                        <span className="text-sm font-semibold text-slate-900">{p.name}</span>
                        <span className="font-mono text-slate-500">· {p.category}</span>
                      </div>
                      <span
                        className={`font-mono font-semibold ${
                          p.verification_status === 'VERIFIED_PUBLIC'
                            ? 'text-emerald-700'
                            : p.verification_status === 'OUTDATED_REVIEW_REQUIRED'
                            ? 'text-amber-700'
                            : 'text-red-700'
                        }`}
                      >
                        {p.verification_status.replace(/_/g, ' ')}
                      </span>
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-slate-600">
                      <div>
                        <span className="font-semibold text-slate-700">Abuse Email:</span>{' '}
                        <SensitiveValue value={p.abuse_email} itemKey={`prov-email-${p.id}`} className="font-mono" compact />
                      </div>
                      <div><span className="font-semibold text-slate-700">Portal URL:</span> <span className="font-mono break-all">{p.abuse_url}</span></div>
                      <div><span className="font-semibold text-slate-700">Required Info:</span> {p.required_info}</div>
                      <div><span className="font-semibold text-slate-700">Formats / Escalation:</span> {p.supported_formats} · {p.escalation_channel}</div>
                    </div>
                    <div className="text-[11px] font-mono text-slate-500">
                      Source: {p.source_url} · Last Verified: {p.last_verified_at || 'Unverified'}
                    </div>
                  </div>
                ))}
            </div>
          </div>

          <form onSubmit={handleAddProvider} className="xl:col-span-4 bg-white border border-slate-200 rounded-lg p-5 space-y-3 text-xs">
            <div className="flex items-center gap-2">
              <Plus className="w-4 h-4 text-[#0F2942]" />
              <h3 className="text-sm font-semibold text-slate-900">Add Provider Entry</h3>
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Organisation Name *</label>
              <input required value={newProv.name} onChange={(e) => setNewProv({ ...newProv, name: e.target.value })} className="w-full px-2.5 py-1.5 border border-slate-300 rounded" />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="block font-medium text-slate-700 mb-1">Category</label>
                <select value={newProv.category} onChange={(e) => setNewProv({ ...newProv, category: e.target.value })} className="w-full px-2 py-1.5 border border-slate-300 rounded bg-white">
                  <option value="REGISTRAR">Registrar</option>
                  <option value="HOSTING">Hosting</option>
                  <option value="CDN">CDN</option>
                  <option value="TELECOM">Telecom</option>
                  <option value="BANK">Bank</option>
                  <option value="CRYPTO_EXCHANGE">Crypto Exchange</option>
                  <option value="SOCIAL_TECH">Social / Tech</option>
                  <option value="EMAIL_PROVIDER">Email Provider</option>
                </select>
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">Verification</label>
                <select value={newProv.verification_status} onChange={(e) => setNewProv({ ...newProv, verification_status: e.target.value })} className="w-full px-2 py-1.5 border border-slate-300 rounded bg-white">
                  <option value="UNVERIFIED_PLACEHOLDER">Unverified</option>
                  <option value="VERIFIED_PUBLIC">Verified Public</option>
                  <option value="OUTDATED_REVIEW_REQUIRED">Outdated / Review</option>
                </select>
              </div>
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Abuse Reporting Email</label>
              <input value={newProv.abuse_email} onChange={(e) => setNewProv({ ...newProv, abuse_email: e.target.value })} className="w-full px-2.5 py-1.5 border border-slate-300 rounded font-mono" />
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Abuse Portal URL</label>
              <input value={newProv.abuse_url} onChange={(e) => setNewProv({ ...newProv, abuse_url: e.target.value })} className="w-full px-2.5 py-1.5 border border-slate-300 rounded font-mono" />
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Required Reporting Information</label>
              <textarea rows={2} value={newProv.required_info} onChange={(e) => setNewProv({ ...newProv, required_info: e.target.value })} className="w-full px-2.5 py-1.5 border border-slate-300 rounded" />
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Source Verification URL</label>
              <input value={newProv.source_url} onChange={(e) => setNewProv({ ...newProv, source_url: e.target.value })} className="w-full px-2.5 py-1.5 border border-slate-300 rounded font-mono" />
            </div>
            <button type="submit" className="w-full py-2 font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-md cursor-pointer">
              Save Provider to Directory
            </button>
          </form>
        </div>
      )}
    </div>
  );
}

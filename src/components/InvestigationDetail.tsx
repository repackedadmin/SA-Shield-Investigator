import {
  CheckCircle2,
  Clock,
  Download,
  FileCheck,
  FileUp,
  Flag,
  GitBranch,
  Plus,
  Scale,
  ShieldCheck,
  Sparkles,
  Upload,
} from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { apiDownload, apiFetch } from '../lib/api';
import {
  EntityRelationship,
  EvidenceItem,
  Investigation,
  InvestigationEntity,
  InvestigationFinding,
  TimelineEvent,
} from '../types/investigation';

interface Props {
  investigationId: string;
  refreshKey: number;
  onOpenMapping: () => void;
  onOpenExport: () => void;
  onOpenAI: () => void;
  onOpenTakedownForEntity: (entity: InvestigationEntity) => void;
  onGlobalRefresh: () => void;
}

export function InvestigationDetail({
  investigationId,
  refreshKey,
  onOpenMapping,
  onOpenExport,
  onOpenAI,
  onOpenTakedownForEntity,
  onGlobalRefresh,
}: Props) {
  const [data, setData] = useState<{
    investigation: Investigation;
    entities: InvestigationEntity[];
    relationships: EntityRelationship[];
    evidence: EvidenceItem[];
    findings: InvestigationFinding[];
    timeline: TimelineEvent[];
    takedowns: any[];
    referrals: any[];
    audit: any[];
  } | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [subTab, setSubTab] = useState<'overview' | 'evidence' | 'findings' | 'timeline' | 'audit'>('overview');

  // Evidence upload state
  const [evTitle, setEvTitle] = useState('');
  const [evCategory, setEvCategory] = useState('Technical Capture');
  const [evText, setEvText] = useState('');
  const [evFile, setEvFile] = useState<File | null>(null);
  const [evSensitive, setEvSensitive] = useState(false);
  const [evApprovedLe, setEvApprovedLe] = useState(true);
  const [evApprovedTd, setEvApprovedTd] = useState(true);
  const [evDerivative, setEvDerivative] = useState(false);
  const [evCustody, setEvCustody] = useState('');
  const [uploadingEv, setUploadingEv] = useState(false);
  const [verifyResults, setVerifyResults] = useState<Record<string, { valid: boolean; verifiedAt: string }>>({});

  // Finding creation state
  const [fndTitle, setFndTitle] = useState('');
  const [fndClass, setFndClass] = useState<InvestigationFinding['classification']>('VERIFIED_OBSERVATION');
  const [fndConf, setFndConf] = useState<'HIGH' | 'MEDIUM' | 'LOW'>('HIGH');
  const [fndDesc, setFndDesc] = useState('');
  const [fndEvIds, setFndEvIds] = useState<string[]>([]);

  // Timeline creation state
  const [tlTitle, setTlTitle] = useState('');
  const [tlLane, setTlLane] = useState<TimelineEvent['lane']>('INCIDENT');
  const [tlTime, setTlTime] = useState(new Date().toISOString().slice(0, 16));
  const [tlDesc, setTlDesc] = useState('');

  // Case metadata update state
  const [casInput, setCasInput] = useState('');
  const [ioInput, setIoInput] = useState('');
  const [statusInput, setStatusInput] = useState('ACTIVE_ANALYSIS');
  const [recoveredInput, setRecoveredInput] = useState('0');
  const [savingMeta, setSavingMeta] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  async function loadCase() {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<any>(`/api/investigations/${investigationId}`);
      setData(res);
      setCasInput(res.investigation.saps_cas_number || '');
      setIoInput(res.investigation.investigating_officer || '');
      setStatusInput(res.investigation.status);
      setRecoveredInput(String(res.investigation.recovered_funds_zar || 0));
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadCase();
  }, [investigationId, refreshKey]);

  async function handleSaveCaseMeta(e: React.FormEvent) {
    e.preventDefault();
    setSavingMeta(true);
    setFeedback(null);
    try {
      await apiFetch(`/api/investigations/${investigationId}`, {
        method: 'PATCH',
        body: JSON.stringify({
          saps_cas_number: casInput || null,
          investigating_officer: ioInput || null,
          status: statusInput,
          recovered_funds_zar: Number(recoveredInput) || 0,
        }),
      });
      setFeedback('Case dossier updated and recorded in audit log.');
      await loadCase();
      onGlobalRefresh();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setSavingMeta(false);
    }
  }

  async function handleUploadEvidence(e: React.FormEvent) {
    e.preventDefault();
    if (!evTitle.trim()) return;
    setUploadingEv(true);
    setFeedback(null);
    try {
      const fd = new FormData();
      fd.append('title', evTitle);
      fd.append('category', evCategory);
      fd.append('is_sensitive', String(evSensitive));
      fd.append('approved_for_le', String(evApprovedLe));
      fd.append('approved_for_takedown', String(evApprovedTd));
      fd.append('is_redacted_derivative', String(evDerivative));
      fd.append('custody_notes', evCustody || 'Sealed via SA Shield Evidence Vault.');
      if (evFile) {
        fd.append('file', evFile);
      } else {
        fd.append('content', evText || `Captured evidence record: ${evTitle}`);
      }
      const created = await apiFetch<{ evidence_ref: string; sha256_hash: string }>(
        `/api/investigations/${investigationId}/evidence`,
        { method: 'POST', body: fd }
      );
      setEvTitle('');
      setEvText('');
      setEvFile(null);
      setEvCustody('');
      setFeedback(`Sealed ${created.evidence_ref} (SHA-256: ${created.sha256_hash.slice(0, 16)}...)`);
      await loadCase();
      onGlobalRefresh();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setUploadingEv(false);
    }
  }

  async function handleVerifyEvidence(evId: string) {
    try {
      const res = await apiFetch<{ valid: boolean; verifiedAt: string }>(`/api/evidence/${evId}/verify`);
      setVerifyResults((prev) => ({ ...prev, [evId]: res }));
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function handleAddFinding(e: React.FormEvent) {
    e.preventDefault();
    if (!fndTitle.trim()) return;
    try {
      await apiFetch(`/api/investigations/${investigationId}/findings`, {
        method: 'POST',
        body: JSON.stringify({
          title: fndTitle,
          classification: fndClass,
          confidence_level: fndConf,
          description: fndDesc,
          supporting_evidence_ids: fndEvIds,
        }),
      });
      setFndTitle('');
      setFndDesc('');
      setFndEvIds([]);
      setFeedback('Finding documented with evidentiary classification.');
      await loadCase();
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function handleAddTimeline(e: React.FormEvent) {
    e.preventDefault();
    if (!tlTitle.trim()) return;
    try {
      await apiFetch(`/api/investigations/${investigationId}/timeline`, {
        method: 'POST',
        body: JSON.stringify({
          title: tlTitle,
          lane: tlLane,
          event_timestamp: new Date(tlTime).toISOString(),
          description: tlDesc,
          verification_status: 'VERIFIED',
        }),
      });
      setTlTitle('');
      setTlDesc('');
      setFeedback('Timeline event recorded.');
      await loadCase();
    } catch (err: any) {
      setError(err.message);
    }
  }

  if (loading) {
    return (
      <div className="p-8 max-w-[1440px] mx-auto space-y-4">
        <div className="h-8 bg-slate-200 rounded w-1/3 animate-pulse" />
        <div className="h-40 bg-slate-100 rounded border border-slate-200 animate-pulse" />
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="p-8 max-w-2xl mx-auto">
        <div className="bg-red-50 border border-red-200 rounded-lg p-5 text-sm text-red-900">
          {error || 'Unable to load investigation.'}
        </div>
      </div>
    );
  }

  const { investigation: inv, entities, relationships, evidence, findings, timeline, takedowns, referrals, audit } = data;

  return (
    <div className="p-6 max-w-[1440px] mx-auto space-y-6">
      {/* Case Header */}
      <div className="bg-white border border-slate-200 rounded-lg p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 font-mono">
              <span className="font-semibold text-slate-900">{inv.case_ref}</span>
              <span>·</span>
              <span className={inv.access_level === 'RESTRICTED' ? 'text-red-700 font-semibold' : ''}>{inv.confidentiality}</span>
              <span>·</span>
              <span>{inv.status.replace('_', ' ')}</span>
              {inv.saps_cas_number && (
                <>
                  <span>·</span>
                  <span>{inv.saps_cas_number}</span>
                </>
              )}
            </div>
            <h1 className="text-xl font-semibold text-slate-900">{inv.title}</h1>
            <p className="text-sm text-slate-600 max-w-4xl">{inv.summary}</p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              onClick={onOpenMapping}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-md whitespace-nowrap cursor-pointer"
            >
              <GitBranch className="w-3.5 h-3.5" />
              Visual Mapping Engine ({entities.length})
            </button>
            <button
              onClick={onOpenExport}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap cursor-pointer"
            >
              <Scale className="w-3.5 h-3.5" />
              SAPS / Export Wizard
            </button>
            <button
              onClick={onOpenAI}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-blue-800 bg-blue-50 border border-blue-200 hover:bg-blue-100 rounded-md whitespace-nowrap cursor-pointer"
            >
              <Sparkles className="w-3.5 h-3.5" />
              AI Draft Assistant
            </button>
          </div>
        </div>

        {/* Sub-Navigation */}
        <div className="flex items-center gap-1 mt-5 pt-4 border-t border-slate-200 overflow-x-auto">
          {[
            { id: 'overview', label: 'Case Dossier & Infrastructure' },
            { id: 'evidence', label: `Evidence Vault (${evidence.length})` },
            { id: 'findings', label: `Findings (${findings.length})` },
            { id: 'timeline', label: `Chronological Timeline (${timeline.length})` },
            { id: 'audit', label: `Case Audit Trail (${audit.length})` },
          ].map((t) => (
            <button
              key={t.id}
              onClick={() => setSubTab(t.id as any)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap transition-colors cursor-pointer ${
                subTab === t.id ? 'bg-slate-900 text-white' : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {feedback && (
        <div className="bg-emerald-50 border border-emerald-200 text-emerald-900 px-4 py-2.5 rounded-md text-xs flex items-center justify-between">
          <span>{feedback}</span>
          <button onClick={() => setFeedback(null)} className="font-medium underline cursor-pointer">
            Dismiss
          </button>
        </div>
      )}

      {/* TAB: OVERVIEW */}
      {subTab === 'overview' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          <div className="xl:col-span-8 space-y-6">
            <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
              <h2 className="text-base font-semibold text-slate-900">Incident Narrative &amp; Financial Impact</h2>
              <div className="grid grid-cols-3 gap-4 border-y border-slate-100 py-3 font-mono tabular-nums">
                <div>
                  <p className="text-xs font-sans text-slate-500">Reported Loss</p>
                  <p className="text-base font-semibold text-slate-900 mt-0.5">ZAR {Number(inv.reported_loss_zar).toLocaleString()}</p>
                </div>
                <div>
                  <p className="text-xs font-sans text-slate-500">Verified Loss</p>
                  <p className="text-base font-semibold text-red-700 mt-0.5">ZAR {Number(inv.verified_loss_zar).toLocaleString()}</p>
                </div>
                <div>
                  <p className="text-xs font-sans text-slate-500">Confirmed Recovered</p>
                  <p className="text-base font-semibold text-emerald-700 mt-0.5">ZAR {Number(inv.recovered_funds_zar).toLocaleString()}</p>
                </div>
              </div>
              <div className="space-y-3 text-sm text-slate-700">
                <div>
                  <p className="text-xs font-semibold text-slate-500">Suspected Nature of Offence (Working Classification)</p>
                  <p className="mt-0.5">{inv.suspected_offence}</p>
                </div>
                <div>
                  <p className="text-xs font-semibold text-slate-500">Incident Description</p>
                  <p className="mt-0.5 leading-relaxed">{inv.incident_description}</p>
                </div>
                <div>
                  <p className="text-xs font-semibold text-slate-500">Reporting Person &amp; Statement (POPIA Protected)</p>
                  <p className="mt-0.5 text-xs font-mono text-slate-600">{inv.victim_name} · {inv.victim_contact}</p>
                  <p className="mt-1 leading-relaxed text-slate-700 bg-slate-50 p-3 rounded border border-slate-200 text-xs">{inv.victim_statement}</p>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2">
                  <div>
                    <p className="text-xs font-semibold text-slate-500">Actions Already Taken</p>
                    <p className="mt-0.5 text-xs leading-relaxed">{inv.actions_taken}</p>
                  </div>
                  <div>
                    <p className="text-xs font-semibold text-slate-500">Outstanding Investigative Questions</p>
                    <p className="mt-0.5 text-xs leading-relaxed">{inv.outstanding_questions}</p>
                  </div>
                </div>
                <div>
                  <p className="text-xs font-semibold text-slate-500">Investigation Limitations</p>
                  <p className="mt-0.5 text-xs leading-relaxed text-slate-600">{inv.limitations}</p>
                </div>
              </div>
            </div>

            {/* Key Entities Quick Table with One-Click Takedown */}
            <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-900">Mapped Indicators &amp; Entities ({entities.length})</h2>
                <button onClick={onOpenMapping} className="text-xs font-medium text-blue-700 hover:underline cursor-pointer">
                  Edit in Visual Mapping Workspace
                </button>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="bg-slate-50 border-b border-slate-200 text-slate-600 font-semibold">
                      <th className="py-2 px-4">Type</th>
                      <th className="py-2 px-4">Label &amp; Value</th>
                      <th className="py-2 px-4">Branch</th>
                      <th className="py-2 px-4">Verification</th>
                      <th className="py-2 px-4 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {entities.slice(0, 14).map((ent) => (
                      <tr key={ent.id} className="hover:bg-slate-50">
                        <td className="py-2 px-4 font-medium text-slate-700 whitespace-nowrap">{ent.entity_type}</td>
                        <td className="py-2 px-4">
                          <div className="font-medium text-slate-900">{ent.label}</div>
                          <div className="font-mono text-slate-500 truncate max-w-xs">{ent.value}</div>
                        </td>
                        <td className="py-2 px-4 text-slate-600">{ent.tree_branch}</td>
                        <td className="py-2 px-4 text-slate-700 whitespace-nowrap">
                          {ent.verification_status} · {ent.confidence_level}
                        </td>
                        <td className="py-2 px-4 text-right whitespace-nowrap">
                          {['domain', 'subdomain', 'url', 'ip_address', 'telephone_number', 'whatsapp_account', 'bank_account', 'crypto_wallet', 'email_address'].includes(ent.entity_type) && (
                            <button
                              onClick={() => onOpenTakedownForEntity(ent)}
                              className="inline-flex items-center gap-1 px-2 py-1 text-xs font-medium text-red-700 bg-red-50 border border-red-200 hover:bg-red-100 rounded cursor-pointer"
                            >
                              <Flag className="w-3 h-3" />
                              Report Abuse
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          {/* Right Column: SAPS Metadata & Takedown/Referral Summary */}
          <div className="xl:col-span-4 space-y-5">
            <form onSubmit={handleSaveCaseMeta} className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
              <h3 className="text-sm font-semibold text-slate-900">Case Reference &amp; Law Enforcement Link</h3>
              <div>
                <label className="block text-xs font-medium text-slate-600 mb-1">Case Status</label>
                <select value={statusInput} onChange={(e) => setStatusInput(e.target.value)} className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md bg-white">
                  <option value="OPEN">Open</option>
                  <option value="ACTIVE_ANALYSIS">Active Analysis</option>
                  <option value="REFERRED">Referred to Law Enforcement</option>
                  <option value="CLOSED">Closed</option>
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-600 mb-1">SAPS CAS Number</label>
                <input value={casInput} onChange={(e) => setCasInput(e.target.value)} placeholder="CAS 000/11/2026" className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md font-mono" />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-600 mb-1">Investigating Officer</label>
                <input value={ioInput} onChange={(e) => setIoInput(e.target.value)} placeholder="Det. Sgt. ..." className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md" />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-600 mb-1">Confirmed Recovered Funds (ZAR)</label>
                <input type="number" min="0" value={recoveredInput} onChange={(e) => setRecoveredInput(e.target.value)} className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md font-mono" />
              </div>
              <button disabled={savingMeta} type="submit" className="w-full py-2 text-xs font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-md cursor-pointer">
                {savingMeta ? 'Saving...' : 'Update Case Dossier'}
              </button>
            </form>

            <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
              <h3 className="text-sm font-semibold text-slate-900">External Actions ({takedowns.length} Takedowns · {referrals.length} Referrals)</h3>
              <div className="space-y-2 text-xs">
                {takedowns.map((t) => (
                  <div key={t.id} className="p-2.5 bg-slate-50 border border-slate-200 rounded">
                    <div className="font-mono font-semibold text-slate-900">{t.request_ref} · {t.status}</div>
                    <div className="text-slate-600 mt-0.5">{t.provider_name} — {t.reported_indicator}</div>
                  </div>
                ))}
                {referrals.map((r) => (
                  <div key={r.id} className="p-2.5 bg-blue-50 border border-blue-200 rounded">
                    <div className="font-mono font-semibold text-blue-950">{r.referral_ref} · {r.status}</div>
                    <div className="text-blue-900 mt-0.5">{r.agency} ({r.station_or_unit})</div>
                  </div>
                ))}
                {takedowns.length === 0 && referrals.length === 0 && (
                  <p className="text-slate-500">No external takedowns or SAPS referrals logged yet.</p>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB: EVIDENCE VAULT */}
      {subTab === 'evidence' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          <div className="xl:col-span-8 bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200">
              <h2 className="text-base font-semibold text-slate-900">Sealed Digital Evidence Register</h2>
              <p className="text-xs text-slate-500 mt-0.5">Originals are preserved separately from redacted derivatives and hashed with SHA-256 on ingest.</p>
            </div>
            <div className="divide-y divide-slate-100">
              {evidence.map((ev) => {
                const vRes = verifyResults[ev.id];
                return (
                  <div key={ev.id} className="p-4 space-y-2">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <div className="flex items-center gap-2 text-xs text-slate-500 font-mono">
                          <span className="font-semibold text-slate-900">{ev.evidence_ref}</span>
                          <span>·</span>
                          <span>{ev.category}</span>
                          <span>·</span>
                          <span>{ev.is_redacted_derivative ? 'REDACTED DERIVATIVE' : 'ORIGINAL'}</span>
                          {ev.is_sensitive && (
                            <>
                              <span>·</span>
                              <span className="text-red-700 font-semibold">POPIA SENSITIVE</span>
                            </>
                          )}
                        </div>
                        <p className="text-sm font-semibold text-slate-900 mt-0.5">{ev.title}</p>
                        <p className="text-xs text-slate-600 mt-0.5">{ev.custody_notes}</p>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          onClick={() => handleVerifyEvidence(ev.id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md cursor-pointer"
                        >
                          <ShieldCheck className="w-3.5 h-3.5" />
                          Verify SHA-256
                        </button>
                        <button
                          onClick={() => apiDownload(`/api/evidence/${ev.id}/download`, ev.file_name)}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-md cursor-pointer"
                        >
                          <Download className="w-3.5 h-3.5" />
                          Download
                        </button>
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-slate-500 bg-slate-50 px-3 py-1.5 rounded border border-slate-100">
                      <span className="truncate">SHA-256: {ev.sha256_hash}</span>
                      <span className="font-sans">
                        LE Approved: {ev.approved_for_le ? 'Yes' : 'No'} · Takedown Approved: {ev.approved_for_takedown ? 'Yes' : 'No'}
                      </span>
                    </div>
                    {vRes && (
                      <div className={`text-xs flex items-center gap-1.5 font-medium ${vRes.valid ? 'text-emerald-700' : 'text-red-700'}`}>
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        {vRes.valid
                          ? `Cryptographic integrity verified against disk at ${vRes.verifiedAt.slice(0, 19).replace('T', ' ')}`
                          : 'INTEGRITY MISMATCH DETECTED'}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          <form onSubmit={handleUploadEvidence} className="xl:col-span-4 bg-white border border-slate-200 rounded-lg p-5 space-y-3.5">
            <div className="flex items-center gap-2">
              <FileUp className="w-4 h-4 text-[#0F2942]" />
              <h3 className="text-sm font-semibold text-slate-900">Ingest &amp; Seal Evidence Artifact</h3>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Evidence Title *</label>
              <input required value={evTitle} onChange={(e) => setEvTitle(e.target.value)} placeholder="e.g. WHOIS Registrar Snapshot" className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md" />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Category</label>
              <select value={evCategory} onChange={(e) => setEvCategory(e.target.value)} className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md bg-white">
                <option>Technical Capture</option>
                <option>Screenshot</option>
                <option>Communication Record</option>
                <option>Financial Record</option>
                <option>External Correspondence</option>
                <option>Document</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Upload File (Any format — hashed on server)</label>
              <input type="file" onChange={(e) => setEvFile(e.target.files?.[0] || null)} className="w-full text-xs text-slate-600 file:mr-3 file:py-1.5 file:px-3 file:rounded file:border file:border-slate-300 file:bg-slate-50 file:text-xs" />
            </div>
            {!evFile && (
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Or Record Textual Capture / Log</label>
                <textarea rows={3} value={evText} onChange={(e) => setEvText(e.target.value)} placeholder="Paste headers, DNS output, or SMS transcript..." className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md font-mono" />
              </div>
            )}
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Chain-of-Custody Note</label>
              <input value={evCustody} onChange={(e) => setEvCustody(e.target.value)} placeholder="Collection method & source..." className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md" />
            </div>
            <div className="space-y-1.5 text-xs text-slate-700 pt-1">
              <label className="flex items-center gap-2"><input type="checkbox" checked={evSensitive} onChange={(e) => setEvSensitive(e.target.checked)} /> Contains POPIA Sensitive PII</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={evApprovedLe} onChange={(e) => setEvApprovedLe(e.target.checked)} /> Approved for SAPS / Hawks Referral</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={evApprovedTd} onChange={(e) => setEvApprovedTd(e.target.checked)} /> Approved for Infrastructure Abuse Reports</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={evDerivative} onChange={(e) => setEvDerivative(e.target.checked)} /> Mark as Redacted Derivative Copy</label>
            </div>
            <button disabled={uploadingEv} type="submit" className="w-full inline-flex items-center justify-center gap-1.5 py-2 text-xs font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-md cursor-pointer">
              <Upload className="w-3.5 h-3.5" />
              {uploadingEv ? 'Hashing & Sealing...' : 'Seal Evidence Artifact'}
            </button>
          </form>
        </div>
      )}

      {/* TAB: FINDINGS */}
      {subTab === 'findings' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          <div className="xl:col-span-8 bg-white border border-slate-200 rounded-lg divide-y divide-slate-100">
            <div className="px-5 py-4">
              <h2 className="text-base font-semibold text-slate-900">Documented Findings Register</h2>
              <p className="text-xs text-slate-500 mt-0.5">Explicitly separates Verified Observations, Technical Assessments, Allegations, and Unknown Gaps.</p>
            </div>
            {findings.map((f) => (
              <div key={f.id} className="p-4 space-y-1">
                <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-500">
                  <span className="font-semibold text-slate-900">{f.finding_ref}</span>
                  <span>·</span>
                  <span
                    className={
                      f.classification === 'VERIFIED_OBSERVATION'
                        ? 'text-emerald-700 font-semibold'
                        : f.classification === 'ALLEGATION'
                        ? 'text-amber-700 font-semibold'
                        : f.classification === 'UNKNOWN_GAP'
                        ? 'text-red-700 font-semibold'
                        : 'text-blue-700 font-semibold'
                    }
                  >
                    {f.classification.replace(/_/g, ' ')}
                  </span>
                  <span>·</span>
                  <span>Confidence: {f.confidence_level}</span>
                </div>
                <p className="text-sm font-semibold text-slate-900">{f.title}</p>
                <p className="text-xs text-slate-700 leading-relaxed">{f.description}</p>
              </div>
            ))}
          </div>

          <form onSubmit={handleAddFinding} className="xl:col-span-4 bg-white border border-slate-200 rounded-lg p-5 space-y-3">
            <div className="flex items-center gap-2">
              <FileCheck className="w-4 h-4 text-[#0F2942]" />
              <h3 className="text-sm font-semibold text-slate-900">Document Finding</h3>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Evidentiary Category</label>
              <select value={fndClass} onChange={(e) => setFndClass(e.target.value as any)} className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md bg-white">
                <option value="VERIFIED_OBSERVATION">Verified Observation</option>
                <option value="TECHNICAL_ASSESSMENT">Technical Assessment</option>
                <option value="ALLEGATION">Allegation (Unverified Claim)</option>
                <option value="UNKNOWN_GAP">Unknown Information / Evidentiary Gap</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Finding Title *</label>
              <input required value={fndTitle} onChange={(e) => setFndTitle(e.target.value)} className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md" />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Confidence</label>
              <select value={fndConf} onChange={(e) => setFndConf(e.target.value as any)} className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md bg-white">
                <option value="HIGH">High</option>
                <option value="MEDIUM">Medium</option>
                <option value="LOW">Low</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Analytical Description</label>
              <textarea rows={3} required value={fndDesc} onChange={(e) => setFndDesc(e.target.value)} className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md" />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Supporting Evidence</label>
              <div className="space-y-1 max-h-28 overflow-y-auto border border-slate-200 rounded p-2 text-xs">
                {evidence.map((ev) => (
                  <label key={ev.id} className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={fndEvIds.includes(ev.id)}
                      onChange={(e) =>
                        setFndEvIds((prev) => (e.target.checked ? [...prev, ev.id] : prev.filter((x) => x !== ev.id)))
                      }
                    />
                    <span className="truncate">{ev.evidence_ref}: {ev.title}</span>
                  </label>
                ))}
              </div>
            </div>
            <button type="submit" className="w-full py-2 text-xs font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-md cursor-pointer">
              Save Finding
            </button>
          </form>
        </div>
      )}

      {/* TAB: TIMELINE */}
      {subTab === 'timeline' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          <div className="xl:col-span-8 bg-white border border-slate-200 rounded-lg divide-y divide-slate-100">
            <div className="px-5 py-4 flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900">Chronological Incident Timeline</h2>
              <button onClick={onOpenMapping} className="text-xs font-medium text-blue-700 hover:underline cursor-pointer">
                View Visual Timeline Canvas
              </button>
            </div>
            {timeline.map((ev) => (
              <div key={ev.id} className="p-4 flex gap-4">
                <div className="w-36 shrink-0 font-mono text-xs text-slate-500 tabular-nums">
                  <div>{ev.event_timestamp.slice(0, 10)}</div>
                  <div>{ev.event_timestamp.slice(11, 16)}</div>
                </div>
                <div className="space-y-0.5">
                  <div className="text-xs text-slate-500 font-medium">{ev.lane} · {ev.verification_status}</div>
                  <div className="text-sm font-semibold text-slate-900">{ev.title}</div>
                  <div className="text-xs text-slate-600">{ev.description}</div>
                </div>
              </div>
            ))}
          </div>

          <form onSubmit={handleAddTimeline} className="xl:col-span-4 bg-white border border-slate-200 rounded-lg p-5 space-y-3">
            <div className="flex items-center gap-2">
              <Clock className="w-4 h-4 text-[#0F2942]" />
              <h3 className="text-sm font-semibold text-slate-900">Add Timeline Event</h3>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Timestamp</label>
              <input type="datetime-local" value={tlTime} onChange={(e) => setTlTime(e.target.value)} className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md font-mono" />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Track / Lane</label>
              <select value={tlLane} onChange={(e) => setTlLane(e.target.value as any)} className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md bg-white">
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
              <label className="block text-xs font-medium text-slate-700 mb-1">Event Title *</label>
              <input required value={tlTitle} onChange={(e) => setTlTitle(e.target.value)} className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md" />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Details</label>
              <textarea rows={3} value={tlDesc} onChange={(e) => setTlDesc(e.target.value)} className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md" />
            </div>
            <button type="submit" className="w-full inline-flex items-center justify-center gap-1 py-2 text-xs font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-md cursor-pointer">
              <Plus className="w-3.5 h-3.5" />
              Add Timeline Entry
            </button>
          </form>
        </div>
      )}

      {/* TAB: AUDIT TRAIL */}
      {subTab === 'audit' && (
        <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200">
            <h2 className="text-base font-semibold text-slate-900">Case Tamper-Evident Audit Excerpt</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="bg-slate-50 border-b border-slate-200 text-slate-600 font-semibold">
                  <th className="py-2 px-4">Timestamp</th>
                  <th className="py-2 px-4">Actor</th>
                  <th className="py-2 px-4">Action</th>
                  <th className="py-2 px-4">Details</th>
                  <th className="py-2 px-4">Chain Hash</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {audit.map((a) => (
                  <tr key={a.id}>
                    <td className="py-2.5 px-4 font-mono text-slate-500 whitespace-nowrap">{String(a.timestamp).slice(0, 19).replace('T', ' ')}</td>
                    <td className="py-2.5 px-4 font-medium text-slate-900 whitespace-nowrap">{a.actor_name}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-700 whitespace-nowrap">{a.action}</td>
                    <td className="py-2.5 px-4 text-slate-600">{a.details}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-400">{String(a.entry_hash).slice(0, 14)}...</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

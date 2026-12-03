import {
  CheckCircle2,
  Download,
  FileArchive,
  Lock,
  Scale,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { apiDownload, apiFetch } from '../lib/api';
import { ExportJob, Investigation, InvestigatorUser, RedactionProfile } from '../types/investigation';
import { BatchExportWizard } from './BatchExportWizard';

interface Props {
  investigations: Investigation[];
  initialInvestigationId: string | null;
  activeUser: InvestigatorUser | null;
  refreshKey: number;
  onGlobalRefresh: () => void;
}

const WIZARD_STEPS = [
  '1. Investigation',
  '2. Recipient',
  '3. Template',
  '4. Findings & Evidence',
  '5. Maps & Timeline',
  '6. Redaction',
  '7. 27-Section Preview',
  '8. Approval',
  '9. Generate Package',
  '10. Disclosure Record',
];

export function ReportExportWizard({ investigations, initialInvestigationId, activeUser, refreshKey, onGlobalRefresh }: Props) {
  const [viewMode, setViewMode] = useState<'wizard' | 'jobs' | 'verify' | 'batch'>('wizard');
  const [step, setStep] = useState(1);

  const [profiles, setProfiles] = useState<RedactionProfile[]>([]);
  const [templates, setTemplates] = useState<any[]>([]);
  const [jobs, setJobs] = useState<ExportJob[]>([]);
  const [disclosures, setDisclosures] = useState<any[]>([]);
  const [referrals, setReferrals] = useState<any[]>([]);

  // Wizard configuration state
  const [invId, setInvId] = useState(initialInvestigationId || investigations[0]?.id || '');
  const [caseBundle, setCaseBundle] = useState<any>(null);
  const [recipientCategory, setRecipientCategory] = useState<'SAPS_HAWKS' | 'ABUSE_PROVIDER' | 'BANK_FIU' | 'PUBLIC_ADVISORY'>('SAPS_HAWKS');
  const [recipientName, setRecipientName] = useState('South African Police Service (SAPS) — Commercial Crime Unit / Hawks DPCI');
  const [agency, setAgency] = useState('South African Police Service (SAPS)');
  const [stationUnit, setStationUnit] = useState('Commercial Crime Investigation Unit');
  const [disclosurePurpose, setDisclosurePurpose] = useState('Evidence referral for law enforcement consideration under Cybercrimes Act 19 of 2020');
  const [templateName, setTemplateName] = useState('SAPS / Hawks Evidence Referral Package (27-Section Standard)');
  const [selectedFindingIds, setSelectedFindingIds] = useState<string[]>([]);
  const [selectedEvidenceIds, setSelectedEvidenceIds] = useState<string[]>([]);
  const [includeGraph, setIncludeGraph] = useState(true);
  const [includeTimeline, setIncludeTimeline] = useState(true);
  const [redactionProfileId, setRedactionProfileId] = useState('red-saps');
  const [format, setFormat] = useState<ExportJob['format']>('LE_ZIP');
  const [encryptionPassword, setEncryptionPassword] = useState('');

  // Created job in wizard
  const [activeJobId, setActiveJobId] = useState<string | null>(null);
  const [approvalComments, setApprovalComments] = useState('');
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Package verifier state
  const [verifyFile, setVerifyFile] = useState<File | null>(null);
  const [verifyJobId, setVerifyJobId] = useState('');
  const [verifyPassword, setVerifyPassword] = useState('');
  const [verifyResult, setVerifyResult] = useState<any>(null);

  async function loadMetaAndJobs() {
    try {
      const [metaRes, jobsRes] = await Promise.all([
        apiFetch<any>('/api/exports/meta'),
        apiFetch<any>('/api/exports/jobs'),
      ]);
      setProfiles(metaRes.redactionProfiles || []);
      setTemplates(metaRes.templates || []);
      setJobs(jobsRes.jobs || []);
      setDisclosures(jobsRes.disclosures || []);
      setReferrals(jobsRes.referrals || []);
    } catch (err: any) {
      setError(err.message);
    }
  }

  useEffect(() => {
    loadMetaAndJobs();
  }, [refreshKey]);

  useEffect(() => {
    if (initialInvestigationId) setInvId(initialInvestigationId);
  }, [initialInvestigationId]);

  useEffect(() => {
    if (!invId) return;
    apiFetch<any>(`/api/investigations/${invId}`)
      .then((res) => {
        setCaseBundle(res);
        setSelectedFindingIds((res.findings || []).map((f: any) => f.id));
        const ev = (res.evidence || []).filter((e: any) =>
          recipientCategory === 'ABUSE_PROVIDER' ? !e.is_sensitive && e.approved_for_takedown : e.approved_for_le
        );
        setSelectedEvidenceIds(ev.map((e: any) => e.id));
      })
      .catch(() => {});
  }, [invId, recipientCategory]);

  const activeJob = jobs.find((j) => j.id === activeJobId) || null;
  const activeProfile = profiles.find((p) => p.id === redactionProfileId) || null;

  async function handleSubmitForApproval() {
    setBusy(true);
    setError(null);
    setFeedback(null);
    try {
      const res = await apiFetch<{ id: string; export_ref: string }>('/api/exports/jobs', {
        method: 'POST',
        body: JSON.stringify({
          investigation_id: invId,
          recipient_category: recipientCategory,
          recipient_name: recipientName,
          template_name: templateName,
          format,
          redaction_profile_id: redactionProfileId,
          disclosure_purpose: disclosurePurpose,
          selectedFindingIds,
          selectedEvidenceIds,
          includeGraph,
          includeTimeline,
          agency,
          station_or_unit: stationUnit,
        }),
      });
      setActiveJobId(res.id);
      setFeedback(`Export request ${res.export_ref} created and queued for four-eyes reviewer approval.`);
      await loadMetaAndJobs();
      setStep(8);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleApproveJob(jobId: string, decision: 'APPROVED' | 'REJECTED') {
    setBusy(true);
    setError(null);
    setFeedback(null);
    try {
      await apiFetch(`/api/exports/jobs/${jobId}/approve`, {
        method: 'POST',
        body: JSON.stringify({ decision, comments: approvalComments }),
      });
      setFeedback(`Export job ${decision.toLowerCase()} by independent reviewer ${activeUser?.full_name}.`);
      await loadMetaAndJobs();
      onGlobalRefresh();
      if (decision === 'APPROVED' && jobId === activeJobId) setStep(9);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleGenerateArtifact(jobId: string) {
    setBusy(true);
    setError(null);
    setFeedback(null);
    try {
      const res = await apiFetch<{ export_ref: string; package_sha256: string; downloadUrl: string }>(
        `/api/exports/jobs/${jobId}/generate`,
        {
          method: 'POST',
          body: JSON.stringify({ encryptionPassword }),
        }
      );
      setFeedback(`Generated ${res.export_ref} (SHA-256: ${res.package_sha256.slice(0, 20)}...). Disclosure logged.`);
      await loadMetaAndJobs();
      onGlobalRefresh();
      if (jobId === activeJobId) setStep(10);
      await apiDownload(res.downloadUrl, `${res.export_ref}`);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyPackage(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setVerifyResult(null);
    try {
      const fd = new FormData();
      if (verifyFile) {
        fd.append('package', verifyFile);
      } else if (verifyJobId) {
        fd.append('exportJobId', verifyJobId);
      } else {
        throw new Error('Select an exported job or upload a .zip / .zip.enc package to verify.');
      }
      if (verifyPassword.trim()) fd.append('decryptionPassword', verifyPassword.trim());
      const res = await apiFetch<any>('/api/exports/verify', { method: 'POST', body: fd });
      setVerifyResult(res);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="p-6 max-w-[1440px] mx-auto space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-slate-200 pb-5">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 tracking-tight">SAPS / Hawks Evidence Referral &amp; Report Export Studio</h1>
          <p className="text-sm text-slate-600 mt-1">
            Guided 10-step disclosure workflow generating 27-section referrals, DOCX/PDF/HTML reports, SHA-256 sealed Law Enforcement ZIP packages, and package integrity verification.
          </p>
        </div>
        <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg">
          {[
            { id: 'wizard', label: '10-Step Export Wizard' },
            { id: 'batch', label: 'Batch Export Dossier' },
            { id: 'jobs', label: `Approvals & Disclosures (${jobs.length})` },
            { id: 'verify', label: 'Package Integrity Verifier' },
          ].map((m) => (
            <button
              key={m.id}
              onClick={() => setViewMode(m.id as any)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap cursor-pointer ${
                viewMode === m.id ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {m.label}
            </button>
          ))}
        </div>
      </div>

      {/* Evidentiary Legal Safeguard Notice */}
      <div className="bg-amber-50 border border-amber-200 rounded-lg p-3.5 flex items-start gap-2.5 text-xs text-amber-950">
        <ShieldAlert className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
        <span>
          SA Shield evidence referral packages are structured for South African law enforcement consideration. They are <strong>not official SAPS forms</strong>, do not guarantee evidentiary admissibility, and never auto-generate sworn affidavits or signatures on behalf of another person. Four-eyes independent reviewer approval is enforced before export.
        </span>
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

      {/* BATCH EXPORT DOSSIER MODE */}
      {viewMode === 'batch' && (
        <BatchExportWizard
          investigations={investigations}
          activeUser={activeUser}
          onGlobalRefresh={onGlobalRefresh}
        />
      )}

      {/* MODE 1: 10-STEP GUIDED EXPORT WIZARD */}
      {viewMode === 'wizard' && (
        <div className="space-y-5">
          {/* Stepper Strip */}
          <div className="bg-white border border-slate-200 rounded-lg p-3 flex flex-wrap gap-1.5">
            {WIZARD_STEPS.map((lbl, idx) => {
              const s = idx + 1;
              return (
                <button
                  key={lbl}
                  onClick={() => setStep(s)}
                  className={`px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    step === s
                      ? 'bg-[#0F2942] text-white'
                      : step > s
                      ? 'bg-emerald-50 text-emerald-800 border border-emerald-200'
                      : 'bg-slate-50 text-slate-600 hover:bg-slate-100'
                  }`}
                >
                  {lbl}
                </button>
              );
            })}
          </div>

          <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-5 text-sm">
            {step === 1 && (
              <div className="space-y-4">
                <h2 className="text-base font-semibold text-slate-900">Step 1: Select Investigation</h2>
                <select value={invId} onChange={(e) => setInvId(e.target.value)} className="w-full max-w-2xl px-3 py-2 text-sm border border-slate-300 rounded-md bg-white">
                  {investigations.map((inv) => (
                    <option key={inv.id} value={inv.id}>
                      {inv.case_ref} — {inv.title} ({inv.confidentiality})
                    </option>
                  ))}
                </select>
                {caseBundle?.investigation && (
                  <div className="p-4 bg-slate-50 border border-slate-200 rounded-md text-xs space-y-1 max-w-2xl">
                    <div className="font-mono font-semibold text-slate-900">
                      {caseBundle.investigation.case_ref} · CAS: {caseBundle.investigation.saps_cas_number || 'Not recorded'}
                    </div>
                    <div className="text-slate-600">{caseBundle.investigation.summary}</div>
                    <div className="font-mono text-slate-700 pt-1">
                      Entities: {caseBundle.entities?.length} · Relationships: {caseBundle.relationships?.length} · Evidence: {caseBundle.evidence?.length} · Findings: {caseBundle.findings?.length}
                    </div>
                  </div>
                )}
              </div>
            )}

            {step === 2 && (
              <div className="space-y-4 max-w-2xl">
                <h2 className="text-base font-semibold text-slate-900">Step 2: Select Recipient Category &amp; Disclosure Purpose</h2>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                  {[
                    { id: 'SAPS_HAWKS', title: 'SAPS / Hawks (DPCI)', desc: 'South African law enforcement evidence referral', profile: 'red-saps' },
                    { id: 'ABUSE_PROVIDER', title: 'Hosting / Registrar / CDN', desc: 'POPIA-minimised infrastructure abuse report', profile: 'red-provider' },
                    { id: 'BANK_FIU', title: 'Bank Fraud Desk / FIC', desc: 'Mule account & verified financial loss briefing', profile: 'red-bank' },
                    { id: 'PUBLIC_ADVISORY', title: 'Industry / Public Advisory', desc: 'Maximum POPIA redaction (TLP:CLEAR)', profile: 'red-public' },
                  ].map((opt) => (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => {
                        setRecipientCategory(opt.id as any);
                        setRedactionProfileId(opt.profile);
                        setRecipientName(opt.title);
                      }}
                      className={`p-3.5 text-left rounded-md border transition-colors cursor-pointer ${
                        recipientCategory === opt.id ? 'border-[#0F2942] bg-blue-50/50' : 'border-slate-200 hover:bg-slate-50'
                      }`}
                    >
                      <div className="font-semibold text-slate-900">{opt.title}</div>
                      <div className="text-slate-500 mt-0.5">{opt.desc}</div>
                    </button>
                  ))}
                </div>
                <div className="space-y-3 text-xs">
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">Recipient Organisation / Unit</label>
                    <input value={recipientName} onChange={(e) => setRecipientName(e.target.value)} className="w-full px-3 py-2 border border-slate-300 rounded-md" />
                  </div>
                  {recipientCategory === 'SAPS_HAWKS' && (
                    <div className="grid grid-cols-2 gap-3">
                      <div>
                        <label className="block font-semibold text-slate-700 mb-1">Law Enforcement Agency</label>
                        <input value={agency} onChange={(e) => setAgency(e.target.value)} className="w-full px-3 py-2 border border-slate-300 rounded-md" />
                      </div>
                      <div>
                        <label className="block font-semibold text-slate-700 mb-1">Station / Specialist Unit</label>
                        <input value={stationUnit} onChange={(e) => setStationUnit(e.target.value)} className="w-full px-3 py-2 border border-slate-300 rounded-md" />
                      </div>
                    </div>
                  )}
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">Recorded Disclosure Purpose</label>
                    <input value={disclosurePurpose} onChange={(e) => setDisclosurePurpose(e.target.value)} className="w-full px-3 py-2 border border-slate-300 rounded-md" />
                  </div>
                </div>
              </div>
            )}

            {step === 3 && (
              <div className="space-y-4 max-w-2xl">
                <h2 className="text-base font-semibold text-slate-900">Step 3: Select Report Template &amp; Package Format</h2>
                <div className="space-y-2.5 text-xs">
                  {templates.map((tpl) => (
                    <label key={tpl.id} className={`block p-3.5 border rounded-md cursor-pointer ${templateName === tpl.name ? 'border-[#0F2942] bg-blue-50/40' : 'border-slate-200'}`}>
                      <div className="flex items-center gap-2">
                        <input type="radio" checked={templateName === tpl.name} onChange={() => setTemplateName(tpl.name)} />
                        <span className="font-semibold text-slate-900">{tpl.name}</span>
                      </div>
                      <p className="text-slate-600 mt-1 ml-5">{tpl.description}</p>
                    </label>
                  ))}
                </div>
                <div className="pt-2">
                  <label className="block text-xs font-semibold text-slate-700 mb-1.5">Export Deliverable Format</label>
                  <select value={format} onChange={(e) => setFormat(e.target.value as ExportJob['format'])} className="w-full px-3 py-2 text-xs border border-slate-300 rounded-md bg-white">
                    <option value="LE_ZIP">Law Enforcement Structured ZIP Package (00-READ-ME.pdf through manifest.json + SHA256SUMS.txt)</option>
                    <option value="LE_ZIP_ENCRYPTED">Encrypted Law Enforcement ZIP Package (AES-256-GCM .zip.enc, Out-of-Band Key)</option>
                    <option value="PDF">Standalone 27-Section PDF Report + Landscape Graph Appendix</option>
                    <option value="DOCX">Editable Microsoft Word Referral Draft (.docx)</option>
                    <option value="HTML">Sanitised Interactive HTML Dossier (.html)</option>
                  </select>
                </div>
              </div>
            )}

            {step === 4 && (
              <div className="space-y-4">
                <h2 className="text-base font-semibold text-slate-900">Step 4: Select Approved Findings &amp; Evidence</h2>
                <p className="text-xs text-slate-500">Only evidence specifically selected and approved for this recipient will be included in the package. Originals and redacted derivatives are separated in `11-Digital-Evidence/`.</p>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-5 text-xs">
                  <div className="border border-slate-200 rounded-md p-4 space-y-2">
                    <h3 className="font-semibold text-slate-900">Findings ({selectedFindingIds.length}/{caseBundle?.findings?.length || 0})</h3>
                    {(caseBundle?.findings || []).map((f: any) => (
                      <label key={f.id} className="flex items-start gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={selectedFindingIds.includes(f.id)}
                          onChange={(e) =>
                            setSelectedFindingIds((prev) => (e.target.checked ? [...prev, f.id] : prev.filter((x) => x !== f.id)))
                          }
                        />
                        <span>
                          <span className="font-mono font-semibold">{f.finding_ref}</span> [{f.classification}]: {f.title}
                        </span>
                      </label>
                    ))}
                  </div>
                  <div className="border border-slate-200 rounded-md p-4 space-y-2">
                    <h3 className="font-semibold text-slate-900">Evidence Vault Items ({selectedEvidenceIds.length}/{caseBundle?.evidence?.length || 0})</h3>
                    {(caseBundle?.evidence || []).map((ev: any) => (
                      <label key={ev.id} className="flex items-start gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={selectedEvidenceIds.includes(ev.id)}
                          onChange={(e) =>
                            setSelectedEvidenceIds((prev) => (e.target.checked ? [...prev, ev.id] : prev.filter((x) => x !== ev.id)))
                          }
                        />
                        <span>
                          <span className="font-mono font-semibold">{ev.evidence_ref}</span> ({ev.is_redacted_derivative ? 'Derivative' : 'Original'}
                          {ev.is_sensitive ? ' · SENSITIVE' : ''}): {ev.title}
                        </span>
                      </label>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {step === 5 && (
              <div className="space-y-4 max-w-2xl text-xs">
                <h2 className="text-base font-semibold text-slate-900">Step 5: Select Investigation Maps &amp; Chronological Timeline</h2>
                <label className="flex items-start gap-3 p-3.5 border border-slate-200 rounded-md cursor-pointer">
                  <input type="checkbox" checked={includeGraph} onChange={(e) => setIncludeGraph(e.target.checked)} className="mt-0.5" />
                  <div>
                    <div className="font-semibold text-slate-900">Embed Investigation Relationship Map (Landscape Appendix + SVG + GraphML + STIX 2.1)</div>
                    <div className="text-slate-500 mt-0.5">Includes legend, case reference, confidence classifications, and generation timestamp.</div>
                  </div>
                </label>
                <label className="flex items-start gap-3 p-3.5 border border-slate-200 rounded-md cursor-pointer">
                  <input type="checkbox" checked={includeTimeline} onChange={(e) => setIncludeTimeline(e.target.checked)} className="mt-0.5" />
                  <div>
                    <div className="font-semibold text-slate-900">Include Chronological Incident Timeline (03-Incident-Timeline.pdf)</div>
                    <div className="text-slate-500 mt-0.5">{caseBundle?.timeline?.length || 0} timestamped events across infrastructure, communication, financial, and custody tracks.</div>
                  </div>
                </label>
              </div>
            )}

            {step === 6 && (
              <div className="space-y-4 max-w-2xl text-xs">
                <h2 className="text-base font-semibold text-slate-900">Step 6: Apply Server-Side POPIA Redaction &amp; Disclosure Rules</h2>
                <p className="text-slate-600">Redacted fields are removed from the underlying PDF, DOCX, HTML, JSON, GraphML, STIX, and CSV data on the server prior to archive assembly.</p>
                <div className="space-y-2.5">
                  {profiles.map((p) => (
                    <label key={p.id} className={`block p-3.5 border rounded-md cursor-pointer ${redactionProfileId === p.id ? 'border-[#0F2942] bg-blue-50/40' : 'border-slate-200'}`}>
                      <div className="flex items-center gap-2">
                        <input type="radio" checked={redactionProfileId === p.id} onChange={() => setRedactionProfileId(p.id)} />
                        <span className="font-semibold text-slate-900">{p.name}</span>
                      </div>
                      <p className="text-slate-600 mt-1 ml-5">{p.description}</p>
                      <div className="mt-1.5 ml-5 font-mono text-[11px] text-slate-500">
                        Mask Victim ID: {p.mask_victim_identity ? 'YES' : 'NO'} · Mask Contact: {p.mask_victim_contact ? 'YES' : 'NO'} · Mask Banks: {p.mask_bank_accounts ? 'YES' : 'NO'} · Strip Notes: {p.strip_internal_notes ? 'YES' : 'NO'}
                      </div>
                    </label>
                  ))}
                </div>
              </div>
            )}

            {step === 7 && (
              <div className="space-y-4 text-xs">
                <h2 className="text-base font-semibold text-slate-900">Step 7: Complete 27-Section Referral &amp; Package Structure Preview</h2>
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                  <div className="border border-slate-200 rounded-md p-4 space-y-1.5 bg-slate-50">
                    <h3 className="font-semibold text-slate-900 mb-2">27-Section SAPS / Hawks Dossier Outline</h3>
                    {[
                      '1. SA Shield branded cover page',
                      '2. Confidentiality classification',
                      `3. Investigation reference (${caseBundle?.investigation?.case_ref || ''})`,
                      `4. SAPS CAS number (${caseBundle?.investigation?.saps_cas_number || 'Not recorded'})`,
                      `5. Investigating officer (${caseBundle?.investigation?.investigating_officer || 'Unassigned'})`,
                      `6. Reporting person details (${activeProfile?.mask_victim_identity ? 'REDACTED' : 'Authorised'})`,
                      '7. Executive case summary',
                      '8. Suspected nature of the offence',
                      '9. Incident description',
                      '10. Victim statement (non-sworn account)',
                      `11. Chronological timeline (${caseBundle?.timeline?.length || 0} events)`,
                      `12. Reported (R${Number(caseBundle?.investigation?.reported_loss_zar || 0).toLocaleString()}) & Verified (R${Number(caseBundle?.investigation?.verified_loss_zar || 0).toLocaleString()}) losses`,
                      `13. Technical findings (${selectedFindingIds.length} selected — Allegations vs Verified Observations separated)`,
                      '14–16. Digital infrastructure, communications & financial records',
                      '17–18. Relationship mapping diagrams & authorised related cases',
                      `19–21. Evidence register (${selectedEvidenceIds.length} items), chain of custody & SHA-256 verification`,
                      '22–24. Actions taken, outstanding questions & limitations',
                      '25–27. Manual investigator declaration, four-eyes reviewer approval & landscape appendices',
                    ].map((line) => (
                      <div key={line} className="text-slate-700">{line}</div>
                    ))}
                  </div>
                  <div className="border border-slate-200 rounded-md p-4 space-y-1.5">
                    <h3 className="font-semibold text-slate-900 mb-2">Law Enforcement ZIP Archive Structure</h3>
                    <pre className="font-mono text-[11px] text-slate-700 leading-relaxed whitespace-pre-wrap">{`00-READ-ME.pdf
01-Investigation-Report.pdf
02-Executive-Summary.pdf
03-Incident-Timeline.pdf
04-Evidence-Register.csv
05-Chain-of-Custody.pdf
06-Indicators-of-Compromise.csv
07-Relationship-Map.pdf
08-Financial-Transactions.csv
09-Victim-Statement.pdf
10-External-Correspondence/
11-Digital-Evidence/ORIGINALS/ & REDACTED-DERIVATIVES/
12-Technical-Analysis/technical-findings.json
13-Investigation-Graphs/ (JSON, GraphML, STIX 2.1, SVG, CSV, HTML)
14-Integrity-Verification/verification-instructions.txt
SHA256SUMS.txt
manifest.json`}</pre>
                  </div>
                </div>
                <div className="pt-2">
                  <button
                    onClick={handleSubmitForApproval}
                    disabled={busy}
                    className="px-5 py-2.5 text-xs font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-md cursor-pointer"
                  >
                    {busy ? 'Creating Export Request...' : 'Proceed to Step 8: Request Independent Reviewer Approval'}
                  </button>
                </div>
              </div>
            )}

            {step === 8 && (
              <div className="space-y-4 max-w-2xl text-xs">
                <h2 className="text-base font-semibold text-slate-900">Step 8: Four-Eyes Reviewer Approval</h2>
                {!activeJob ? (
                  <p className="text-slate-600">Complete Steps 1–7 and submit an export request, or select a pending job from the Approvals &amp; Disclosures tab.</p>
                ) : (
                  <div className="p-4 border border-slate-200 rounded-md space-y-3">
                    <div className="font-mono font-semibold text-slate-900">
                      {activeJob.export_ref} · Status: {activeJob.status} · Format: {activeJob.format}
                    </div>
                    <p className="text-slate-600">
                      Prepared by: <strong>{activeJob.created_by_name}</strong> · Active session: <strong>{activeUser?.full_name} ({activeUser?.role})</strong>
                    </p>
                    {activeJob.created_by === activeUser?.id && activeJob.status === 'PENDING_APPROVAL' && (
                      <div className="p-3 bg-amber-50 border border-amber-200 rounded text-amber-950">
                        Four-eyes policy active: Switch to <strong>Naledi Khumalo (Senior Reviewer)</strong> in the left sidebar Role Switcher to grant independent approval for this disclosure.
                      </div>
                    )}
                    {activeJob.status === 'PENDING_APPROVAL' && (
                      <>
                        <input
                          value={approvalComments}
                          onChange={(e) => setApprovalComments(e.target.value)}
                          placeholder="Reviewer verification notes..."
                          className="w-full px-3 py-2 border border-slate-300 rounded-md"
                        />
                        <div className="flex gap-2">
                          <button
                            onClick={() => handleApproveJob(activeJob.id, 'APPROVED')}
                            disabled={busy}
                            className="px-4 py-2 font-medium text-white bg-emerald-700 hover:bg-emerald-800 rounded-md cursor-pointer"
                          >
                            Grant Independent Approval
                          </button>
                          <button
                            onClick={() => handleApproveJob(activeJob.id, 'REJECTED')}
                            disabled={busy}
                            className="px-4 py-2 font-medium text-red-700 bg-white border border-red-300 hover:bg-red-50 rounded-md cursor-pointer"
                          >
                            Reject Disclosure
                          </button>
                        </div>
                      </>
                    )}
                    {activeJob.status === 'APPROVED' && (
                      <div className="text-emerald-700 font-semibold flex items-center gap-1.5">
                        <CheckCircle2 className="w-4 h-4" /> Approved by {activeJob.approved_by_name}. Ready for Step 9 generation.
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            {step === 9 && (
              <div className="space-y-4 max-w-2xl text-xs">
                <h2 className="text-base font-semibold text-slate-900">Step 9: Generate Approved Export Package</h2>
                {!activeJob ? (
                  <p className="text-slate-600">No active approved job selected.</p>
                ) : (
                  <div className="p-4 border border-slate-200 rounded-md space-y-3">
                    <div className="font-mono font-semibold text-slate-900">
                      {activeJob.export_ref} · {activeJob.format} · Approved by {activeJob.approved_by_name || 'Pending'}
                    </div>
                    {activeJob.format === 'LE_ZIP_ENCRYPTED' && (
                      <div className="space-y-1.5">
                        <label className="block font-semibold text-slate-700 flex items-center gap-1.5">
                          <Lock className="w-3.5 h-3.5" /> AES-256-GCM Encryption Passphrase (Communicate via Separate Approved Channel) *
                        </label>
                        <input
                          type="password"
                          value={encryptionPassword}
                          onChange={(e) => setEncryptionPassword(e.target.value)}
                          placeholder="Minimum 6 characters..."
                          className="w-full px-3 py-2 border border-slate-300 rounded-md font-mono"
                        />
                      </div>
                    )}
                    <button
                      onClick={() => handleGenerateArtifact(activeJob.id)}
                      disabled={busy || (activeJob.status !== 'APPROVED' && activeJob.status !== 'EXPORTED')}
                      className="inline-flex items-center gap-2 px-5 py-2.5 font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-md disabled:opacity-50 cursor-pointer"
                    >
                      <FileArchive className="w-4 h-4" />
                      {busy ? 'Building & Hashing Package...' : `Generate & Download ${activeJob.format}`}
                    </button>
                  </div>
                )}
              </div>
            )}

            {step === 10 && (
              <div className="space-y-4 max-w-2xl text-xs">
                <h2 className="text-base font-semibold text-slate-900">Step 10: Disclosure Recorded &amp; Verified</h2>
                {activeJob?.package_sha256 ? (
                  <div className="p-4 bg-emerald-50 border border-emerald-200 rounded-md space-y-2 text-emerald-950">
                    <div className="font-semibold flex items-center gap-1.5">
                      <CheckCircle2 className="w-4 h-4" /> Approved Disclosure Sealed &amp; Recorded
                    </div>
                    <div className="font-mono">Export Ref: {activeJob.export_ref}</div>
                    <div className="font-mono break-all">Package SHA-256: {activeJob.package_sha256}</div>
                    <div className="pt-2 flex gap-2">
                      <button
                        onClick={() => apiDownload(`/api/exports/jobs/${activeJob.id}/download`, activeJob.export_ref)}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-white border border-emerald-300 rounded font-medium cursor-pointer"
                      >
                        <Download className="w-3.5 h-3.5" /> Re-download Package
                      </button>
                      <button
                        onClick={() => {
                          setVerifyJobId(activeJob.id);
                          setViewMode('verify');
                        }}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-[#0F2942] text-white rounded font-medium cursor-pointer"
                      >
                        <ShieldCheck className="w-3.5 h-3.5" /> Verify Package Integrity
                      </button>
                    </div>
                  </div>
                ) : (
                  <p className="text-slate-600">Generate the approved package in Step 9 to record the external disclosure and SHA-256 package digest.</p>
                )}
              </div>
            )}

            {/* Wizard Step Navigation */}
            <div className="flex items-center justify-between pt-4 border-t border-slate-200">
              <button
                type="button"
                disabled={step === 1}
                onClick={() => setStep((s) => Math.max(1, s - 1))}
                className="px-4 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md disabled:opacity-40 cursor-pointer"
              >
                Previous Step
              </button>
              <span className="text-xs font-mono text-slate-500">Step {step} of 10</span>
              <button
                type="button"
                disabled={step === 10}
                onClick={() => setStep((s) => Math.min(10, s + 1))}
                className="px-4 py-2 text-xs font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-md disabled:opacity-40 cursor-pointer"
              >
                Next Step
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MODE 2: APPROVALS, EXPORTS & LAW ENFORCEMENT REFERRAL REGISTER */}
      {viewMode === 'jobs' && (
        <div className="space-y-6">
          <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200">
              <h2 className="text-sm font-semibold text-slate-900">Export Jobs &amp; Four-Eyes Approval Queue ({jobs.length})</h2>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="bg-slate-50 border-b border-slate-200 text-slate-600 font-semibold">
                    <th className="py-2.5 px-4">Export Ref</th>
                    <th className="py-2.5 px-4">Case &amp; Recipient</th>
                    <th className="py-2.5 px-4">Format &amp; Status</th>
                    <th className="py-2.5 px-4">Approver &amp; SHA-256</th>
                    <th className="py-2.5 px-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {jobs.map((j) => (
                    <tr key={j.id}>
                      <td className="py-3 px-4 font-mono font-semibold text-slate-900 whitespace-nowrap">{j.export_ref}</td>
                      <td className="py-3 px-4">
                        <div className="font-mono font-semibold text-blue-700">{j.case_ref}</div>
                        <div className="text-slate-700">{j.recipient_name}</div>
                      </td>
                      <td className="py-3 px-4 font-mono whitespace-nowrap">
                        <div>{j.format}</div>
                        <div className={j.status === 'EXPORTED' || j.status === 'APPROVED' ? 'text-emerald-700 font-semibold' : 'text-amber-700 font-semibold'}>
                          {j.status}
                        </div>
                      </td>
                      <td className="py-3 px-4">
                        <div>Prep: {j.created_by_name} · Rev: {j.approved_by_name || 'Pending'}</div>
                        {j.package_sha256 && <div className="font-mono text-[11px] text-slate-500">{j.package_sha256.slice(0, 22)}...</div>}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap space-x-1.5">
                        {j.status === 'PENDING_APPROVAL' && (
                          <button
                            onClick={() => handleApproveJob(j.id, 'APPROVED')}
                            className="px-2.5 py-1 bg-emerald-700 text-white rounded text-xs font-medium cursor-pointer"
                          >
                            Approve
                          </button>
                        )}
                        {j.status === 'APPROVED' && (
                          <button
                            onClick={() => handleGenerateArtifact(j.id)}
                            className="px-2.5 py-1 bg-[#0F2942] text-white rounded text-xs font-medium cursor-pointer"
                          >
                            Generate
                          </button>
                        )}
                        {j.status === 'EXPORTED' && (
                          <button
                            onClick={() => apiDownload(`/api/exports/jobs/${j.id}/download`, j.export_ref)}
                            className="px-2.5 py-1 bg-white border border-slate-300 text-slate-800 rounded text-xs font-medium cursor-pointer"
                          >
                            Download
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                  {jobs.length === 0 && (
                    <tr><td colSpan={5} className="py-8 text-center text-slate-500">No export jobs created yet. Use the 10-Step Export Wizard to prepare a package.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-200 flex items-center gap-2">
                <Scale className="w-4 h-4 text-[#0F2942]" />
                <h2 className="text-sm font-semibold text-slate-900">Law Enforcement Referrals Register ({referrals.length})</h2>
              </div>
              <div className="divide-y divide-slate-100 text-xs">
                {referrals.map((r) => (
                  <div key={r.id} className="p-4 space-y-0.5">
                    <div className="font-mono font-semibold text-slate-900">{r.referral_ref} · {r.case_ref} · {r.status}</div>
                    <div className="text-slate-700">{r.agency} — {r.station_or_unit}</div>
                    <div className="font-mono text-slate-500">CAS: {r.saps_cas_number || 'Pending'} · IO: {r.investigating_officer || 'Unassigned'}</div>
                  </div>
                ))}
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-200">
                <h2 className="text-sm font-semibold text-slate-900">Recorded External Disclosures ({disclosures.length})</h2>
              </div>
              <div className="divide-y divide-slate-100 text-xs">
                {disclosures.map((d) => (
                  <div key={d.id} className="p-4 space-y-0.5">
                    <div className="font-mono font-semibold text-slate-900">{d.export_ref} · {d.case_ref}</div>
                    <div className="text-slate-700">{d.recipient_name} — {d.disclosure_purpose}</div>
                    <div className="font-mono text-[11px] text-slate-500">By {d.disclosed_by_name} · SHA-256: {String(d.package_sha256).slice(0, 20)}...</div>
                  </div>
                ))}
                {disclosures.length === 0 && (
                  <div className="p-6 text-center text-slate-500">No external disclosures recorded yet.</div>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* MODE 3: PACKAGE INTEGRITY VERIFIER */}
      {viewMode === 'verify' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <form onSubmit={handleVerifyPackage} className="lg:col-span-5 bg-white border border-slate-200 rounded-lg p-5 space-y-4 text-xs">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-[#0F2942]" />
              <h2 className="text-sm font-semibold text-slate-900">Verify Law Enforcement Package Integrity</h2>
            </div>
            <p className="text-slate-600">
              Recomputes SHA-256 digests of every file inside an exported Law Enforcement ZIP (or AES-256-GCM `.zip.enc`) and validates them against `manifest.json`.
            </p>
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Verify Stored Export Job</label>
              <select value={verifyJobId} onChange={(e) => setVerifyJobId(e.target.value)} className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white">
                <option value="">Select exported ZIP job...</option>
                {jobs.filter((j) => j.status === 'EXPORTED' && (j.format === 'LE_ZIP' || j.format === 'LE_ZIP_ENCRYPTED')).map((j) => (
                  <option key={j.id} value={j.id}>{j.export_ref} ({j.format}) — {j.case_ref}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Or Upload Package File (.zip / .zip.enc)</label>
              <input type="file" onChange={(e) => setVerifyFile(e.target.files?.[0] || null)} className="w-full text-xs text-slate-600 file:mr-3 file:py-1.5 file:px-3 file:rounded file:border file:border-slate-300 file:bg-slate-50" />
            </div>
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Decryption Passphrase (If AES-256-GCM Encrypted)</label>
              <input type="password" value={verifyPassword} onChange={(e) => setVerifyPassword(e.target.value)} placeholder="Leave blank for unencrypted ZIP" className="w-full px-3 py-2 border border-slate-300 rounded-md font-mono" />
            </div>
            <button disabled={busy} type="submit" className="w-full inline-flex items-center justify-center gap-1.5 py-2 font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-md cursor-pointer">
              <Upload className="w-3.5 h-3.5" />
              {busy ? 'Verifying SHA-256 Digests...' : 'Run Cryptographic Verification'}
            </button>
          </form>

          <div className="lg:col-span-7 bg-white border border-slate-200 rounded-lg p-5 text-xs">
            <h3 className="text-sm font-semibold text-slate-900 mb-3">Verification Report</h3>
            {!verifyResult ? (
              <p className="text-slate-500">Select an exported ZIP package or upload a `.zip` / `.zip.enc` archive to validate its manifest integrity.</p>
            ) : (
              <div className="space-y-3">
                <div className={`p-3.5 rounded-md border font-semibold ${verifyResult.valid ? 'bg-emerald-50 border-emerald-200 text-emerald-900' : 'bg-red-50 border-red-200 text-red-900'}`}>
                  {verifyResult.valid
                    ? `INTEGRITY VERIFIED — ${verifyResult.passedFiles}/${verifyResult.totalFilesChecked} packaged files match manifest SHA-256 digests.`
                    : verifyResult.error || `VERIFICATION FAILED — ${verifyResult.failedFiles?.length || 0} discrepancy(ies) detected.`}
                </div>
                <div className="grid grid-cols-2 gap-3 font-mono bg-slate-50 p-3 rounded border border-slate-200">
                  <div>Export Ref: {verifyResult.exportRef || 'N/A'}</div>
                  <div>Case Ref: {verifyResult.caseRef || 'N/A'}</div>
                  <div>Encrypted: {verifyResult.isEncrypted ? 'Yes (AES-256-GCM)' : 'No'}</div>
                  <div>Verified Files: {verifyResult.passedFiles}/{verifyResult.totalFilesChecked}</div>
                  <div className="col-span-2 break-all text-[11px] text-slate-600">Archive SHA-256: {verifyResult.packageSha256}</div>
                </div>
                {verifyResult.failedFiles?.length > 0 && (
                  <div className="space-y-1">
                    <p className="font-semibold text-red-800">Discrepancies:</p>
                    {verifyResult.failedFiles.map((f: any, idx: number) => (
                      <div key={idx} className="font-mono text-red-700">{f.path}: {f.reason}</div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

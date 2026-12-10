import { CheckCircle2, Download, Eye, FileArchive, FileText, Scale, ShieldAlert, X } from 'lucide-react';
import React, { useState } from 'react';
import { apiDownload, apiFetch } from '../lib/api';
import { ExportJob, Investigation, InvestigatorUser } from '../types/investigation';

interface ExportPreset {
  id: string;
  label: string;
  recipientCategory: 'SAPS_HAWKS' | 'ABUSE_PROVIDER' | 'BANK_FIU' | 'INTERNAL_REVIEW' | 'PUBLIC_ADVISORY';
  defaultProfile: string;
  defaultFormat: 'PDF' | 'DOCX' | 'HTML' | 'LE_ZIP' | 'MD' | 'CSV' | 'JSON' | 'EVIDENCE_ZIP' | 'COMPLETE_ZIP' | 'SVG';
  description: string;
  lawEnforcementNotice?: boolean;
}

const INVESTIGATION_EXPORT_CATALOG: ExportPreset[] = [
  { id: 'full-report', label: 'Full Cybercrime Investigation Report', recipientCategory: 'INTERNAL_REVIEW', defaultProfile: 'red-saps', defaultFormat: 'PDF', description: 'Complete structured case report with findings, indicators, timeline, and evidence register.' },
  { id: 'saps-pkg', label: 'SAPS Evidence Referral Package', recipientCategory: 'SAPS_HAWKS', defaultProfile: 'red-saps', defaultFormat: 'LE_ZIP', description: '27-section SA Shield referral package + SHA-256 manifest + evidence annexures (not an official SAPS form).', lawEnforcementNotice: true },
  { id: 'hawks-pkg', label: 'Hawks (DPCI) Referral Package', recipientCategory: 'SAPS_HAWKS', defaultProfile: 'red-saps', defaultFormat: 'LE_ZIP', description: 'Priority cybercrime referral ZIP with financial impact & evidence chain (SA Shield referral document).', lawEnforcementNotice: true },
  { id: 'registrar-td', label: 'Domain Registrar Takedown Request', recipientCategory: 'ABUSE_PROVIDER', defaultProfile: 'red-provider', defaultFormat: 'PDF', description: 'POPIA-minimised registrar suspension notice containing only domains, DNS, and technical observations.' },
  { id: 'hosting-abuse', label: 'Hosting Provider Abuse Complaint', recipientCategory: 'ABUSE_PROVIDER', defaultProfile: 'red-provider', defaultFormat: 'PDF', description: 'IP/ASN malicious hosting abuse briefing stripped of victim PII.' },
  { id: 'cdn-phish', label: 'CDN Phishing Complaint', recipientCategory: 'ABUSE_PROVIDER', defaultProfile: 'red-provider', defaultFormat: 'MD', description: 'Targeted reverse-proxy/CDN phishing complaint with observed URLs and timestamps.' },
  { id: 'telecom-smish', label: 'Telecommunications Provider Smishing Report', recipientCategory: 'ABUSE_PROVIDER', defaultProfile: 'red-provider', defaultFormat: 'PDF', description: 'SMS sender ID / MSISDN smishing report for mobile network operators.' },
  { id: 'bank-fraud', label: 'Bank Fraud Referral', recipientCategory: 'BANK_FIU', defaultProfile: 'red-bank', defaultFormat: 'DOCX', description: 'Mule bank account & verified EFT loss referral for South African bank fraud desks.' },
  { id: 'crypto-fraud', label: 'Cryptocurrency Exchange Fraud Referral', recipientCategory: 'BANK_FIU', defaultProfile: 'red-bank', defaultFormat: 'JSON', description: 'Wallet cluster & on-chain transaction trace package for CASP/VASP compliance teams.' },
  { id: 'brand-impers', label: 'Brand Impersonation Notification', recipientCategory: 'ABUSE_PROVIDER', defaultProfile: 'red-provider', defaultFormat: 'HTML', description: 'Executive notification to impersonated organisation detailing spoofed domains & lures.' },
  { id: 'victim-summary', label: 'Victim Investigation Summary', recipientCategory: 'INTERNAL_REVIEW', defaultProfile: 'red-bank', defaultFormat: 'PDF', description: 'Plain-language case progress and CAS reference summary for the reporting victim.' },
  { id: 'public-advisory', label: 'Public Cybercrime Advisory', recipientCategory: 'PUBLIC_ADVISORY', defaultProfile: 'red-public', defaultFormat: 'MD', description: 'TLP:CLEAR public warning with maximum POPIA redaction of all personal & bank data.' },
  { id: 'evidence-zip', label: 'Evidence-Only Archive (ZIP + SHA-256)', recipientCategory: 'SAPS_HAWKS', defaultProfile: 'red-saps', defaultFormat: 'EVIDENCE_ZIP', description: 'Sealed evidence artifacts + manifest.json + SHA256SUMS.txt exclusively for this investigation.' },
  { id: 'graph-map', label: 'Investigation Relationship Map', recipientCategory: 'INTERNAL_REVIEW', defaultProfile: 'red-provider', defaultFormat: 'SVG', description: 'POPIA-sanitised vector relationship map with edge legend and non-attribution notice.' },
  { id: 'complete-zip', label: 'Complete Investigation Archive (ZIP)', recipientCategory: 'INTERNAL_REVIEW', defaultProfile: 'red-saps', defaultFormat: 'COMPLETE_ZIP', description: 'Full case bundle: Markdown report, JSON model, CSV registers, SVG graph, evidence files, and SHA-256 manifest.' },
];

export function WorkspaceExportCentre({
  investigation,
  exportsList,
  relatedCount,
  activeUser,
  onRefresh,
  onNotify,
}: {
  investigation: Investigation;
  exportsList: ExportJob[];
  relatedCount: number;
  activeUser: InvestigatorUser | null;
  onRefresh: () => void;
  onNotify: (msg: string) => void;
}) {
  const [selectedPresetId, setSelectedPresetId] = useState<string>('saps-pkg');
  const [recipientName, setRecipientName] = useState('SAPS Commercial Crime Unit');
  const [redactionProfileId, setRedactionProfileId] = useState('red-saps');
  const [outputFormat, setOutputFormat] = useState<string>('LE_ZIP');
  const [includeRelated, setIncludeRelated] = useState(false);
  const [previewHtml, setPreviewHtml] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [customNotes, setCustomNotes] = useState(
    'Executive Investigator Note: Victim-side artifact intake and passive OSINT correlation confirm coordinated lure infrastructure routing funds to domestic commercial bank mule accounts. Recommend immediate Section 205 CPA subpoena execution for FICA & RICA attribution.'
  );
  const [graphDpi, setGraphDpi] = useState<number>(300);

  const activePreset =
    INVESTIGATION_EXPORT_CATALOG.find((p) => p.id === selectedPresetId) || INVESTIGATION_EXPORT_CATALOG[0];

  function selectPreset(preset: ExportPreset) {
    setSelectedPresetId(preset.id);
    setRedactionProfileId(preset.defaultProfile);
    setOutputFormat(preset.defaultFormat);
    setRecipientName(
      preset.recipientCategory === 'SAPS_HAWKS'
        ? preset.id === 'hawks-pkg'
          ? 'Directorate for Priority Crime Investigation (Hawks)'
          : 'SAPS Commercial Crime Unit'
        : preset.recipientCategory === 'ABUSE_PROVIDER'
        ? 'Infrastructure Abuse Desk'
        : preset.recipientCategory === 'BANK_FIU'
        ? 'Bank / Exchange Fraud Risk Desk'
        : 'Authorised Case Recipient'
    );
  }

  async function handleOneClickExecSummary() {
    setBusy(true);
    try {
      const res = await apiFetch<{
        ok: boolean;
        export_ref: string;
        package_sha256: string;
        downloadUrl: string;
        filename: string;
      }>('/api/exports/executive-case-summary-pdf', {
        method: 'POST',
        body: JSON.stringify({
          investigation_id: investigation.id,
          custom_investigator_notes: customNotes,
          redaction_profile_id: redactionProfileId,
          graph_layout_mode: 'CLUSTER_SWIMLANES',
          graph_dpi: graphDpi,
          recipient_name: recipientName,
        }),
      });
      onNotify(
        `Exported One-Click Executive Case Summary PDF (${res.export_ref} · ${graphDpi} DPI Graph · SHA-256: ${res.package_sha256.slice(0, 16)}...).`
      );
      onRefresh();
      await apiDownload(res.downloadUrl, res.filename);
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handlePreview() {
    setBusy(true);
    try {
      const res = await apiFetch<{ html: string }>('/api/exports/preview', {
        method: 'POST',
        body: JSON.stringify({
          investigation_id: investigation.id,
          recipient_name: recipientName,
          recipient_category: activePreset.recipientCategory,
          redaction_profile_id: redactionProfileId,
          disclosure_purpose: activePreset.label,
        }),
      });
      setPreviewHtml(res.html);
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateFormalExportJob() {
    setBusy(true);
    try {
      const fmt = ['PDF', 'DOCX', 'HTML', 'LE_ZIP', 'LE_ZIP_ENCRYPTED'].includes(outputFormat) ? outputFormat : 'PDF';
      const res = await apiFetch<{ export_ref: string }>('/api/exports/jobs', {
        method: 'POST',
        body: JSON.stringify({
          investigation_id: investigation.id,
          recipient_category: activePreset.recipientCategory,
          recipient_name: recipientName,
          template_name: activePreset.label,
          format: fmt,
          redaction_profile_id: redactionProfileId,
          disclosure_purpose: `${activePreset.label}${includeRelated ? ' (includes authorised related-case references)' : ''}`,
          is_encrypted: false,
        }),
      });
      onNotify(`Created export job ${res.export_ref} (${fmt}) pending four-eyes reviewer approval.`);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleDirectDownload(kind: 'markdown' | 'json' | 'csv' | 'evidence-zip' | 'complete-zip' | 'svg') {
    setBusy(true);
    try {
      const qs = new URLSearchParams({
        redactionProfileId,
        exportType: activePreset.label,
        recipientName,
        recipientCategory: activePreset.recipientCategory,
        includeRelated: String(includeRelated),
      });
      if (kind === 'svg') {
        await apiDownload(
          `/api/investigations/${investigation.id}/graph-export/svg?redactionProfileId=${redactionProfileId}`,
          `${investigation.case_ref}_relationship_map.svg`
        );
      } else {
        const ext = kind === 'markdown' ? 'md' : kind.includes('zip') ? 'zip' : kind;
        await apiDownload(
          `/api/investigations/${investigation.id}/workspace-export/${kind}?${qs.toString()}`,
          `${investigation.case_ref}_${kind}.${ext}`
        );
      }
      onNotify(`Downloaded ${activePreset.label} (${kind.toUpperCase()}) for ${investigation.case_ref}.`);
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleApproveJob(jobId: string, decision: 'APPROVED' | 'REJECTED') {
    try {
      await apiFetch(`/api/exports/jobs/${jobId}/approve`, {
        method: 'POST',
        body: JSON.stringify({ decision, comments: decision === 'APPROVED' ? 'Verified POPIA redaction & case scope.' : 'Needs revision.' }),
      });
      onNotify(`Export job ${decision.toLowerCase()}.`);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  async function handleDownloadApprovedJob(job: ExportJob) {
    try {
      const ext = job.format.includes('ZIP') ? 'zip' : job.format.toLowerCase();
      await apiDownload(`/api/exports/jobs/${job.id}/download`, `${job.export_ref}.${ext}`);
      onNotify(`Downloaded approved package ${job.export_ref} with SHA-256 integrity manifest.`);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  return (
    <div className="space-y-5 text-xs">
      {/* Scope & Non-Official Form Notice */}
      <div className="p-3.5 bg-[#0B192C] text-slate-200 rounded-lg border border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-start gap-2.5">
          <Scale className="w-4 h-4 text-cyan-400 mt-0.5 shrink-0" />
          <div>
            <div className="font-semibold text-white">
              Investigation-Specific Export Centre — {investigation.case_ref}
            </div>
            <p className="text-[11px] text-slate-300 mt-0.5">
              All exports strictly use records isolated to <strong className="text-white">{investigation.title}</strong>. SAPS and Hawks packages are clearly identified as SA Shield referral documents, not official statutory law enforcement forms.
            </p>
          </div>
        </div>
      </div>

      {/* One-Click Executive Case Summary Export with Custom Notes & High-Res Relationship Graph */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">
              One-Click Executive Case Summary Report (Custom Investigator Notes + High-Resolution Entity Relationship Graph)
            </h3>
            <p className="text-[11px] text-slate-500 mt-0.5">
              Generates an executive PDF briefing with your custom analytical notes on Page 1 and a {graphDpi} DPI 4-cluster landscape entity relationship graph on Page 2.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <select
              value={graphDpi}
              onChange={(e) => setGraphDpi(Number(e.target.value))}
              className="px-2.5 py-1.5 border border-slate-300 rounded bg-white font-mono text-xs"
            >
              <option value={300}>300 DPI Vector Graph</option>
              <option value={600}>600 DPI Archival Graph</option>
            </select>
            <button
              type="button"
              disabled={busy}
              onClick={handleOneClickExecSummary}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 font-semibold text-white bg-[#0F2942] hover:bg-[#17395A] rounded-md cursor-pointer disabled:opacity-50"
            >
              <Download className="w-3.5 h-3.5" />
              {busy ? 'Generating...' : 'One-Click Executive Summary PDF'}
            </button>
          </div>
        </div>
        <textarea
          rows={2}
          value={customNotes}
          onChange={(e) => setCustomNotes(e.target.value)}
          placeholder="Custom investigator notes to embed in the Executive Case Summary and High-Resolution Entity Relationship Graph..."
          className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white text-slate-900"
        />
      </div>

      {/* 15 Investigation-Specific Export Types */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-3">
        <h3 className="text-sm font-semibold text-slate-900">1. Select Investigation Export Type (15 Supported Packages)</h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
          {INVESTIGATION_EXPORT_CATALOG.map((preset) => {
            const active = selectedPresetId === preset.id;
            return (
              <button
                key={preset.id}
                type="button"
                onClick={() => selectPreset(preset)}
                className={`p-2.5 rounded-md border text-left transition-colors cursor-pointer ${
                  active
                    ? 'border-cyan-600 bg-cyan-50/50 text-slate-900'
                    : 'border-slate-200 hover:border-slate-300 bg-white text-slate-700'
                }`}
              >
                <div className="font-semibold text-slate-900">{preset.label}</div>
                <div className="text-[11px] text-slate-500 mt-0.5 line-clamp-2">{preset.description}</div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Configuration & Generation Bar */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-3">
        <h3 className="text-sm font-semibold text-slate-900">2. Configure Redaction, Scope &amp; Output Format</h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label className="block font-semibold text-slate-700 mb-1">Recipient / Destination</label>
            <input
              value={recipientName}
              onChange={(e) => setRecipientName(e.target.value)}
              className="w-full px-3 py-1.5 border border-slate-300 rounded"
            />
          </div>
          <div>
            <label className="block font-semibold text-slate-700 mb-1">POPIA Redaction Profile</label>
            <select
              value={redactionProfileId}
              onChange={(e) => setRedactionProfileId(e.target.value)}
              className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white"
            >
              <option value="red-saps">SAPS / Hawks Authorised Referral</option>
              <option value="red-provider">Infrastructure Provider Minimisation (Strip Victim PII)</option>
              <option value="red-bank">Bank / FIC Financial Fraud Referral</option>
              <option value="red-public">Public Advisory (Maximum Redaction)</option>
            </select>
          </div>
          <div>
            <label className="block font-semibold text-slate-700 mb-1">Formal Report Job Format</label>
            <select
              value={outputFormat}
              onChange={(e) => setOutputFormat(e.target.value)}
              className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white"
            >
              <option value="LE_ZIP">Evidentiary ZIP + SHA-256 Manifest</option>
              <option value="PDF">PDF Document</option>
              <option value="DOCX">Word DOCX Document</option>
              <option value="HTML">Standalone HTML Report</option>
            </select>
          </div>
        </div>

        <label className="flex items-center gap-2 text-slate-700 cursor-pointer pt-1">
          <input
            type="checkbox"
            checked={includeRelated}
            onChange={(e) => setIncludeRelated(e.target.checked)}
          />
          Explicitly include authorised related-case cross-references ({relatedCount} authorised related investigation{relatedCount === 1 ? '' : 's'})
        </label>

        {activePreset.lawEnforcementNotice && (
          <div className="p-2.5 bg-amber-50 border border-amber-200 rounded text-amber-950 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-amber-700 shrink-0" />
            <span>
              Clear Labelling Enforced: Output cover page and manifest explicitly state this is an <strong>SA Shield Referral Document</strong> and not an official SAPS/DPCI statutory form.
            </span>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-100">
          <button
            type="button"
            disabled={busy}
            onClick={handlePreview}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md cursor-pointer"
          >
            <Eye className="w-3.5 h-3.5" />
            Preview Redacted Report
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={handleCreateFormalExportJob}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 font-semibold text-white bg-[#0B192C] hover:bg-[#152D4A] rounded-md cursor-pointer"
          >
            <FileText className="w-3.5 h-3.5" />
            Create Approval-Tracked Export ({outputFormat})
          </button>
          <span className="text-slate-300">|</span>
          <button type="button" disabled={busy} onClick={() => handleDirectDownload('markdown')} className="px-2.5 py-1.5 border border-slate-300 bg-white hover:bg-slate-50 rounded-md cursor-pointer">
            Markdown (.md)
          </button>
          <button type="button" disabled={busy} onClick={() => handleDirectDownload('csv')} className="px-2.5 py-1.5 border border-slate-300 bg-white hover:bg-slate-50 rounded-md cursor-pointer">
            CSV Indicators
          </button>
          <button type="button" disabled={busy} onClick={() => handleDirectDownload('json')} className="px-2.5 py-1.5 border border-slate-300 bg-white hover:bg-slate-50 rounded-md cursor-pointer">
            JSON Model
          </button>
          <button type="button" disabled={busy} onClick={() => handleDirectDownload('svg')} className="px-2.5 py-1.5 border border-slate-300 bg-white hover:bg-slate-50 rounded-md cursor-pointer">
            Map SVG
          </button>
          <button type="button" disabled={busy} onClick={() => handleDirectDownload('evidence-zip')} className="inline-flex items-center gap-1 px-2.5 py-1.5 border border-cyan-300 bg-cyan-50/50 text-cyan-900 hover:bg-cyan-100/60 rounded-md cursor-pointer">
            <FileArchive className="w-3.5 h-3.5" />
            Evidence-Only ZIP
          </button>
          <button type="button" disabled={busy} onClick={() => handleDirectDownload('complete-zip')} className="inline-flex items-center gap-1 px-2.5 py-1.5 border border-cyan-600 bg-cyan-700 text-white hover:bg-cyan-800 rounded-md cursor-pointer">
            <Download className="w-3.5 h-3.5" />
            Complete Archive ZIP
          </button>
        </div>
      </div>

      {/* Export History & Four-Eyes Approval Queue for THIS Investigation */}
      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-900">
            3. Investigation Report &amp; Export History ({exportsList.length})
          </h3>
          <span className="text-[11px] text-slate-500">Four-eyes reviewer sign-off enforced before external package release</span>
        </div>
        {exportsList.length === 0 ? (
          <div className="p-6 text-center text-slate-500">
            No formal export packages created for {investigation.case_ref} yet.
          </div>
        ) : (
          <div className="divide-y divide-slate-200">
            {exportsList.map((job) => {
              const canApprove =
                activeUser?.can_approve_disclosures &&
                job.created_by !== activeUser.id &&
                (job.status === 'DRAFT' || job.status === 'PENDING_APPROVAL');
              const canDownload = job.status === 'APPROVED' || job.status === 'EXPORTED';
              return (
                <div key={job.id} className="p-3.5 flex flex-wrap items-center justify-between gap-3">
                  <div className="space-y-0.5 min-w-0">
                    <div className="font-semibold text-slate-900">
                      <span className="font-mono text-cyan-800 mr-2">{job.export_ref}</span>
                      {job.template_name} ({job.format})
                    </div>
                    <div className="text-[11px] text-slate-500 flex flex-wrap items-center gap-2 font-mono">
                      <span>Recipient: {job.recipient_name}</span>
                      <span>·</span>
                      <span
                        className={
                          job.status === 'APPROVED' || job.status === 'EXPORTED'
                            ? 'text-emerald-700 font-semibold'
                            : job.status === 'REJECTED'
                            ? 'text-red-700 font-semibold'
                            : 'text-amber-700 font-semibold'
                        }
                      >
                        {job.status}
                      </span>
                      <span>·</span>
                      <span>Created by {job.created_by_name || job.created_by}</span>
                      {job.approved_by_name && (
                        <>
                          <span>·</span>
                          <span>Approved by {job.approved_by_name}</span>
                        </>
                      )}
                    </div>
                    {job.package_sha256 && (
                      <div className="text-[10px] font-mono text-slate-400">SHA-256: {job.package_sha256}</div>
                    )}
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    {canApprove && (
                      <>
                        <button
                          type="button"
                          onClick={() => handleApproveJob(job.id, 'APPROVED')}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 font-medium text-white bg-emerald-700 hover:bg-emerald-800 rounded cursor-pointer"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          Approve
                        </button>
                        <button
                          type="button"
                          onClick={() => handleApproveJob(job.id, 'REJECTED')}
                          className="px-2.5 py-1.5 font-medium text-red-700 border border-red-200 hover:bg-red-50 rounded cursor-pointer"
                        >
                          Reject
                        </button>
                      </>
                    )}
                    {!canApprove && (job.status === 'DRAFT' || job.status === 'PENDING_APPROVAL') && (
                      <span className="text-[11px] text-amber-700">Awaiting second reviewer (switch user to approve)</span>
                    )}
                    {canDownload && (
                      <button
                        type="button"
                        onClick={() => handleDownloadApprovedJob(job)}
                        className="inline-flex items-center gap-1 px-3 py-1.5 font-medium text-white bg-[#0B192C] hover:bg-[#152D4A] rounded cursor-pointer"
                      >
                        <Download className="w-3.5 h-3.5" />
                        Download Package
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Preview Modal */}
      {previewHtml && (
        <div className="fixed inset-0 z-50 bg-slate-950/65 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg w-full max-w-4xl h-[84vh] flex flex-col overflow-hidden shadow-2xl">
            <div className="px-4 py-3 bg-[#0B192C] text-white flex items-center justify-between">
              <span className="font-semibold text-xs">Redacted Report Preview — {investigation.case_ref}</span>
              <button onClick={() => setPreviewHtml(null)} className="text-slate-300 hover:text-white cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <iframe title="Report Preview" srcDoc={previewHtml} className="flex-1 w-full bg-white" />
          </div>
        </div>
      )}
    </div>
  );
}

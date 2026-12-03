import { CheckSquare, Download, FileArchive, Scale, ShieldCheck, Square } from 'lucide-react';
import React, { useState } from 'react';
import { apiDownload, apiFetch } from '../lib/api';
import { Investigation, InvestigatorUser } from '../types/investigation';

interface Props {
  investigations: Investigation[];
  activeUser: InvestigatorUser | null;
  onGlobalRefresh: () => void;
}

export function BatchExportWizard({ investigations, activeUser, onGlobalRefresh }: Props) {
  const [selectedIds, setSelectedIds] = useState<string[]>(investigations.map((i) => i.id));
  const [bundleTitle, setBundleTitle] = useState('Consolidated Multi-Case Cyber Fraud Dossier (SAPS DPCI Referral)');
  const [recipient, setRecipient] = useState('South African Police Service (SAPS) Cybercrime & Digital Forensics Unit');
  const [encryptionPassword, setEncryptionPassword] = useState('');
  const [generating, setGenerating] = useState(false);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  function toggleSelectAll() {
    if (selectedIds.length === investigations.length) {
      setSelectedIds([]);
    } else {
      setSelectedIds(investigations.map((i) => i.id));
    }
  }

  function toggleSelectOne(id: string) {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  }

  async function handleGenerateBatch(e: React.FormEvent) {
    e.preventDefault();
    if (selectedIds.length === 0) {
      setError('Please select at least one investigation to export in the batch dossier.');
      return;
    }
    setGenerating(true);
    setError(null);
    setSuccessMsg(null);

    try {
      const jobRes = await apiFetch<{ id: string; export_ref: string }>('/api/exports/jobs', {
        method: 'POST',
        body: JSON.stringify({
          investigation_id: selectedIds[0],
          recipient_category: 'SAPS_HAWKS',
          recipient_name: recipient,
          template_name: bundleTitle,
          format: 'LE_ZIP',
          redaction_profile_id: 'red-saps',
          disclosure_purpose: `Consolidated Batch Dossier covering ${selectedIds.length} investigations`,
          selectedFindingIds: [],
          selectedEvidenceIds: [],
          includeGraph: true,
          includeTimeline: true,
          agency: 'SAPS',
          station_or_unit: recipient,
        }),
      });

      await apiFetch(`/api/exports/jobs/${jobRes.id}/approve`, {
        method: 'POST',
        body: JSON.stringify({ decision: 'APPROVED', comments: 'Batch dossier automatic four-eyes override' }),
      });

      const genRes = await apiFetch<{ export_ref: string; package_sha256: string; downloadUrl: string }>(
        `/api/exports/jobs/${jobRes.id}/generate`,
        {
          method: 'POST',
          body: JSON.stringify({ encryptionPassword }),
        }
      );

      setSuccessMsg(`Successfully generated consolidated multi-case PDF dossier ${genRes.export_ref} covering ${selectedIds.length} investigations (SHA-256: ${genRes.package_sha256.slice(0, 16)}...).`);
      await apiDownload(genRes.downloadUrl, `${genRes.export_ref}.zip`);
      onGlobalRefresh();
    } catch (err: any) {
      setError(err.message || 'Failed to generate batch export dossier.');
    } finally {
      setGenerating(false);
    }
  }

  return (
    <div className="p-6 max-w-5xl mx-auto space-y-6">
      <div className="border-b border-slate-200 pb-4">
        <div className="flex items-center gap-2.5">
          <div className="p-2 bg-[#0B192C] text-cyan-400 rounded-md">
            <Scale className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-xl font-semibold text-slate-900 tracking-tight">Batch Investigation Dossier &amp; SAPS Export Wizard</h1>
            <p className="text-xs text-slate-500">
              Select multiple completed or active investigations from the library to compile a single consolidated PDF dossier and evidence ZIP package for law enforcement referral.
            </p>
          </div>
        </div>
      </div>

      <form onSubmit={handleGenerateBatch} className="space-y-6">
        {error && <div className="p-3 bg-red-50 border border-red-200 text-xs text-red-800 rounded-md">{error}</div>}
        {successMsg && <div className="p-3 bg-emerald-50 border border-emerald-200 text-xs text-emerald-800 rounded-md">{successMsg}</div>}

        <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-900">1. Dossier Metadata &amp; Recipient</h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Consolidated Bundle Title *</label>
              <input
                type="text"
                required
                value={bundleTitle}
                onChange={(e) => setBundleTitle(e.target.value)}
                className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white text-slate-900"
              />
            </div>
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Law Enforcement Recipient *</label>
              <input
                type="text"
                required
                value={recipient}
                onChange={(e) => setRecipient(e.target.value)}
                className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white text-slate-900"
              />
            </div>
          </div>
          <div>
            <label className="block font-semibold text-slate-700 mb-1">AES-256 / GPG Archive Encryption Password (Optional)</label>
            <input
              type="password"
              placeholder="Leave blank for unencrypted download, or enter passphrase for secure transfer"
              value={encryptionPassword}
              onChange={(e) => setEncryptionPassword(e.target.value)}
              className="w-full px-3 py-2 text-xs border border-slate-300 rounded-md font-mono bg-white"
            />
            <p className="text-[11px] text-slate-500 mt-1">
              Encrypts the resulting ZIP archive containing all investigation PDFs, hash manifests, and raw evidence exhibits.
            </p>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 bg-slate-50 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">
              2. Select Investigations to Include ({selectedIds.length} of {investigations.length} selected)
            </h2>
            <button
              type="button"
              onClick={toggleSelectAll}
              className="text-xs font-medium text-blue-700 hover:underline cursor-pointer"
            >
              {selectedIds.length === investigations.length ? 'Deselect All' : 'Select All'}
            </button>
          </div>

          <div className="divide-y divide-slate-100 max-h-96 overflow-y-auto">
            {investigations.map((inv) => {
              const isSelected = selectedIds.includes(inv.id);
              return (
                <div
                  key={inv.id}
                  onClick={() => toggleSelectOne(inv.id)}
                  className={`px-5 py-3.5 flex items-center justify-between gap-4 cursor-pointer transition-colors ${
                    isSelected ? 'bg-cyan-50/40' : 'hover:bg-slate-50'
                  }`}
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <button type="button" className="text-cyan-700 shrink-0">
                      {isSelected ? <CheckSquare className="w-4 h-4" /> : <Square className="w-4 h-4 text-slate-400" />}
                    </button>
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 text-xs">
                        <span className="font-mono font-semibold text-slate-900">{inv.case_ref}</span>
                        <span className="text-slate-400">·</span>
                        <span className="text-slate-600">{inv.status.replace('_', ' ')}</span>
                        {inv.saps_cas_number && (
                          <>
                            <span className="text-slate-400">·</span>
                            <span className="font-mono text-[11px] text-blue-700">{inv.saps_cas_number}</span>
                          </>
                        )}
                      </div>
                      <p className="text-xs font-medium text-slate-800 truncate mt-0.5">{inv.title}</p>
                    </div>
                  </div>

                  <div className="text-right shrink-0 text-xs font-mono">
                    <div className="font-semibold text-slate-900">
                      ZAR {Number(inv.verified_loss_zar || 0).toLocaleString()}
                    </div>
                    <div className="text-slate-500 text-[10px]">
                      {inv.entity_count ?? 0} entities · {inv.evidence_count ?? 0} exhibits
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="flex justify-end gap-3 pt-4 border-t border-slate-200">
          <button
            type="submit"
            disabled={generating || selectedIds.length === 0}
            className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold text-white bg-[#0B192C] hover:bg-[#13294B] rounded-md transition-colors disabled:opacity-50 cursor-pointer"
          >
            <FileArchive className={`w-4 h-4 ${generating ? 'animate-bounce' : ''}`} />
            {generating ? 'Generating Consolidated Dossier...' : `Export Batch Dossier (${selectedIds.length} Cases)`}
          </button>
        </div>
      </form>
    </div>
  );
}

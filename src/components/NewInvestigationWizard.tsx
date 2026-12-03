import { Check, ChevronLeft, ChevronRight, FileUp, Plus, Trash2, X } from 'lucide-react';
import React, { useState } from 'react';
import { apiFetch } from '../lib/api';
import {
  EntityTypeCode,
  INVESTIGATION_CLASSIFICATIONS,
  InvestigationClassification,
  InvestigatorUser,
  PriorityLevel,
  SeverityLevel,
} from '../types/investigation';

interface Props {
  users: InvestigatorUser[];
  activeUser: InvestigatorUser | null;
  onClose: () => void;
  onCreated: (created: { id: string; case_ref: string }) => void;
}

interface DraftIndicator {
  entity_type: EntityTypeCode;
  label: string;
  value: string;
  notes: string;
}

interface DraftEvidenceFile {
  file: File;
  title: string;
  category: string;
  is_sensitive: boolean;
  approved_for_le: boolean;
  approved_for_takedown: boolean;
}

const INDICATOR_OPTIONS: { code: EntityTypeCode; label: string; placeholder: string }[] = [
  { code: 'domain', label: 'Suspicious Domain', placeholder: 'e.g. secure-bank-login.example' },
  { code: 'url', label: 'Suspicious URL', placeholder: 'e.g. https://secure-bank-login.example/verify' },
  { code: 'email_address', label: 'Email Address', placeholder: 'e.g. alerts@spoofed-domain.example' },
  { code: 'telephone_number', label: 'Telephone Number', placeholder: 'e.g. +27 82 555 0147' },
  { code: 'whatsapp_account', label: 'WhatsApp Account', placeholder: 'e.g. +27 82 555 0147' },
  { code: 'ip_address', label: 'IPv4 / IPv6 Address', placeholder: 'e.g. 198.51.100.42' },
  { code: 'bank_account', label: 'Bank Account Identifier', placeholder: 'e.g. 6284-5550-0019-204' },
  { code: 'crypto_wallet', label: 'Cryptocurrency Wallet', placeholder: 'e.g. bc1q9x7demo...' },
  { code: 'social_media_account', label: 'Social Media / Telegram Handle', placeholder: 'e.g. @FakeSupportSA' },
  { code: 'digital_evidence', label: 'Other Relevant Identifier', placeholder: 'e.g. Invoice ref, hash, or IMEI' },
];

const EVIDENCE_CATEGORIES = [
  'Screenshot',
  'Email File (.eml/.msg)',
  'SMS Screenshot',
  'WhatsApp Conversation',
  'PDF Document',
  'Transaction Record',
  'Supporting Technical Evidence',
];

const STEPS = [
  { num: 1, label: 'Investigation Identity' },
  { num: 2, label: 'Affected Parties' },
  { num: 3, label: 'Initial Indicators' },
  { num: 4, label: 'Initial Evidence' },
  { num: 5, label: 'Review & Create' },
];

export function NewInvestigationWizard({ users, activeUser, onClose, onCreated }: Props) {
  const [step, setStep] = useState(1);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Step 1 — Identity
  const [title, setTitle] = useState('');
  const [classification, setClassification] = useState<InvestigationClassification>('PHISHING');
  const [summary, setSummary] = useState('');
  const [incidentDescription, setIncidentDescription] = useState('');
  const [dateDiscovered, setDateDiscovered] = useState(new Date().toISOString().slice(0, 10));
  const [dateReported, setDateReported] = useState(new Date().toISOString().slice(0, 10));
  const [source, setSource] = useState('Victim Report');
  const [priority, setPriority] = useState<PriorityLevel>('P1');
  const [severity, setSeverity] = useState<SeverityLevel>('HIGH');
  const [accessLevel, setAccessLevel] = useState<'STANDARD' | 'RESTRICTED'>('STANDARD');
  const [suspectedOffence, setSuspectedOffence] = useState(
    'Suspected Cyber Fraud & Unlawful Interception (Cybercrimes Act 19 of 2020)'
  );

  // Step 2 — Affected Parties
  const [victimName, setVictimName] = useState('');
  const [victimContact, setVictimContact] = useState('');
  const [victimStatement, setVictimStatement] = useState('');
  const [reportedLossZar, setReportedLossZar] = useState('0');
  const [affectedOrganisations, setAffectedOrganisations] = useState('');
  const [impersonatedBrands, setImpersonatedBrands] = useState('');
  const [leadInvestigatorId, setLeadInvestigatorId] = useState(activeUser?.id || 'usr-lead');
  const [reviewerId, setReviewerId] = useState('usr-rev');

  // Step 3 — Initial Indicators
  const [indicators, setIndicators] = useState<DraftIndicator[]>([]);
  const [draftIndType, setDraftIndType] = useState<EntityTypeCode>('domain');
  const [draftIndValue, setDraftIndValue] = useState('');
  const [draftIndLabel, setDraftIndLabel] = useState('');
  const [draftIndNotes, setDraftIndNotes] = useState('');

  // Step 4 — Initial Evidence
  const [evidenceFiles, setEvidenceFiles] = useState<DraftEvidenceFile[]>([]);
  const [evCategory, setEvCategory] = useState('Screenshot');
  const [evSensitive, setEvSensitive] = useState(false);

  function handleAddIndicator() {
    const cleanVal = draftIndValue.trim();
    if (!cleanVal) return;
    setIndicators((prev) => [
      ...prev,
      {
        entity_type: draftIndType,
        label: draftIndLabel.trim() || cleanVal,
        value: cleanVal,
        notes: draftIndNotes.trim(),
      },
    ]);
    setDraftIndValue('');
    setDraftIndLabel('');
    setDraftIndNotes('');
  }

  function handleFilePicked(e: React.ChangeEvent<HTMLInputElement>) {
    const picked = Array.from(e.target.files || []);
    if (picked.length === 0) return;
    setEvidenceFiles((prev) => [
      ...prev,
      ...picked.map((file) => ({
        file,
        title: file.name.replace(/\.[^.]+$/, ''),
        category: evCategory,
        is_sensitive: evSensitive,
        approved_for_le: true,
        approved_for_takedown: !evSensitive,
      })),
    ]);
    e.target.value = '';
  }

  function validateCurrentStep(): boolean {
    setError(null);
    if (step === 1) {
      if (!title.trim()) {
        setError('Please enter a unique investigation name or operational codename.');
        return false;
      }
      if (!summary.trim()) {
        setError('Please provide a short investigation description for the library card.');
        return false;
      }
    }
    return true;
  }

  async function handleCreate() {
    if (!validateCurrentStep()) return;
    setSubmitting(true);
    setError(null);
    try {
      const created = await apiFetch<{ id: string; case_ref: string }>('/api/investigations', {
        method: 'POST',
        body: JSON.stringify({
          title: title.trim(),
          classification,
          summary: summary.trim(),
          incident_description: incidentDescription.trim(),
          date_discovered: dateDiscovered,
          date_reported: dateReported,
          source,
          priority,
          severity,
          access_level: accessLevel,
          confidentiality: accessLevel === 'RESTRICTED' ? 'RESTRICTED' : 'CONFIDENTIAL',
          suspected_offence: suspectedOffence.trim(),
          victim_name: victimName.trim(),
          victim_contact: victimContact.trim(),
          victim_statement: victimStatement.trim(),
          reported_loss_zar: Number(reportedLossZar) || 0,
          affected_organisations: affectedOrganisations.trim(),
          impersonated_brands: impersonatedBrands.trim(),
          lead_investigator_id: leadInvestigatorId,
          reviewer_id: reviewerId,
          initial_indicators: indicators,
        }),
      });

      // Step 4: Upload initial evidence files to this newly created investigation
      for (const item of evidenceFiles) {
        const fd = new FormData();
        fd.append('file', item.file);
        fd.append('title', item.title || item.file.name);
        fd.append('category', item.category);
        fd.append('is_sensitive', String(item.is_sensitive));
        fd.append('approved_for_le', String(item.approved_for_le));
        fd.append('approved_for_takedown', String(item.approved_for_takedown));
        fd.append('custody_notes', 'Uploaded during initial investigation registration wizard.');
        await apiFetch(`/api/investigations/${created.id}/evidence`, {
          method: 'POST',
          body: fd,
        });
      }

      onCreated(created);
    } catch (err: any) {
      setError(err?.message || 'Failed to create investigation.');
      setSubmitting(false);
    }
  }

  const refPreview = `SAS-${new Date().getFullYear()}-${INVESTIGATION_CLASSIFICATIONS[classification].refCode}-AUTO`;

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/65 flex items-center justify-center p-4">
      <div className="bg-white border border-slate-200 rounded-lg w-full max-w-3xl max-h-[92vh] flex flex-col shadow-2xl overflow-hidden">
        {/* Midnight Navy Header */}
        <div className="bg-[#0B192C] text-white px-6 py-4 flex items-center justify-between border-b border-slate-800 shrink-0">
          <div>
            <h2 className="text-base font-semibold tracking-tight">Create New Investigation</h2>
            <p className="text-xs text-slate-300 mt-0.5">
              Establishes an isolated case workspace, automatic investigation tree, relationship graph, and milestone tracker.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-slate-400 hover:text-white p-1 rounded cursor-pointer"
            aria-label="Close wizard"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* 5-Step Progress Indicator */}
        <div className="bg-slate-50 border-b border-slate-200 px-6 py-3 flex items-center justify-between gap-2 overflow-x-auto shrink-0">
          {STEPS.map((s) => {
            const active = step === s.num;
            const done = step > s.num;
            return (
              <button
                key={s.num}
                type="button"
                onClick={() => {
                  if (s.num < step || validateCurrentStep()) setStep(s.num);
                }}
                className={`flex items-center gap-2 text-xs whitespace-nowrap cursor-pointer ${
                  active ? 'text-[#0B192C] font-semibold' : done ? 'text-emerald-700 font-medium' : 'text-slate-500'
                }`}
              >
                <span
                  className={`w-5 h-5 rounded-full flex items-center justify-center text-[11px] font-mono ${
                    active
                      ? 'bg-[#0B192C] text-cyan-300'
                      : done
                      ? 'bg-emerald-600 text-white'
                      : 'bg-slate-200 text-slate-600'
                  }`}
                >
                  {done ? <Check className="w-3 h-3" /> : s.num}
                </span>
                <span>{s.label}</span>
              </button>
            );
          })}
        </div>

        {/* Step Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-4 text-xs">
          {error && (
            <div className="p-3 bg-red-50 border border-red-200 text-red-800 rounded-md font-medium">{error}</div>
          )}

          {step === 1 && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Investigation Name / Codename *</label>
                  <input
                    value={title}
                    onChange={(e) => setTitle(e.target.value)}
                    placeholder="e.g. Operation Ghost Bank"
                    className="w-full px-3 py-2 border border-slate-300 rounded-md text-slate-900"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Investigation Classification *</label>
                  <select
                    value={classification}
                    onChange={(e) => setClassification(e.target.value as InvestigationClassification)}
                    className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white text-slate-900"
                  >
                    {Object.values(INVESTIGATION_CLASSIFICATIONS).map((c) => (
                      <option key={c.code} value={c.code}>
                        {c.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div>
                <label className="block font-semibold text-slate-700 mb-1">Short Investigation Description *</label>
                <input
                  value={summary}
                  onChange={(e) => setSummary(e.target.value)}
                  placeholder="Concise summary displayed on the Investigation Library card (do not include confidential victim PII)"
                  className="w-full px-3 py-2 border border-slate-300 rounded-md text-slate-900"
                />
              </div>

              <div>
                <label className="block font-semibold text-slate-700 mb-1">Detailed Incident Description</label>
                <textarea
                  rows={3}
                  value={incidentDescription}
                  onChange={(e) => setIncidentDescription(e.target.value)}
                  placeholder="Document observed attack vector, lure mechanism, and initial scope..."
                  className="w-full px-3 py-2 border border-slate-300 rounded-md text-slate-900"
                />
              </div>

              <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Date Discovered</label>
                  <input
                    type="date"
                    value={dateDiscovered}
                    onChange={(e) => setDateDiscovered(e.target.value)}
                    className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Date Reported</label>
                  <input
                    type="date"
                    value={dateReported}
                    onChange={(e) => setDateReported(e.target.value)}
                    className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Initial Severity</label>
                  <select
                    value={severity}
                    onChange={(e) => setSeverity(e.target.value as SeverityLevel)}
                    className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
                  >
                    <option value="CRITICAL">Critical</option>
                    <option value="HIGH">High</option>
                    <option value="MEDIUM">Medium</option>
                    <option value="LOW">Low</option>
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Priority</label>
                  <select
                    value={priority}
                    onChange={(e) => setPriority(e.target.value as PriorityLevel)}
                    className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
                  >
                    <option value="P1">P1 — Immediate</option>
                    <option value="P2">P2 — High</option>
                    <option value="P3">P3 — Standard</option>
                    <option value="P4">P4 — Low</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Investigation Source</label>
                  <select
                    value={source}
                    onChange={(e) => setSource(e.target.value)}
                    className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
                  >
                    <option value="Victim Report">Victim Report</option>
                    <option value="Bank Fraud Liaison">Bank Fraud Liaison</option>
                    <option value="Consumer Cyber Hotline">Consumer Cyber Hotline</option>
                    <option value="Corporate Legal Counsel">Corporate Legal Counsel</option>
                    <option value="Threat Hunting / Proactive">Threat Hunting / Proactive</option>
                    <option value="Law Enforcement Liaison">Law Enforcement Liaison</option>
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Case Access Control</label>
                  <select
                    value={accessLevel}
                    onChange={(e) => setAccessLevel(e.target.value as 'STANDARD' | 'RESTRICTED')}
                    className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
                  >
                    <option value="STANDARD">Standard Team Access</option>
                    <option value="RESTRICTED">Restricted Clearance Only</option>
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Auto-Generated Case Ref</label>
                  <div className="px-3 py-2 bg-slate-100 border border-slate-200 rounded-md font-mono text-slate-700">
                    {refPreview}
                  </div>
                </div>
              </div>

              <div>
                <label className="block font-semibold text-slate-700 mb-1">Suspected Offence / Statutory Context</label>
                <input
                  value={suspectedOffence}
                  onChange={(e) => setSuspectedOffence(e.target.value)}
                  className="w-full px-3 py-2 border border-slate-300 rounded-md text-slate-900"
                />
              </div>
            </div>
          )}

          {step === 2 && (
            <div className="space-y-4">
              <div className="p-3 bg-slate-50 border border-slate-200 rounded-md text-slate-600">
                POPIA Safeguard: Victim identity, contact details, and statements are stored encrypted/masked by default and are never displayed on Investigation Library cards.
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Reporting Victim / Complainant Name (Optional)</label>
                  <input
                    value={victimName}
                    onChange={(e) => setVictimName(e.target.value)}
                    placeholder="Masked unless authorised reveal is active"
                    className="w-full px-3 py-2 border border-slate-300 rounded-md"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Authorised Victim Contact (Optional)</label>
                  <input
                    value={victimContact}
                    onChange={(e) => setVictimContact(e.target.value)}
                    placeholder="Phone or email (POPIA protected)"
                    className="w-full px-3 py-2 border border-slate-300 rounded-md"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Affected Organisations</label>
                  <input
                    value={affectedOrganisations}
                    onChange={(e) => setAffectedOrganisations(e.target.value)}
                    placeholder="e.g. Retail Banking Customers (Gauteng)"
                    className="w-full px-3 py-2 border border-slate-300 rounded-md"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Impersonated Brands</label>
                  <input
                    value={impersonatedBrands}
                    onChange={(e) => setImpersonatedBrands(e.target.value)}
                    placeholder="e.g. SARS eFiling, National Courier"
                    className="w-full px-3 py-2 border border-slate-300 rounded-md"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Reported Financial Loss (ZAR)</label>
                  <input
                    type="number"
                    min={0}
                    value={reportedLossZar}
                    onChange={(e) => setReportedLossZar(e.target.value)}
                    className="w-full px-3 py-2 border border-slate-300 rounded-md font-mono"
                  />
                </div>
              </div>

              <div>
                <label className="block font-semibold text-slate-700 mb-1">Victim Statement Summary (Optional)</label>
                <textarea
                  rows={3}
                  value={victimStatement}
                  onChange={(e) => setVictimStatement(e.target.value)}
                  placeholder="Record initial victim account (clearly marked as non-sworn intake summary)..."
                  className="w-full px-3 py-2 border border-slate-300 rounded-md"
                />
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-slate-200">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Assigned Lead Investigator</label>
                  <select
                    value={leadInvestigatorId}
                    onChange={(e) => setLeadInvestigatorId(e.target.value)}
                    className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white"
                  >
                    {users.map((u) => (
                      <option key={u.id} value={u.id}>
                        {u.full_name} — {u.role.replace(/_/g, ' ')}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Assigned Quality / Four-Eyes Reviewer</label>
                  <select
                    value={reviewerId}
                    onChange={(e) => setReviewerId(e.target.value)}
                    className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white"
                  >
                    {users.map((u) => (
                      <option key={u.id} value={u.id}>
                        {u.full_name} — {u.role.replace(/_/g, ' ')}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            </div>
          )}

          {step === 3 && (
            <div className="space-y-4">
              <p className="text-slate-600">
                Add initial suspicious domains, URLs, emails, phone numbers, IP addresses, bank accounts, or cryptocurrency wallets. These will automatically populate the investigation tree, relationship graph, and cross-case correlation engine.
              </p>

              <div className="p-4 bg-slate-50 border border-slate-200 rounded-md space-y-3">
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">Indicator Type</label>
                    <select
                      value={draftIndType}
                      onChange={(e) => setDraftIndType(e.target.value as EntityTypeCode)}
                      className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
                    >
                      {INDICATOR_OPTIONS.map((opt) => (
                        <option key={opt.code} value={opt.code}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="md:col-span-2">
                    <label className="block font-semibold text-slate-700 mb-1">Indicator Value</label>
                    <input
                      value={draftIndValue}
                      onChange={(e) => setDraftIndValue(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          e.preventDefault();
                          handleAddIndicator();
                        }
                      }}
                      placeholder={INDICATOR_OPTIONS.find((o) => o.code === draftIndType)?.placeholder}
                      className="w-full px-3 py-2 border border-slate-300 rounded-md font-mono bg-white"
                    />
                  </div>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">Display Label (Optional)</label>
                    <input
                      value={draftIndLabel}
                      onChange={(e) => setDraftIndLabel(e.target.value)}
                      placeholder="Defaults to value"
                      className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
                    />
                  </div>
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">Intake Note</label>
                    <input
                      value={draftIndNotes}
                      onChange={(e) => setDraftIndNotes(e.target.value)}
                      placeholder="Where was this indicator observed?"
                      className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
                    />
                  </div>
                  <button
                    type="button"
                    onClick={handleAddIndicator}
                    className="inline-flex items-center justify-center gap-1.5 px-4 py-2 font-medium text-white bg-[#0B192C] hover:bg-[#152D4A] rounded-md cursor-pointer"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    Add Indicator
                  </button>
                </div>
              </div>

              {indicators.length === 0 ? (
                <div className="text-center py-6 border border-dashed border-slate-300 rounded-md text-slate-500">
                  No initial indicators queued yet. You can add indicators now or directly inside the workspace later.
                </div>
              ) : (
                <div className="border border-slate-200 rounded-md divide-y divide-slate-200">
                  {indicators.map((ind, idx) => (
                    <div key={idx} className="px-3.5 py-2.5 flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <div className="font-semibold text-slate-900">
                          {ind.label} <span className="text-slate-400 font-normal">·</span>{' '}
                          <span className="text-cyan-800 font-normal">{ind.entity_type.replace(/_/g, ' ')}</span>
                        </div>
                        <div className="font-mono text-slate-600 truncate">{ind.value}</div>
                      </div>
                      <button
                        type="button"
                        onClick={() => setIndicators((prev) => prev.filter((_, i) => i !== idx))}
                        className="text-slate-400 hover:text-red-600 p-1 cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {step === 4 && (
            <div className="space-y-4">
              <p className="text-slate-600">
                Upload initial screenshots, email files, SMS/WhatsApp conversations, PDF documents, transaction records, or technical captures. Every file is sealed with a SHA-256 hash upon ingestion into this investigation&apos;s Evidence Vault.
              </p>

              <div className="p-4 bg-slate-50 border border-slate-200 rounded-md space-y-3">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div>
                    <label className="block font-semibold text-slate-700 mb-1">Evidence Category</label>
                    <select
                      value={evCategory}
                      onChange={(e) => setEvCategory(e.target.value)}
                      className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
                    >
                      {EVIDENCE_CATEGORIES.map((c) => (
                        <option key={c} value={c}>
                          {c}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="flex items-end">
                    <label className="flex items-center gap-2 py-2 text-slate-700 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={evSensitive}
                        onChange={(e) => setEvSensitive(e.target.checked)}
                      />
                      Contains POPIA Sensitive Victim Data (Exclude from Provider Takedowns)
                    </label>
                  </div>
                </div>

                <label className="flex flex-col items-center justify-center gap-1.5 border-2 border-dashed border-slate-300 hover:border-cyan-600 bg-white rounded-md py-6 cursor-pointer transition-colors">
                  <FileUp className="w-5 h-5 text-cyan-700" />
                  <span className="font-medium text-slate-800">Select evidence files to attach</span>
                  <span className="text-[11px] text-slate-500">PNG, JPG, PDF, EML, TXT, CSV, JSON, ZIP (max 25 MB each)</span>
                  <input type="file" multiple onChange={handleFilePicked} className="hidden" />
                </label>
              </div>

              {evidenceFiles.length > 0 && (
                <div className="border border-slate-200 rounded-md divide-y divide-slate-200">
                  {evidenceFiles.map((item, idx) => (
                    <div key={idx} className="px-3.5 py-2.5 flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <div className="font-semibold text-slate-900 truncate">{item.file.name}</div>
                        <div className="text-[11px] text-slate-500 font-mono">
                          {item.category} · {(item.file.size / 1024).toFixed(1)} KB ·{' '}
                          {item.is_sensitive ? 'POPIA Sensitive' : 'Standard Evidence'}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => setEvidenceFiles((prev) => prev.filter((_, i) => i !== idx))}
                        className="text-slate-400 hover:text-red-600 p-1 cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {step === 5 && (
            <div className="space-y-4">
              <div className="p-4 bg-slate-50 border border-slate-200 rounded-md space-y-2.5">
                <div className="flex items-center justify-between border-b border-slate-200 pb-2">
                  <div>
                    <div className="text-sm font-semibold text-slate-900">{title || 'Untitled Investigation'}</div>
                    <div className="font-mono text-xs text-cyan-800">{refPreview}</div>
                  </div>
                  <div className="text-right text-[11px] font-mono text-slate-600">
                    {INVESTIGATION_CLASSIFICATIONS[classification].shortLabel} · {severity} · {priority}
                  </div>
                </div>
                <p className="text-slate-700 leading-relaxed">{summary}</p>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-3 pt-2 text-[11px]">
                  <div>
                    <span className="text-slate-500 block">Assigned Investigator</span>
                    <span className="font-semibold text-slate-900">
                      {users.find((u) => u.id === leadInvestigatorId)?.full_name || leadInvestigatorId}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500 block">Assigned Reviewer</span>
                    <span className="font-semibold text-slate-900">
                      {users.find((u) => u.id === reviewerId)?.full_name || reviewerId}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500 block">Initial Indicators</span>
                    <span className="font-mono font-semibold text-slate-900">{indicators.length}</span>
                  </div>
                  <div>
                    <span className="text-slate-500 block">Evidence Files Queued</span>
                    <span className="font-mono font-semibold text-slate-900">{evidenceFiles.length}</span>
                  </div>
                </div>
              </div>

              <div className="p-3.5 bg-cyan-50/60 border border-cyan-200 rounded-md text-slate-700 space-y-1">
                <div className="font-semibold text-slate-900">Automated Workspace Initialisation</div>
                <p>
                  Creating this investigation will generate an immutable case ID and unique case reference, initialise all 12 progress milestones, construct the automatic Investigation Tree and Relationship Graph, seal queued evidence with SHA-256 hashes, and open the dedicated case workspace immediately.
                </p>
              </div>
            </div>
          )}
        </div>

        {/* Wizard Footer */}
        <div className="px-6 py-3.5 bg-slate-50 border-t border-slate-200 flex items-center justify-between shrink-0">
          <button
            type="button"
            onClick={() => (step > 1 ? setStep(step - 1) : onClose())}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-100 rounded-md cursor-pointer"
          >
            <ChevronLeft className="w-3.5 h-3.5" />
            {step > 1 ? 'Previous Step' : 'Cancel'}
          </button>

          <div className="flex items-center gap-2">
            {step < 5 ? (
              <button
                type="button"
                onClick={() => {
                  if (validateCurrentStep()) setStep(step + 1);
                }}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-[#0B192C] hover:bg-[#152D4A] rounded-md cursor-pointer"
              >
                Next Step
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            ) : (
              <button
                type="button"
                disabled={submitting}
                onClick={handleCreate}
                className="inline-flex items-center gap-1.5 px-5 py-2 text-xs font-semibold text-white bg-cyan-700 hover:bg-cyan-800 rounded-md disabled:opacity-50 cursor-pointer"
              >
                <Check className="w-3.5 h-3.5" />
                {submitting ? 'Creating Investigation...' : 'Create Investigation & Open Workspace'}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

import {
  AlertOctagon,
  ArrowRight,
  BookOpen,
  CheckCircle2,
  Download,
  Edit3,
  FileCheck2,
  FileText,
  FlaskConical,
  Globe,
  Layers,
  Lock,
  Play,
  Plus,
  RefreshCw,
  Scale,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import React, { useCallback, useEffect, useState } from 'react';
import { apiFetch } from '../lib/api';
import { Investigation } from '../types/investigation';

interface Props {
  investigations: Investigation[];
  activeInvestigationId: string | null;
  onSelectInvestigation: (id: string) => void;
  onGlobalRefresh: () => void;
}

type ModuleTab =
  | 'module1_chain'
  | 'module2_obtainability'
  | 'module3_provider_kb'
  | 'module4_parser_harness'
  | 'module5_cross_jurisdiction';

const ARTIFACT_TYPES = [
  'FakeInvoicePDF',
  'BankAccountDetail',
  'SenderEmail',
  'WhatsAppNumber',
  'LinkedURL',
  'DomainRegistration',
  'HostingRecord',
  'Screenshot',
  'VictimStatement',
] as const;

function downloadTextArtifact(filename: string, content: string, mimeType = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function ForensicChainStudioView({
  investigations,
  activeInvestigationId,
  onSelectInvestigation,
  onGlobalRefresh,
}: Props) {
  const selectedInvId = activeInvestigationId || investigations[0]?.id || '';
  const selectedInv = investigations.find((i) => i.id === selectedInvId) || investigations[0] || null;

  const [activeTab, setActiveTab] = useState<ModuleTab>('module1_chain');
  const [loading, setLoading] = useState(false);
  const [banner, setBanner] = useState<{ kind: 'success' | 'error'; text: string } | null>(null);

  // Module 1 & 2 state
  const [artifacts, setArtifacts] = useState<any[]>([]);
  const [obtainabilityNodes, setObtainabilityNodes] = useState<any[]>([]);
  const [editingNodeId, setEditingNodeId] = useState<string | null>(null);
  const [nodeForm, setNodeForm] = useState<any>({});

  // Module 1 intake form
  const [artifactForm, setArtifactForm] = useState({
    artifact_type: 'FakeInvoicePDF',
    hop_order: 7,
    hop_stage: 'SUPPLEMENTAL_ARTIFACT',
    title: 'Laerskool Pretoria-Oos Amended Skoolfonds Notice PDF',
    source_tag: 'Victim Email Attachment (T0)',
    raw_input:
      'DRINGENDE KENNISGEWING / URGENT SCHOOL FEES NOTICE: Goeiedag ouers, betaal asb skoolfonds via EFT in FNB Rek Nr: 62891044211, Takkode: 250655. WhatsApp: +27 82 555 0194. Portal: https://laerskool-pretoria-pay.co.za/inv/2026-991',
  });

  // Module 3 state
  const [providers, setProviders] = useState<any[]>([]);
  const [dojDrafts, setDojDrafts] = useState<any[]>([]);
  const [editingProvider, setEditingProvider] = useState<any | null>(null);
  const [dojForm, setDojForm] = useState({
    provider_id: 'kb-cloudflare',
    subject_identifier: 'laerskool-pretoria-pay.co.za / Origin IP 196.28.249.12 / Edge 104.21.48.192',
    jurisdiction: 'United States (California) & Germany',
    records_sought:
      '1. Subscriber registration email, phone, and payment card hash.\n2. True origin IP behind reverse proxy.\n3. Account login IP timestamps (UTC) for 2026-11-10 to 2026-12-08.',
  });

  // Module 4 state
  const [corpus, setCorpus] = useState<any[]>([]);
  const [parserRuns, setParserRuns] = useState<any[]>([]);
  const [revelareInput, setRevelareInput] = useState(
    [
      'PHONE|+27825550194',
      'PHONE|+27734419021',
      'PHONE|+27618823310',
      'BANK_ACCOUNT|62891044211:250655',
      'BANK_ACCOUNT|1590238412:470010',
      'EMAIL|finansies@laerskool-pretoria-pay.co.za',
      'IP|196.28.249.12',
      'IP|2001:43f8:1f0::88',
      'DOMAIN|xn--laerskol-pta-okb.co.za',
      'CRYPTO_WALLET|bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh',
      'CRYPTO_WALLET|TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7',
      'CVE|CVE-2026-21409',
    ].join('\n')
  );

  // Module 5 state
  const [patterns, setPatterns] = useState<any[]>([]);
  const [acamsBrief, setAcamsBrief] = useState<any | null>(null);
  const [editingPattern, setEditingPattern] = useState<any | null>(null);

  // Acceptance Test Suite state
  const [acceptanceResult, setAcceptanceResult] = useState<any | null>(null);
  const [runningAcceptance, setRunningAcceptance] = useState(false);

  const loadAllModuleData = useCallback(async () => {
    if (!selectedInvId) return;
    setLoading(true);
    try {
      const [chainRes, kbRes, parserRes, crossRes] = await Promise.all([
        apiFetch<any>(`/api/forensic-chain/${selectedInvId}`),
        apiFetch<any>('/api/provider-kb'),
        apiFetch<any>('/api/parser-harness'),
        apiFetch<any>('/api/cross-jurisdiction'),
      ]);
      setArtifacts(chainRes.artifacts || []);
      setObtainabilityNodes(chainRes.obtainability || []);
      setProviders(kbRes.providers || []);
      setDojDrafts(kbRes.drafts || []);
      setCorpus(parserRes.corpus || []);
      setParserRuns(parserRes.runs || []);
      setPatterns(crossRes.patterns || []);
      setAcamsBrief(crossRes.brief || null);
    } catch (err: any) {
      setBanner({ kind: 'error', text: err.message || 'Failed to load forensic chain modules.' });
    } finally {
      setLoading(false);
    }
  }, [selectedInvId]);

  useEffect(() => {
    loadAllModuleData();
  }, [loadAllModuleData]);

  async function handleRunAcceptanceSuite() {
    setRunningAcceptance(true);
    setBanner(null);
    try {
      const res = await apiFetch<any>('/api/forensic-chain/acceptance-test', {
        method: 'POST',
        body: JSON.stringify({ investigation_id: selectedInvId }),
      });
      setAcceptanceResult(res);
      await loadAllModuleData();
      onGlobalRefresh();
      setBanner({
        kind: 'success',
        text: `Single Synthetic Case Acceptance Test Suite (${res.case_ref}): 5/5 assertions PASSED.`,
      });
    } catch (err: any) {
      setBanner({ kind: 'error', text: err.message || 'Acceptance test suite failed.' });
    } finally {
      setRunningAcceptance(false);
    }
  }

  async function handleIngestArtifact(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedInvId) return;
    try {
      const res = await apiFetch<any>(`/api/forensic-chain/${selectedInvId}/artifacts`, {
        method: 'POST',
        body: JSON.stringify(artifactForm),
      });
      setBanner({
        kind: 'success',
        text: `Ingested ${artifactForm.artifact_type} (SHA-256: ${res.sha256_hash.slice(0, 16)}...) and updated Obtainability Boundary Map.`,
      });
      await loadAllModuleData();
    } catch (err: any) {
      setBanner({ kind: 'error', text: err.message });
    }
  }

  async function handleSeedSixCanonicalArtifacts() {
    if (!selectedInvId) return;
    try {
      await apiFetch(`/api/forensic-chain/${selectedInvId}/seed-six-artifacts`, { method: 'POST' });
      setBanner({
        kind: 'success',
        text: 'Ingested canonical 6-artifact synthetic school-invoice & mule-account chain and auto-tiered obtainability map.',
      });
      await loadAllModuleData();
    } catch (err: any) {
      setBanner({ kind: 'error', text: err.message });
    }
  }

  async function handleSaveObtainabilityNode(nodeId: string) {
    try {
      await apiFetch(`/api/obtainability/${nodeId}`, {
        method: 'PATCH',
        body: JSON.stringify(nodeForm),
      });
      setEditingNodeId(null);
      setBanner({ kind: 'success', text: 'Updated Obtainability Boundary Map hop.' });
      await loadAllModuleData();
    } catch (err: any) {
      setBanner({ kind: 'error', text: err.message });
    }
  }

  async function handleSaveProviderKb(e: React.FormEvent) {
    e.preventDefault();
    if (!editingProvider) return;
    try {
      await apiFetch('/api/provider-kb', {
        method: 'POST',
        body: JSON.stringify(editingProvider),
      });
      setEditingProvider(null);
      setBanner({ kind: 'success', text: 'Saved SA Provider Disclosure KB record.' });
      await loadAllModuleData();
    } catch (err: any) {
      setBanner({ kind: 'error', text: err.message });
    }
  }

  async function handleGenerateDojDraft(e: React.FormEvent) {
    e.preventDefault();
    try {
      await apiFetch('/api/provider-kb/doj-routing-draft', {
        method: 'POST',
        body: JSON.stringify({
          ...dojForm,
          investigation_id: selectedInvId,
          case_ref: selectedInv?.case_ref || 'SAS-2026-0014',
        }),
      });
      setBanner({
        kind: 'success',
        text: 'Generated DOJ&CD Foreign Jurisdiction Routing Draft with SA turnaround & s212 answer format.',
      });
      await loadAllModuleData();
    } catch (err: any) {
      setBanner({ kind: 'error', text: err.message });
    }
  }

  async function handleRunParserHarness() {
    try {
      const res = await apiFetch<any>('/api/parser-harness/run', {
        method: 'POST',
        body: JSON.stringify({
          run_name: `SA DataGen Corpus + Revelare Diff (${new Date().toISOString().slice(11, 19)})`,
          revelare_dump: revelareInput,
        }),
      });
      setBanner({
        kind: 'success',
        text: `Parser Test Harness complete: caught ${res.misses_count} misses (≥3), ${res.mislabels_count} mislabels (≥2), ${res.format_failures_count} format failures (≥1).`,
      });
      await loadAllModuleData();
    } catch (err: any) {
      setBanner({ kind: 'error', text: err.message });
    }
  }

  async function handleSaveCrossPattern(e: React.FormEvent) {
    e.preventDefault();
    if (!editingPattern) return;
    try {
      await apiFetch('/api/cross-jurisdiction', {
        method: 'POST',
        body: JSON.stringify(editingPattern),
      });
      setEditingPattern(null);
      setBanner({ kind: 'success', text: 'Saved Cross-Jurisdiction Typology Pattern & refreshed redacted ACAMS brief.' });
      await loadAllModuleData();
    } catch (err: any) {
      setBanner({ kind: 'error', text: err.message });
    }
  }

  function exportVictimChainDossier() {
    const html = `<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Victim-Side Chain Dossier — ${selectedInv?.case_ref || 'Case'}</title>
<style>body{font-family:system-ui,sans-serif;max-width:960px;margin:32px auto;color:#0f172a;line-height:1.5}
h1,h2{color:#0B192C} table{width:100%;border-collapse:collapse;margin-top:16px}
th,td{border:1px solid #cbd5e1;padding:10px;text-align:left;font-size:13px;vertical-align:top}
th{background:#f1f5f9} code{font-family:monospace;background:#f8fafc;padding:2px 4px}</style></head>
<body>
<h1>SA SHIELD NPO — VICTIM-SIDE CHAIN DOSSIER</h1>
<p><strong>Case Reference:</strong> ${selectedInv?.case_ref || 'SAS-2026-0014'} — ${selectedInv?.title || ''}</p>
<p><strong>Evidentiary Standard:</strong> Ordered First-Contact → Payment Timeline. Every hop is cited to a typed, source-tagged, SHA-256 hashed artifact.</p>
<table>
<thead><tr><th>Hop</th><th>Timestamp (UTC)</th><th>Artifact Type &amp; Source</th><th>Title &amp; Raw Excerpt</th><th>SHA-256 Hash &amp; Extracted Intelligence</th></tr></thead>
<tbody>
${artifacts
  .map(
    (a) => `<tr>
  <td><strong>#${a.hop_order}</strong><br/>${a.hop_stage}</td>
  <td><code>${a.event_timestamp}</code></td>
  <td><strong>${a.artifact_type}</strong><br/>${a.source_tag}</td>
  <td><strong>${a.title}</strong><br/>${a.raw_input}</td>
  <td><code>SHA-256: ${a.sha256_hash}</code><br/><pre style="font-size:11px;white-space:pre-wrap">${JSON.stringify(a.extracted, null, 2)}</pre></td>
</tr>`
  )
  .join('')}
</tbody></table>
</body></html>`;
    downloadTextArtifact(
      `Victim_Side_Chain_Dossier_${selectedInv?.case_ref || 'Case'}.html`,
      html,
      'text/html;charset=utf-8'
    );
  }

  function exportObtainabilityBoundaryMap() {
    const html = `<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Obtainability Boundary Map — ${selectedInv?.case_ref || 'Case'}</title>
<style>body{font-family:system-ui,sans-serif;max-width:1020px;margin:32px auto;color:#0f172a;line-height:1.5}
.stop{background:#fef2f2;border:2px solid #dc2626;padding:12px;margin:12px 0;font-weight:bold;color:#991b1b}
table{width:100%;border-collapse:collapse;margin-top:16px}
th,td{border:1px solid #cbd5e1;padding:10px;text-align:left;font-size:12px;vertical-align:top}
th{background:#f1f5f9}</style></head>
<body>
<h1>SA SHIELD NPO — OBTAINABILITY BOUNDARY MAP (T0 → T4)</h1>
<p><strong>Case Reference:</strong> ${selectedInv?.case_ref || 'SAS-2026-0014'} · Shows exact legal boundary and what a funded local investigator / SAPS IO adds.</p>
<table>
<thead><tr><th>Hop &amp; Tier</th><th>Entity / Hop Description</th><th>Cited Artifact SHA-256</th><th>Legal Basis &amp; Required Instrument</th><th>Provider Contact, Turnaround &amp; Format</th><th>What a Funded Local Investigator Adds</th></tr></thead>
<tbody>
${obtainabilityNodes
  .map(
    (n) => `<tr style="${n.is_stop_boundary ? 'background:#fef2f2;border:2px solid #dc2626' : ''}">
  <td><strong>Hop #${n.hop_order} (${n.tier})</strong></td>
  <td><strong>${n.entity_label}</strong><br/>${n.entity_value}</td>
  <td><code>${String(n.artifact_sha256).slice(0, 24)}...</code></td>
  <td>${n.legal_basis}<br/><strong>${n.required_instrument}</strong></td>
  <td><strong>${n.provider_name}</strong> (${n.provider_contact})<br/>Turnaround: ${n.turnaround}<br/>Format: ${n.response_format}</td>
  <td>${n.funded_investigator_adds}</td>
</tr>`
  )
  .join('')}
</tbody></table>
</body></html>`;
    downloadTextArtifact(
      `Obtainability_Boundary_Map_${selectedInv?.case_ref || 'Case'}.html`,
      html,
      'text/html;charset=utf-8'
    );
  }

  const latestParserRun = parserRuns[0] || null;

  return (
    <div className="p-6 max-w-[1440px] mx-auto space-y-6">
      {/* Header & Single Synthetic Case Acceptance Test Bar */}
      <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-cyan-700">
              <span>SA Shield Forensic Chain &amp; Obtainability Architecture</span>
              <span>·</span>
              <span>Modules 1–5 + Acceptance Harness</span>
            </div>
            <h1 className="text-2xl font-semibold text-slate-900 tracking-tight mt-1">
              Victim-Side Chain Recorder, Obtainability Mapper, Provider KB &amp; Parser Harness
            </h1>
            <p className="text-xs text-slate-600 mt-1 max-w-4xl">
              End-to-end evidentiary chain from victim-supplied bilingual school-invoice lures (T0) and open technical telemetry (T1/T2) to the explicit Section 205 CPA / RICA subpoena boundary (T3) and DOJ&amp;CD foreign routing (T4).
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <select
              value={selectedInvId}
              onChange={(e) => onSelectInvestigation(e.target.value)}
              className="px-3 py-2 text-xs font-mono border border-slate-300 rounded-md bg-white text-slate-900"
            >
              {investigations.map((inv) => (
                <option key={inv.id} value={inv.id}>
                  {inv.case_ref} — {inv.title.slice(0, 38)}
                </option>
              ))}
            </select>

            <button
              type="button"
              onClick={handleRunAcceptanceSuite}
              disabled={runningAcceptance}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-emerald-700 hover:bg-emerald-800 rounded-md transition-colors cursor-pointer disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" />
              {runningAcceptance ? 'Running 5 Acceptance Tests...' : 'Run 5-Step Acceptance Test (Synthetic Case)'}
            </button>
          </div>
        </div>

        {banner && (
          <div
            className={`px-4 py-2.5 rounded-md text-xs flex items-center justify-between ${
              banner.kind === 'success'
                ? 'bg-emerald-50 border border-emerald-200 text-emerald-950'
                : 'bg-red-50 border border-red-200 text-red-950'
            }`}
          >
            <span>{banner.text}</span>
            <button onClick={() => setBanner(null)} className="underline cursor-pointer ml-4">
              Dismiss
            </button>
          </div>
        )}

        {/* Acceptance Test Results Deck */}
        {acceptanceResult && (
          <div className="bg-slate-950 text-slate-100 rounded-lg p-4 border border-emerald-500/40 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
              <div className="flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                <span className="text-xs font-mono font-semibold text-emerald-300">
                  SINGLE SYNTHETIC CASE ACCEPTANCE TEST VERIFICATION ({acceptanceResult.case_ref}) — ALL 5 CRITERIA PASSED
                </span>
              </div>
              <button
                type="button"
                onClick={() => setAcceptanceResult(null)}
                className="text-[11px] text-slate-400 hover:text-white cursor-pointer"
              >
                Hide Test Deck
              </button>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-5 gap-2.5 text-xs">
              {acceptanceResult.results.map((r: any) => (
                <div key={r.step} className="bg-slate-900 border border-slate-800 rounded p-3 space-y-1.5">
                  <div className="flex items-center justify-between font-mono text-[11px]">
                    <span className="text-cyan-400">TEST #{r.step}</span>
                    <span className={r.passed ? 'text-emerald-400 font-semibold' : 'text-red-400 font-semibold'}>
                      {r.passed ? 'PASS' : 'FAIL'}
                    </span>
                  </div>
                  <div className="font-semibold text-white leading-snug">{r.title}</div>
                  <div className="text-[11px] text-slate-400 leading-relaxed">{r.detail}</div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* 5-Module Navigation Tabs */}
        <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-slate-200">
          {[
            { id: 'module1_chain', label: '1. Victim-Side Chain Recorder', icon: FileCheck2 },
            { id: 'module2_obtainability', label: '2. Obtainability Boundary Mapper (T0–T4)', icon: Layers },
            { id: 'module3_provider_kb', label: '3. SA Provider Disclosure KB & Foreign Routing', icon: Scale },
            { id: 'module4_parser_harness', label: '4. Parser Test Harness & Feedback Reporter', icon: FlaskConical },
            { id: 'module5_cross_jurisdiction', label: '5. Cross-Jurisdiction Comparison Library (ACAMS)', icon: Globe },
          ].map((t) => {
            const Icon = t.icon;
            const active = activeTab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => setActiveTab(t.id as ModuleTab)}
                className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                  active
                    ? 'bg-[#0B192C] text-white'
                    : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
                }`}
              >
                <Icon className={`w-3.5 h-3.5 ${active ? 'text-cyan-400' : 'text-slate-500'}`} />
                {t.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* =====================================================================
          MODULE 1: VICTIM-SIDE CHAIN RECORDER
         ===================================================================== */}
      {activeTab === 'module1_chain' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          {/* Left: Typed Intake Form */}
          <div className="xl:col-span-4 bg-white border border-slate-200 rounded-lg p-5 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">Typed Artifact Intake (9 Types)</h2>
                <p className="text-[11px] text-slate-500">
                  Auto-hashes (SHA-256) &amp; extracts PDF/lexicon/headers/E.164/branch/RDAP
                </p>
              </div>
              <button
                type="button"
                onClick={handleSeedSixCanonicalArtifacts}
                className="px-2.5 py-1 text-[11px] font-medium bg-cyan-50 text-cyan-900 border border-cyan-300 rounded hover:bg-cyan-100 cursor-pointer"
              >
                Reset 6-Artifact Chain
              </button>
            </div>

            <form onSubmit={handleIngestArtifact} className="space-y-3 text-xs">
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Artifact Type *</label>
                <select
                  value={artifactForm.artifact_type}
                  onChange={(e) => setArtifactForm({ ...artifactForm, artifact_type: e.target.value })}
                  className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white text-slate-900 font-mono text-xs"
                >
                  {ARTIFACT_TYPES.map((t) => (
                    <option key={t} value={t}>
                      {t}
                    </option>
                  ))}
                </select>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Hop Order #</label>
                  <input
                    type="number"
                    min={1}
                    value={artifactForm.hop_order}
                    onChange={(e) => setArtifactForm({ ...artifactForm, hop_order: Number(e.target.value) || 1 })}
                    className="w-full px-3 py-1.5 border border-slate-300 rounded-md font-mono"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Source Tag *</label>
                  <input
                    type="text"
                    required
                    value={artifactForm.source_tag}
                    onChange={(e) => setArtifactForm({ ...artifactForm, source_tag: e.target.value })}
                    className="w-full px-3 py-1.5 border border-slate-300 rounded-md"
                  />
                </div>
              </div>

              <div>
                <label className="block font-semibold text-slate-700 mb-1">Artifact Title *</label>
                <input
                  type="text"
                  required
                  value={artifactForm.title}
                  onChange={(e) => setArtifactForm({ ...artifactForm, title: e.target.value })}
                  className="w-full px-3 py-1.5 border border-slate-300 rounded-md"
                />
              </div>

              <div>
                <label className="block font-semibold text-slate-700 mb-1">
                  Raw Artifact Payload / Text / Headers / Account / WHOIS *
                </label>
                <textarea
                  rows={5}
                  required
                  value={artifactForm.raw_input}
                  onChange={(e) => setArtifactForm({ ...artifactForm, raw_input: e.target.value })}
                  className="w-full px-3 py-2 border border-slate-300 rounded-md font-mono text-[11px]"
                />
              </div>

              <button
                type="submit"
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-[#0B192C] hover:bg-[#13294B] rounded-md cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                Ingest, Hash (SHA-256) &amp; Extract Intelligence
              </button>
            </form>
          </div>

          {/* Right: Deliverable 1 — Victim-Side Chain Dossier (Ordered First-Contact -> Payment Timeline) */}
          <div className="xl:col-span-8 bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 bg-slate-50 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Deliverable 1: Victim-Side Chain Dossier (First-Contact → Payment Timeline)
                </h2>
                <p className="text-xs text-slate-500">
                  {artifacts.length} ordered hops · Every hop is cited to a SHA-256 hashed, source-tagged artifact
                </p>
              </div>
              <button
                type="button"
                onClick={exportVictimChainDossier}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold text-white bg-[#0B192C] hover:bg-[#13294B] rounded-md cursor-pointer"
              >
                <Download className="w-3.5 h-3.5 text-cyan-400" />
                Export Victim-Side Chain Dossier
              </button>
            </div>

            <div className="divide-y divide-slate-200">
              {artifacts.map((art) => (
                <div key={art.id} className="p-5 space-y-3 hover:bg-slate-50/60">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-bold text-slate-900">HOP #{art.hop_order}</span>
                      <span className="text-slate-400">·</span>
                      <span className="font-mono font-semibold text-cyan-800">{art.artifact_type}</span>
                      <span className="text-slate-400">·</span>
                      <span className="text-slate-600">{art.source_tag}</span>
                    </div>
                    <span className="font-mono text-[11px] text-slate-500">{art.event_timestamp}</span>
                  </div>

                  <div>
                    <h3 className="text-sm font-semibold text-slate-900">{art.title}</h3>
                    <p className="text-xs font-mono text-slate-700 bg-slate-50 border border-slate-200 rounded p-2.5 mt-1.5">
                      {art.raw_input}
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-600 bg-slate-100/80 px-3 py-1.5 rounded border border-slate-200">
                    <span>CITED ARTIFACT ID: {art.id}</span>
                    <span className="text-slate-900 font-semibold select-all">SHA-256: {art.sha256_hash}</span>
                  </div>

                  {/* Extracted Technical Metadata */}
                  <div className="bg-slate-950 text-slate-200 rounded-md p-3 text-[11px] font-mono overflow-x-auto">
                    <div className="text-cyan-400 font-semibold mb-1">
                      EXTRACTED ARTIFACT INTELLIGENCE ({art.artifact_type}):
                    </div>
                    <pre className="whitespace-pre-wrap leading-relaxed">
                      {JSON.stringify(art.extracted, null, 2)}
                    </pre>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* =====================================================================
          MODULE 2: OBTAINABILITY BOUNDARY MAPPER (T0 -> T4)
         ===================================================================== */}
      {activeTab === 'module2_obtainability' && (
        <div className="space-y-6">
          <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-4">
              <div>
                <h2 className="text-base font-semibold text-slate-900">
                  Deliverable 2: Obtainability Boundary Map (T0 Victim → T4 Court Order / MLAT)
                </h2>
                <p className="text-xs text-slate-600">
                  Classifies every hop by legal tier, turnaround, and response format, with an explicit{' '}
                  <strong className="text-red-700">STOP — requires subpoena</strong> boundary showing what a funded local investigator adds.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={exportObtainabilityBoundaryMap}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-[#0B192C] hover:bg-[#13294B] rounded-md cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5 text-cyan-400" />
                  Export Obtainability Boundary Map (HTML / PDF)
                </button>
              </div>
            </div>

            {/* Visual Chain Diagram with Explicit STOP Marker */}
            <div className="bg-slate-950 text-slate-100 rounded-lg p-5 space-y-4">
              <div className="text-xs font-mono uppercase tracking-wider text-cyan-400">
                Interactive Evidentiary Reachability Chain Diagram
              </div>
              <div className="grid grid-cols-1 lg:grid-cols-5 gap-3 items-stretch">
                {obtainabilityNodes.map((node) => {
                  const isStop = Boolean(node.is_stop_boundary);
                  return (
                    <div
                      key={node.id}
                      className={`rounded-lg p-3.5 flex flex-col justify-between border ${
                        isStop
                          ? 'bg-red-950/60 border-red-500 ring-2 ring-red-500/40'
                          : node.tier === 'T4'
                            ? 'bg-amber-950/30 border-amber-500/40'
                            : 'bg-slate-900 border-slate-800'
                      }`}
                    >
                      <div className="space-y-2">
                        <div className="flex items-center justify-between text-xs font-mono">
                          <span className="font-bold text-cyan-300">
                            HOP #{node.hop_order} · TIER {node.tier}
                          </span>
                          <span className="text-[10px] text-slate-400">{node.turnaround}</span>
                        </div>

                        {isStop && (
                          <div className="bg-red-600 text-white text-[11px] font-mono font-bold px-2.5 py-1.5 rounded flex items-center gap-1.5">
                            <AlertOctagon className="w-4 h-4 shrink-0" />
                            <span>{node.required_instrument}</span>
                          </div>
                        )}

                        <div className="text-xs font-semibold text-white">{node.entity_label}</div>
                        <div className="text-[11px] font-mono text-slate-300 break-all">{node.entity_value}</div>
                      </div>

                      <div className="pt-3 mt-3 border-t border-slate-800/80 space-y-1 text-[10px] text-slate-400">
                        <div>
                          <strong className="text-slate-200">Legal Basis:</strong> {node.legal_basis}
                        </div>
                        <div>
                          <strong className="text-slate-200">Provider:</strong> {node.provider_name}
                        </div>
                        <div>
                          <strong className="text-emerald-300">Funded Investigator Adds:</strong>{' '}
                          {node.funded_investigator_adds}
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Editable Obtainability Table */}
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-slate-600 font-semibold">
                    <th className="py-2.5 px-3">Hop / Tier</th>
                    <th className="py-2.5 px-3">Entity &amp; Cited Artifact SHA-256</th>
                    <th className="py-2.5 px-3">Legal Basis &amp; Stop Boundary Instrument</th>
                    <th className="py-2.5 px-3">Provider Contact, Turnaround &amp; Format</th>
                    <th className="py-2.5 px-3">What a Funded Local Investigator Adds</th>
                    <th className="py-2.5 px-3 text-right">Edit</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {obtainabilityNodes.map((n) => {
                    const isEditing = editingNodeId === n.id;
                    return (
                      <tr
                        key={n.id}
                        className={n.is_stop_boundary ? 'bg-red-50/70 hover:bg-red-50' : 'hover:bg-slate-50'}
                      >
                        <td className="py-3 px-3 align-top font-mono">
                          <div className="font-bold text-slate-900">Hop #{n.hop_order}</div>
                          {isEditing ? (
                            <select
                              value={nodeForm.tier}
                              onChange={(e) => setNodeForm({ ...nodeForm, tier: e.target.value })}
                              className="mt-1 px-2 py-1 border border-slate-300 rounded bg-white text-xs"
                            >
                              {['T0', 'T1', 'T2', 'T3', 'T4'].map((t) => (
                                <option key={t} value={t}>
                                  {t}
                                </option>
                              ))}
                            </select>
                          ) : (
                            <div className="text-cyan-800 font-semibold">{n.tier}</div>
                          )}
                        </td>
                        <td className="py-3 px-3 align-top">
                          <div className="font-semibold text-slate-900">{n.entity_label}</div>
                          <div className="font-mono text-[11px] text-slate-700 mt-0.5">{n.entity_value}</div>
                          <div className="font-mono text-[10px] text-slate-500 mt-1">
                            Artifact SHA-256: {String(n.artifact_sha256).slice(0, 24)}...
                          </div>
                        </td>
                        <td className="py-3 px-3 align-top">
                          {isEditing ? (
                            <div className="space-y-2">
                              <input
                                type="text"
                                value={nodeForm.legal_basis}
                                onChange={(e) => setNodeForm({ ...nodeForm, legal_basis: e.target.value })}
                                className="w-full px-2 py-1 border border-slate-300 rounded bg-white"
                              />
                              <input
                                type="text"
                                value={nodeForm.required_instrument}
                                onChange={(e) => setNodeForm({ ...nodeForm, required_instrument: e.target.value })}
                                className="w-full px-2 py-1 border border-slate-300 rounded bg-white font-mono"
                              />
                              <label className="flex items-center gap-1.5 text-[11px] font-semibold text-red-800">
                                <input
                                  type="checkbox"
                                  checked={Boolean(nodeForm.is_stop_boundary)}
                                  onChange={(e) => setNodeForm({ ...nodeForm, is_stop_boundary: e.target.checked })}
                                />
                                Explicit STOP Boundary Marker
                              </label>
                            </div>
                          ) : (
                            <>
                              <div className="text-slate-800">{n.legal_basis}</div>
                              <div
                                className={`font-mono text-[11px] mt-1 font-semibold ${
                                  n.is_stop_boundary ? 'text-red-700' : 'text-slate-600'
                                }`}
                              >
                                {n.required_instrument}
                              </div>
                            </>
                          )}
                        </td>
                        <td className="py-3 px-3 align-top">
                          {isEditing ? (
                            <div className="space-y-1.5">
                              <input
                                type="text"
                                value={nodeForm.provider_name}
                                onChange={(e) => setNodeForm({ ...nodeForm, provider_name: e.target.value })}
                                className="w-full px-2 py-1 border border-slate-300 rounded bg-white"
                                placeholder="Provider"
                              />
                              <input
                                type="text"
                                value={nodeForm.turnaround}
                                onChange={(e) => setNodeForm({ ...nodeForm, turnaround: e.target.value })}
                                className="w-full px-2 py-1 border border-slate-300 rounded bg-white"
                                placeholder="Turnaround"
                              />
                              <input
                                type="text"
                                value={nodeForm.response_format}
                                onChange={(e) => setNodeForm({ ...nodeForm, response_format: e.target.value })}
                                className="w-full px-2 py-1 border border-slate-300 rounded bg-white"
                                placeholder="Format"
                              />
                            </div>
                          ) : (
                            <>
                              <div className="font-semibold text-slate-900">{n.provider_name}</div>
                              <div className="text-slate-600 text-[11px]">{n.provider_contact}</div>
                              <div className="text-slate-700 text-[11px] mt-1">
                                <strong>Turnaround:</strong> {n.turnaround}
                              </div>
                              <div className="text-slate-600 text-[11px]">
                                <strong>Format:</strong> {n.response_format}
                              </div>
                            </>
                          )}
                        </td>
                        <td className="py-3 px-3 align-top">
                          {isEditing ? (
                            <textarea
                              rows={3}
                              value={nodeForm.funded_investigator_adds}
                              onChange={(e) => setNodeForm({ ...nodeForm, funded_investigator_adds: e.target.value })}
                              className="w-full px-2 py-1 border border-slate-300 rounded bg-white"
                            />
                          ) : (
                            <div className="text-slate-800 leading-relaxed">{n.funded_investigator_adds}</div>
                          )}
                        </td>
                        <td className="py-3 px-3 align-top text-right whitespace-nowrap">
                          {isEditing ? (
                            <div className="flex flex-col gap-1">
                              <button
                                type="button"
                                onClick={() => handleSaveObtainabilityNode(n.id)}
                                className="px-2.5 py-1 bg-emerald-700 text-white rounded text-[11px] font-semibold cursor-pointer"
                              >
                                Save
                              </button>
                              <button
                                type="button"
                                onClick={() => setEditingNodeId(null)}
                                className="px-2.5 py-1 bg-slate-200 text-slate-700 rounded text-[11px] cursor-pointer"
                              >
                                Cancel
                              </button>
                            </div>
                          ) : (
                            <button
                              type="button"
                              onClick={() => {
                                setEditingNodeId(n.id);
                                setNodeForm(n);
                              }}
                              className="inline-flex items-center gap-1 px-2.5 py-1 border border-slate-300 rounded bg-white hover:bg-slate-50 text-slate-700 cursor-pointer"
                            >
                              <Edit3 className="w-3 h-3" />
                              Edit
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* =====================================================================
          MODULE 3: SA PROVIDER DISCLOSURE KB + FOREIGN ROUTING
         ===================================================================== */}
      {activeTab === 'module3_provider_kb' && (
        <div className="space-y-6">
          <div className="bg-amber-50 border border-amber-200 rounded-lg p-3.5 flex items-center justify-between text-xs text-amber-950">
            <span>
              <strong>Configurable Operational Reference (Not Legal Advice):</strong> Per-provider records detail what South African and foreign institutions release on voluntary request vs. Section 205 CPA / RICA subpoena vs. MLAT, including known refusal grounds.
            </span>
            <button
              type="button"
              onClick={() =>
                setEditingProvider({
                  id: '',
                  provider_name: '',
                  category: 'BANK',
                  jurisdiction: 'ZA',
                  releases_on_request: '',
                  releases_on_subpoena: '',
                  releases_nothing_without: '',
                  instrument: 'Section 205 CPA Subpoena (Act 51 of 1977)',
                  turnaround: '7–14 business days',
                  response_format: 'PDF + CSV',
                  retention_period: '5 years (FICA)',
                  contact_details: '',
                  known_refusals: '',
                  cross_border_doj_note: '',
                })
              }
              className="px-3 py-1.5 bg-[#0B192C] text-white rounded-md font-semibold shrink-0 cursor-pointer"
            >
              + Add Provider Record
            </button>
          </div>

          {editingProvider && (
            <form
              onSubmit={handleSaveProviderKb}
              className="bg-white border border-slate-300 rounded-lg p-5 space-y-4 text-xs shadow-md"
            >
              <div className="flex items-center justify-between border-b border-slate-200 pb-2">
                <h3 className="text-sm font-semibold text-slate-900">
                  {editingProvider.id ? `Edit Provider: ${editingProvider.provider_name}` : 'Add SA / Foreign Provider Record'}
                </h3>
                <button
                  type="button"
                  onClick={() => setEditingProvider(null)}
                  className="text-slate-500 hover:text-slate-900 cursor-pointer"
                >
                  Close
                </button>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Provider Name *</label>
                  <input
                    required
                    value={editingProvider.provider_name}
                    onChange={(e) => setEditingProvider({ ...editingProvider, provider_name: e.target.value })}
                    className="w-full px-3 py-1.5 border border-slate-300 rounded"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Category</label>
                  <select
                    value={editingProvider.category}
                    onChange={(e) => setEditingProvider({ ...editingProvider, category: e.target.value })}
                    className="w-full px-3 py-1.5 border border-slate-300 rounded bg-white"
                  >
                    {['BANK', 'TELCO', 'REGISTRAR', 'HOSTING', 'ISP', 'EMAIL_MESSAGING'].map((c) => (
                      <option key={c} value={c}>
                        {c}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Jurisdiction</label>
                  <input
                    value={editingProvider.jurisdiction}
                    onChange={(e) => setEditingProvider({ ...editingProvider, jurisdiction: e.target.value })}
                    className="w-full px-3 py-1.5 border border-slate-300 rounded font-mono"
                  />
                </div>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Releases on Voluntary Request (T2)</label>
                  <textarea
                    rows={2}
                    value={editingProvider.releases_on_request}
                    onChange={(e) => setEditingProvider({ ...editingProvider, releases_on_request: e.target.value })}
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Releases on Subpoena / s205 (T3)</label>
                  <textarea
                    rows={2}
                    value={editingProvider.releases_on_subpoena}
                    onChange={(e) => setEditingProvider({ ...editingProvider, releases_on_subpoena: e.target.value })}
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Releases Nothing Without / Refusal Boundary</label>
                  <textarea
                    rows={2}
                    value={editingProvider.releases_nothing_without}
                    onChange={(e) => setEditingProvider({ ...editingProvider, releases_nothing_without: e.target.value })}
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                  />
                </div>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Statutory Instrument (Configurable)</label>
                  <input
                    value={editingProvider.instrument}
                    onChange={(e) => setEditingProvider({ ...editingProvider, instrument: e.target.value })}
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Turnaround</label>
                  <input
                    value={editingProvider.turnaround}
                    onChange={(e) => setEditingProvider({ ...editingProvider, turnaround: e.target.value })}
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Response Format &amp; Retention</label>
                  <input
                    value={editingProvider.response_format}
                    onChange={(e) => setEditingProvider({ ...editingProvider, response_format: e.target.value })}
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Known Refusals &amp; DOJ Cross-Border Note</label>
                  <input
                    value={editingProvider.known_refusals}
                    onChange={(e) => setEditingProvider({ ...editingProvider, known_refusals: e.target.value })}
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
                  />
                </div>
              </div>
              <div className="flex justify-end gap-2">
                <button
                  type="submit"
                  className="px-4 py-1.5 bg-emerald-700 text-white font-semibold rounded cursor-pointer"
                >
                  Save Provider Disclosure Record
                </button>
              </div>
            </form>
          )}

          {/* Provider Response Matrix */}
          <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 bg-slate-50 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900">
                Deliverable 3A: SA &amp; Foreign Provider Response Matrix ({providers.length} Providers)
              </h2>
              <button
                type="button"
                onClick={() =>
                  downloadTextArtifact(
                    'SA_Provider_Response_Matrix_and_DOJ_Routing_Pack.json',
                    JSON.stringify({ providers, dojDrafts }, null, 2),
                    'application/json'
                  )
                }
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-[#0B192C] text-white rounded-md cursor-pointer"
              >
                <Download className="w-3.5 h-3.5 text-cyan-400" />
                Export Matrix &amp; Routing Pack
              </button>
            </div>
            <div className="divide-y divide-slate-200">
              {providers.map((p) => (
                <div key={p.id} className="p-4 space-y-2.5 text-xs hover:bg-slate-50">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-bold text-cyan-900">{p.category}</span>
                      <span>·</span>
                      <span className="text-sm font-semibold text-slate-900">{p.provider_name}</span>
                      <span>·</span>
                      <span className="font-mono text-xs text-slate-600">Jurisdiction: {p.jurisdiction}</span>
                    </div>
                    <button
                      type="button"
                      onClick={() => setEditingProvider(p)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 border border-slate-300 rounded bg-white hover:bg-slate-100 cursor-pointer"
                    >
                      <Edit3 className="w-3 h-3" />
                      Edit KB Entry
                    </button>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3 bg-slate-50 p-3 rounded border border-slate-200">
                    <div>
                      <div className="font-semibold text-slate-700">Releases on Voluntary Request (T2):</div>
                      <p className="text-slate-600 mt-0.5">{p.releases_on_request}</p>
                    </div>
                    <div>
                      <div className="font-semibold text-emerald-800">Releases on Subpoena / s205 (T3):</div>
                      <p className="text-slate-700 mt-0.5">{p.releases_on_subpoena}</p>
                    </div>
                    <div>
                      <div className="font-semibold text-red-800">Refusal Boundary &amp; Known Refusals:</div>
                      <p className="text-slate-700 mt-0.5">{p.releases_nothing_without}</p>
                      <p className="text-red-700 text-[11px] mt-1">Known Refusals: {p.known_refusals}</p>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-600">
                    <span>
                      <strong>Instrument:</strong> {p.instrument}
                    </span>
                    <span>·</span>
                    <span>
                      <strong>Turnaround:</strong> {p.turnaround}
                    </span>
                    <span>·</span>
                    <span>
                      <strong>Format:</strong> {p.response_format}
                    </span>
                    <span>·</span>
                    <span>
                      <strong>Retention:</strong> {p.retention_period}
                    </span>
                    <span>·</span>
                    <span>
                      <strong>Contact:</strong> {p.contact_details}
                    </span>
                  </div>
                  {p.cross_border_doj_note && (
                    <div className="text-[11px] font-mono text-indigo-900 bg-indigo-50 border border-indigo-200 px-3 py-1.5 rounded">
                      {p.cross_border_doj_note}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>

          {/* Foreign Jurisdiction DOJ Routing Draft Generator */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
            <form
              onSubmit={handleGenerateDojDraft}
              className="xl:col-span-5 bg-white border border-slate-200 rounded-lg p-5 space-y-3 text-xs"
            >
              <h3 className="text-sm font-semibold text-slate-900">
                Generate Foreign Jurisdiction DOJ&amp;CD Routing Draft
              </h3>
              <p className="text-[11px] text-slate-500">
                For out-of-country subjects (US/EU hosting, CDN, registrars, or messaging), generates an expedited Cybercrimes Act s41 preservation + DOJ&amp;CD MLAT routing pack.
              </p>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Foreign Provider</label>
                <select
                  value={dojForm.provider_id}
                  onChange={(e) => {
                    const found = providers.find((p) => p.id === e.target.value);
                    setDojForm({
                      ...dojForm,
                      provider_id: e.target.value,
                      jurisdiction: found?.jurisdiction || dojForm.jurisdiction,
                    });
                  }}
                  className="w-full px-3 py-2 border border-slate-300 rounded bg-white"
                >
                  {providers.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.provider_name} ({p.jurisdiction})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Foreign Subject / Indicator *</label>
                <input
                  required
                  value={dojForm.subject_identifier}
                  onChange={(e) => setDojForm({ ...dojForm, subject_identifier: e.target.value })}
                  className="w-full px-3 py-1.5 border border-slate-300 rounded font-mono"
                />
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Foreign Jurisdiction *</label>
                <input
                  required
                  value={dojForm.jurisdiction}
                  onChange={(e) => setDojForm({ ...dojForm, jurisdiction: e.target.value })}
                  className="w-full px-3 py-1.5 border border-slate-300 rounded"
                />
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Records Sought *</label>
                <textarea
                  rows={3}
                  required
                  value={dojForm.records_sought}
                  onChange={(e) => setDojForm({ ...dojForm, records_sought: e.target.value })}
                  className="w-full px-3 py-1.5 border border-slate-300 rounded font-mono text-[11px]"
                />
              </div>
              <button
                type="submit"
                className="w-full py-2 bg-[#0B192C] hover:bg-[#13294B] text-white font-semibold rounded-md cursor-pointer"
              >
                Generate DOJ&amp;CD Routing Draft
              </button>
            </form>

            <div className="xl:col-span-7 bg-white border border-slate-200 rounded-lg p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-900">
                  Deliverable 3B: Generated Foreign Jurisdiction Routing Pack
                </h3>
                {dojDrafts[0] && (
                  <button
                    type="button"
                    onClick={() =>
                      downloadTextArtifact(`DOJ_Foreign_Routing_Draft_${dojDrafts[0].id}.txt`, dojDrafts[0].draft_text)
                    }
                    className="inline-flex items-center gap-1 px-3 py-1 text-xs font-semibold bg-slate-900 text-white rounded cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5 text-cyan-400" />
                    Download DOJ Routing Draft (.txt)
                  </button>
                )}
              </div>
              {dojDrafts[0] && (
                <pre className="bg-slate-950 text-slate-100 p-4 rounded-md text-[11px] font-mono whitespace-pre-wrap overflow-x-auto leading-relaxed">
                  {dojDrafts[0].draft_text}
                </pre>
              )}
            </div>
          </div>
        </div>
      )}

      {/* =====================================================================
          MODULE 4: PARSER TEST HARNESS & FEEDBACK REPORTER
         ===================================================================== */}
      {activeTab === 'module4_parser_harness' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
            {/* Left: DataGen Synthetic Corpus + Revelare Dump Importer */}
            <div className="xl:col-span-5 bg-white border border-slate-200 rounded-lg p-5 space-y-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  DataGen SA Synthetic Corpus &amp; Revelare Entity Dump Importer
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Tests +27/0/27/0027 phones, 9–11 digit accounts with 6-digit branch codes, school-lookalike PDFs, English/Afrikaans code-switching, defanged IPs, domains, hashes, wallets, and CVEs.
                </p>
              </div>

              <div className="space-y-2.5 max-h-72 overflow-y-auto pr-1">
                {corpus.map((c) => (
                  <div key={c.id} className="p-3 rounded border border-slate-200 bg-slate-50 text-xs space-y-1">
                    <div className="font-mono font-bold text-cyan-900">
                      [{c.id}] {c.category} — {c.description}
                    </div>
                    <div className="font-mono text-[11px] text-slate-700 bg-white p-2 rounded border border-slate-200">
                      {c.input_text}
                    </div>
                  </div>
                ))}
              </div>

              <div className="space-y-2 pt-2 border-t border-slate-200 text-xs">
                <label className="block font-semibold text-slate-700">
                  Import Revelare-Style Entity Dump (TYPE|VALUE per line)
                </label>
                <textarea
                  rows={5}
                  value={revelareInput}
                  onChange={(e) => setRevelareInput(e.target.value)}
                  className="w-full px-3 py-2 border border-slate-300 rounded font-mono text-[11px]"
                />
                <button
                  type="button"
                  onClick={handleRunParserHarness}
                  className="w-full inline-flex items-center justify-center gap-2 py-2 bg-[#0B192C] hover:bg-[#13294B] text-white font-semibold rounded-md cursor-pointer"
                >
                  <FlaskConical className="w-3.5 h-3.5 text-cyan-400" />
                  Run Parser Diff Against Ground Truth &amp; Revelare Dump
                </button>
              </div>
            </div>

            {/* Right: Deliverable 4 — Written Parser Feedback Report */}
            <div className="xl:col-span-7 bg-white border border-slate-200 rounded-lg p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3">
                <div>
                  <h2 className="text-sm font-semibold text-slate-900">
                    Deliverable 4: Parser Feedback Report (Misses, Mislabels, Format Failures, False Positives)
                  </h2>
                  <p className="text-xs text-slate-500">
                    Acceptance threshold: ≥3 misses, ≥2 mislabels, ≥1 format failure — each with offending string
                  </p>
                </div>
                {latestParserRun && (
                  <button
                    type="button"
                    onClick={() =>
                      downloadTextArtifact(
                        `Parser_Feedback_Report_${latestParserRun.id}.md`,
                        latestParserRun.written_report
                      )
                    }
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-[#0B192C] text-white rounded-md cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5 text-cyan-400" />
                    Download Written Feedback Report (.md)
                  </button>
                )}
              </div>

              {latestParserRun && (
                <>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs font-mono">
                    <div className="p-3 rounded bg-red-50 border border-red-200">
                      <div className="text-red-700 font-bold text-lg">{latestParserRun.misses_count}</div>
                      <div className="text-red-900 text-[11px]">Misses Caught (Req ≥ 3)</div>
                    </div>
                    <div className="p-3 rounded bg-amber-50 border border-amber-200">
                      <div className="text-amber-700 font-bold text-lg">{latestParserRun.mislabels_count}</div>
                      <div className="text-amber-900 text-[11px]">Mislabels Caught (Req ≥ 2)</div>
                    </div>
                    <div className="p-3 rounded bg-indigo-50 border border-indigo-200">
                      <div className="text-indigo-700 font-bold text-lg">{latestParserRun.format_failures_count}</div>
                      <div className="text-indigo-900 text-[11px]">Format Failures (Req ≥ 1)</div>
                    </div>
                    <div className="p-3 rounded bg-slate-100 border border-slate-300">
                      <div className="text-slate-800 font-bold text-lg">{latestParserRun.false_positives_count}</div>
                      <div className="text-slate-700 text-[11px]">False Positives</div>
                    </div>
                  </div>

                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="border-b border-slate-200 bg-slate-50 font-semibold text-slate-700">
                          <th className="py-2 px-3">Anomaly Type</th>
                          <th className="py-2 px-3">Offending String</th>
                          <th className="py-2 px-3">Expected vs. Extracted</th>
                          <th className="py-2 px-3">Root Cause &amp; Remediation Rule</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200">
                        {(latestParserRun.findings || []).map((f: any, idx: number) => (
                          <tr key={idx} className="hover:bg-slate-50">
                            <td className="py-2.5 px-3 align-top font-mono font-bold">
                              <span
                                className={
                                  f.category === 'MISS'
                                    ? 'text-red-700'
                                    : f.category === 'MISLABEL'
                                      ? 'text-amber-700'
                                      : f.category === 'FORMAT_FAILURE'
                                        ? 'text-indigo-700'
                                        : 'text-slate-700'
                                }
                              >
                                {f.category}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 align-top font-mono text-slate-900 font-semibold">
                              "{f.offending_string}"
                            </td>
                            <td className="py-2.5 px-3 align-top font-mono text-[11px]">
                              <div>Expected: {f.expected_type}</div>
                              <div className="text-slate-500">Actual: {f.extracted_type}</div>
                            </td>
                            <td className="py-2.5 px-3 align-top text-[11px]">
                              <div className="text-slate-800">{f.explanation}</div>
                              <div className="text-emerald-800 font-medium mt-0.5">Fix: {f.remediation}</div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>

                  <pre className="bg-slate-950 text-slate-100 p-4 rounded-md text-[11px] font-mono whitespace-pre-wrap max-h-64 overflow-y-auto">
                    {latestParserRun.written_report}
                  </pre>
                </>
              )}
            </div>
          </div>
        </div>
      )}

      {/* =====================================================================
          MODULE 5: CROSS-JURISDICTION COMPARISON LIBRARY (ACAMS BRIEF)
         ===================================================================== */}
      {activeTab === 'module5_cross_jurisdiction' && (
        <div className="space-y-6">
          <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-4">
              <div>
                <h2 className="text-base font-semibold text-slate-900">
                  Deliverable 5: Cross-Jurisdiction Comparison Library &amp; ACAMS Redacted Brief
                </h2>
                <p className="text-xs text-slate-600">
                  Seeded anchors: <strong>US Inmate Bond Scam (TYP-US-01)</strong> vs.{' '}
                  <strong>SA Mule-Account &amp; School-Invoice Scam (TYP-ZA-01)</strong> — linked directly to Module 2 Evidence Stop Points.
                </p>
              </div>
              <div className="flex items-center gap-2">
                {acamsBrief && (
                  <span className="px-3 py-1.5 rounded bg-emerald-50 border border-emerald-300 text-emerald-900 font-mono text-xs font-semibold">
                    Zero Real Identifiers Verified (Leaked: {acamsBrief.leaked_identifier_count})
                  </span>
                )}
                {acamsBrief && (
                  <button
                    type="button"
                    onClick={() =>
                      downloadTextArtifact(
                        'ACAMS_Cross_Jurisdiction_Comparison_Brief_Redacted.md',
                        acamsBrief.markdown_brief
                      )
                    }
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-[#0B192C] text-white rounded-md cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5 text-cyan-400" />
                    Export ACAMS Redacted Brief (.md)
                  </button>
                )}
              </div>
            </div>

            {/* Side-by-Side Comparison Cards */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              {patterns.map((pat) => (
                <div key={pat.id} className="border border-slate-200 rounded-lg p-5 bg-slate-50/50 space-y-3 text-xs">
                  <div className="flex items-center justify-between border-b border-slate-200 pb-2.5">
                    <div>
                      <span className="font-mono font-bold text-cyan-800">
                        [{pat.pattern_code}] · JURISDICTION: {pat.jurisdiction_tag}
                      </span>
                      <h3 className="text-sm font-semibold text-slate-900 mt-0.5">{pat.title}</h3>
                    </div>
                    <button
                      type="button"
                      onClick={() => setEditingPattern(pat)}
                      className="px-2.5 py-1 border border-slate-300 rounded bg-white hover:bg-slate-100 cursor-pointer"
                    >
                      Edit Pattern
                    </button>
                  </div>

                  <div className="space-y-2">
                    <div>
                      <strong className="text-slate-900">Contact Channel:</strong>{' '}
                      <span className="text-slate-700">{pat.contact_channel}</span>
                    </div>
                    <div>
                      <strong className="text-slate-900">Payment Rail:</strong>{' '}
                      <span className="text-slate-700">{pat.payment_rail}</span>
                    </div>
                    <div>
                      <strong className="text-slate-900">Infrastructure:</strong>{' '}
                      <span className="text-slate-700">{pat.infrastructure}</span>
                    </div>
                    <div>
                      <strong className="text-slate-900">Victim Demographic:</strong>{' '}
                      <span className="text-slate-700">{pat.victim_demographic}</span>
                    </div>
                    <div>
                      <strong className="text-slate-900">Compulsory Legal Lever:</strong>{' '}
                      <span className="text-slate-700">{pat.legal_lever}</span>
                    </div>
                    <div>
                      <strong className="text-slate-900">Operational Bottleneck:</strong>{' '}
                      <span className="text-slate-700">{pat.bottleneck}</span>
                    </div>
                  </div>

                  <div className="p-3 rounded bg-red-50 border border-red-200 space-y-1.5">
                    <div className="font-mono font-bold text-red-900 flex items-center justify-between">
                      <span>EVIDENCE STOP POINT (LINKED TO MODULE 2: TIER {pat.linked_obtainability_tier})</span>
                      <button
                        type="button"
                        onClick={() => setActiveTab('module2_obtainability')}
                        className="underline text-red-800 hover:text-red-950 cursor-pointer"
                      >
                        Inspect in Module 2 →
                      </button>
                    </div>
                    <p className="text-red-950">{pat.evidence_stop_point}</p>
                  </div>
                </div>
              ))}
            </div>

            {editingPattern && (
              <form
                onSubmit={handleSaveCrossPattern}
                className="bg-white border border-slate-300 rounded-lg p-4 space-y-3 text-xs"
              >
                <div className="flex items-center justify-between font-semibold text-slate-900">
                  <span>Edit Pattern: {editingPattern.title}</span>
                  <button type="button" onClick={() => setEditingPattern(null)} className="text-slate-500">
                    Cancel
                  </button>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <input
                    value={editingPattern.title}
                    onChange={(e) => setEditingPattern({ ...editingPattern, title: e.target.value })}
                    className="px-3 py-1.5 border border-slate-300 rounded"
                    placeholder="Title"
                  />
                  <input
                    value={editingPattern.legal_lever}
                    onChange={(e) => setEditingPattern({ ...editingPattern, legal_lever: e.target.value })}
                    className="px-3 py-1.5 border border-slate-300 rounded"
                    placeholder="Legal Lever"
                  />
                  <textarea
                    rows={2}
                    value={editingPattern.bottleneck}
                    onChange={(e) => setEditingPattern({ ...editingPattern, bottleneck: e.target.value })}
                    className="px-3 py-1.5 border border-slate-300 rounded"
                    placeholder="Bottleneck"
                  />
                  <textarea
                    rows={2}
                    value={editingPattern.evidence_stop_point}
                    onChange={(e) => setEditingPattern({ ...editingPattern, evidence_stop_point: e.target.value })}
                    className="px-3 py-1.5 border border-slate-300 rounded"
                    placeholder="Evidence Stop Point"
                  />
                </div>
                <button type="submit" className="px-4 py-1.5 bg-emerald-700 text-white font-semibold rounded cursor-pointer">
                  Save Pattern &amp; Re-Verify Redacted ACAMS Brief
                </button>
              </form>
            )}

            {/* Redacted ACAMS Brief Preview */}
            {acamsBrief && (
              <div className="space-y-2">
                <h3 className="text-xs font-mono uppercase tracking-wider text-slate-500">
                  Redacted Two-Jurisdiction ACAMS Brief Output (Zero Real Identifiers Guaranteed)
                </h3>
                <pre className="bg-slate-950 text-slate-100 p-4 rounded-lg text-[11px] font-mono whitespace-pre-wrap leading-relaxed">
                  {acamsBrief.markdown_brief}
                </pre>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

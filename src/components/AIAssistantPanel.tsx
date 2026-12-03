import { Copy, ShieldAlert, ShieldCheck, Sparkles } from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { apiFetch } from '../lib/api';
import { Investigation } from '../types/investigation';

interface Props {
  investigations: Investigation[];
  initialInvestigationId: string | null;
}

const AI_TASKS = [
  { id: 'EVIDENCE_SUMMARISATION', label: '1. Summarise Preserved Evidence', desc: 'Synthesise sealed evidence, email analyses, and messaging records citing [EV-...] IDs.' },
  { id: 'INDICATOR_EXTRACTION', label: '2. Suggest Unformalised Indicators', desc: 'Scan notes, emails, and lures for candidate IOCs requiring investigator verification.' },
  { id: 'SCAM_CLASSIFICATION', label: '3. Suggest Scam Classification & Offences', desc: 'Non-conclusive mapping to SA scam modus operandi and Cybercrimes Act considerations.' },
  { id: 'TECHNICAL_ANALYSIS', label: '4. Technical Infrastructure Analysis', desc: 'Structured analysis of DNS/RDAP/ASN/TLS enrichment and email header hops.' },
  { id: 'METHODOLOGY_SUGGESTIONS', label: '5. Suggest Next Investigative Steps', desc: 'Actionable passive intelligence checks, preservation steps, and Section 205 priorities.' },
  { id: 'INTELLIGENCE_CORRELATION', label: '6. Cross-Case Intelligence Correlation', desc: 'Technical correlation hypotheses across authorised cases (never attributing ownership).' },
  { id: 'FINDING_DRAFTS', label: '7. Draft Structured Investigation Findings', desc: 'Separates Verified Observations, Technical Assessments, Allegations, and Unknown Gaps.' },
  { id: 'CHRONOLOGICAL_SUMMARY', label: '8. Generate Chronological Case Summary', desc: 'Dated narrative built strictly from recorded timeline events and dated evidence.' },
  { id: 'DRAFT_ABUSE_COMPLAINT', label: '9. Draft Provider Abuse / Takedown Report', desc: 'POPIA-minimised technical abuse submission stripping victim PII.' },
  { id: 'DRAFT_SAPS_REFERRAL', label: '10. Draft SAPS / Hawks Referral Brief', desc: 'Structured referral narrative for law enforcement (non-affidavit, review required).' },
  { id: 'VICTIM_SUMMARY', label: '11. Draft Plain-Language Victim Summary', desc: 'Clear, empathetic update explaining documented facts and protective next steps.' },
  { id: 'IDENTIFY_MISSING_EVIDENCE', label: '12. Highlight Evidence Gaps & Contradictions', desc: 'Spots unverified relationships, missing custody records, and subpoena gaps.' },
  { id: 'RECOMMEND_REDACTIONS', label: '13. Recommend POPIA Redactions', desc: 'Identifies sensitive fields requiring masking for SAPS, abuse providers, or banks.' },
] as const;

interface AIProviderInfo {
  id: 'gemini' | 'private_openai';
  label: string;
  configured: boolean;
  model: string;
}

export function AIAssistantPanel({ investigations, initialInvestigationId }: Props) {
  const [invId, setInvId] = useState(initialInvestigationId || investigations[0]?.id || '');
  const [task, setTask] = useState<(typeof AI_TASKS)[number]['id']>('EVIDENCE_SUMMARISATION');
  const [customFocus, setCustomFocus] = useState('');
  const [allowSensitiveTransmission, setAllowSensitiveTransmission] = useState(false);
  const [relatedIds, setRelatedIds] = useState<string[]>([]);
  const [providers, setProviders] = useState<AIProviderInfo[]>([]);
  const [selectedProvider, setSelectedProvider] = useState<'gemini' | 'private_openai'>('gemini');

  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<{
    draft: string;
    model: string;
    provider?: string;
    redactedBeforeTransmission?: boolean;
    caseRef: string;
    generatedAt: string;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!invId && investigations.length > 0) {
      setInvId(initialInvestigationId || investigations[0].id);
    }
  }, [investigations, initialInvestigationId, invId]);

  useEffect(() => {
    apiFetch<{
      geminiConfigured: boolean;
      geminiModel: string;
      privateOpenAIConfigured: boolean;
      privateOpenAIModel: string | null;
    }>('/api/ai/providers')
      .then((res) => {
        setProviders([
          {
            id: 'gemini',
            label: 'Google Gemini (Server Env)',
            configured: Boolean(res.geminiConfigured),
            model: res.geminiModel || 'gemini-4-hydrogen',
          },
          {
            id: 'private_openai',
            label: 'Private OpenAI-Compatible',
            configured: Boolean(res.privateOpenAIConfigured),
            model: res.privateOpenAIModel || 'AI_PRIVATE_BASE_URL not set',
          },
        ]);
      })
      .catch(() => {});
  }, []);

  function toggleRelatedId(id: string) {
    setRelatedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  }

  async function handleGenerate(e: React.FormEvent) {
    e.preventDefault();
    if (!invId) return;
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const res = await apiFetch<any>('/api/ai/assist', {
        method: 'POST',
        body: JSON.stringify({
          investigation_id: invId,
          task,
          customFocus,
          allowSensitiveTransmission,
          relatedInvestigationIds: relatedIds,
          provider: selectedProvider,
        }),
      });
      setResult(res);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  function handleCopy() {
    if (!result?.draft) return;
    navigator.clipboard.writeText(result.draft);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  const otherCases = investigations.filter((i) => i.id !== invId);

  return (
    <div className="p-6 max-w-[1440px] mx-auto space-y-6">
      <div className="border-b border-slate-200 pb-5">
        <h1 className="text-2xl font-semibold text-slate-900 tracking-tight">Case-Aware AI Investigation Assistant</h1>
        <p className="text-sm text-slate-600 mt-1">
          Grounded analytical drafting backed exclusively by authorised case records. Sensitive POPIA fields are redacted prior to model transmission by default.
        </p>
      </div>

      <div className="bg-amber-50 border border-amber-200 rounded-lg p-3.5 flex items-start gap-2.5 text-xs text-amber-950">
        <ShieldAlert className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
        <span>
          <strong>Strict Evidentiary Guardrails:</strong> Every factual assertion cites sealed case entities or evidence references. The assistant never fabricates evidence, never attributes criminal guilt, never drafts sworn affidavits, and never submits external complaints automatically.
        </span>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <form onSubmit={handleGenerate} className="xl:col-span-5 bg-white border border-slate-200 rounded-lg p-5 space-y-4 text-xs">
          <div>
            <label className="block font-semibold text-slate-700 mb-1">Primary Investigation Workspace</label>
            <select
              value={invId}
              onChange={(e) => {
                setInvId(e.target.value);
                setRelatedIds((prev) => prev.filter((id) => id !== e.target.value));
              }}
              className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white"
            >
              {investigations.length === 0 && <option value="">No investigations available</option>}
              {investigations.map((inv) => (
                <option key={inv.id} value={inv.id}>
                  {inv.case_ref} — {inv.title}
                </option>
              ))}
            </select>
          </div>

          {/* Server-Managed Model Provider Selector (Zero API Key UI) */}
          {providers.length > 0 && (
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Server-Configured AI Provider</label>
              <div className="grid grid-cols-2 gap-2">
                {providers.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    disabled={!p.configured}
                    onClick={() => setSelectedProvider(p.id)}
                    className={`p-2 rounded-md border text-left transition-colors ${
                      selectedProvider === p.id
                        ? 'border-[#0B192C] bg-cyan-50/50 text-slate-900'
                        : p.configured
                        ? 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50 cursor-pointer'
                        : 'border-slate-200 bg-slate-50 text-slate-400 cursor-not-allowed'
                    }`}
                  >
                    <div className="font-semibold flex items-center justify-between gap-1">
                      <span className="truncate">{p.label}</span>
                      <span className={`text-[10px] font-mono ${p.configured ? 'text-emerald-700' : 'text-slate-400'}`}>
                        {p.configured ? 'READY' : 'ENV NOT SET'}
                      </span>
                    </div>
                    <div className="text-[10px] font-mono text-slate-500 truncate mt-0.5">{p.model}</div>
                  </button>
                ))}
              </div>
            </div>
          )}

          {/* Explicit Redaction Gate before Transmission */}
          <div className="p-3 rounded-md border border-cyan-200 bg-cyan-50/40 space-y-1.5">
            <label className="flex items-start gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={!allowSensitiveTransmission}
                onChange={(e) => setAllowSensitiveTransmission(!e.target.checked)}
                className="mt-0.5 rounded border-slate-300 text-cyan-700"
              />
              <div>
                <span className="font-semibold text-slate-900 inline-flex items-center gap-1">
                  <ShieldCheck className="w-3.5 h-3.5 text-cyan-800" />
                  Redact Sensitive POPIA Fields Before AI Transmission (Recommended)
                </span>
                <p className="text-[11px] text-slate-600 mt-0.5">
                  Masks victim names, contacts, telephone numbers, email addresses, IPs, and bank accounts before sending context to the AI provider.
                </p>
              </div>
            </label>
          </div>

          {/* Authorised Related Case Context Selector */}
          {otherCases.length > 0 && (
            <div>
              <label className="block font-semibold text-slate-700 mb-1">
                Explicitly Authorise Related Case Context (Optional, max 3)
              </label>
              <div className="max-h-24 overflow-y-auto border border-slate-200 rounded-md p-2 space-y-1 bg-slate-50/50">
                {otherCases.map((c) => {
                  const checked = relatedIds.includes(c.id);
                  return (
                    <label key={c.id} className="flex items-center gap-2 text-[11px] text-slate-700 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={!checked && relatedIds.length >= 3}
                        onChange={() => toggleRelatedId(c.id)}
                      />
                      <span className="font-mono text-cyan-800">{c.case_ref}</span>
                      <span className="truncate">{c.title}</span>
                    </label>
                  );
                })}
              </div>
            </div>
          )}

          <div>
            <label className="block font-semibold text-slate-700 mb-2">Select Analytical Drafting Task (11 Modes)</label>
            <div className="space-y-1.5 max-h-[300px] overflow-y-auto pr-1">
              {AI_TASKS.map((t) => (
                <label
                  key={t.id}
                  className={`block p-2.5 border rounded-md cursor-pointer transition-colors ${
                    task === t.id ? 'border-[#0F2942] bg-blue-50/50' : 'border-slate-200 hover:bg-slate-50'
                  }`}
                >
                  <div className="flex items-center gap-2">
                    <input type="radio" checked={task === t.id} onChange={() => setTask(t.id)} />
                    <span className="font-semibold text-slate-900">{t.label}</span>
                  </div>
                  <p className="text-[11px] text-slate-500 mt-0.5 ml-5">{t.desc}</p>
                </label>
              ))}
            </div>
          </div>

          <div>
            <label className="block font-semibold text-slate-700 mb-1">Additional Analytical Instruction (Optional)</label>
            <textarea
              rows={2}
              value={customFocus}
              onChange={(e) => setCustomFocus(e.target.value)}
              placeholder="e.g. Emphasise shared DNS infrastructure and missing Section 205 bank records..."
              className="w-full px-3 py-2 border border-slate-300 rounded-md"
            />
          </div>

          <button
            type="submit"
            disabled={loading || !invId}
            className="w-full inline-flex items-center justify-center gap-2 py-2.5 font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-md disabled:opacity-50 cursor-pointer"
          >
            <Sparkles className="w-4 h-4" />
            {loading ? 'Generating Grounded Draft...' : 'Generate Draft for Investigator Review'}
          </button>
        </form>

        <div className="xl:col-span-7 bg-white border border-slate-200 rounded-lg overflow-hidden min-h-[540px] flex flex-col">
          <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between bg-slate-50">
            <div className="text-xs font-semibold text-slate-900">
              {result ? `DRAFT OUTPUT (${result.caseRef}) — REQUIRES HUMAN REVIEW` : 'Grounded Draft Output'}
            </div>
            {result && (
              <button
                onClick={handleCopy}
                className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-100 rounded cursor-pointer"
              >
                <Copy className="w-3.5 h-3.5" />
                {copied ? 'Copied' : 'Copy Draft'}
              </button>
            )}
          </div>
          <div className="p-5 flex-1 overflow-y-auto">
            {error && (
              <div className="p-4 bg-red-50 border border-red-200 rounded-md text-xs text-red-900">
                {error}
              </div>
            )}
            {!result && !error && !loading && (
              <div className="h-full flex flex-col items-center justify-center text-center text-slate-500 py-16">
                <Sparkles className="w-8 h-8 text-slate-300 mb-3" />
                <p className="text-sm font-medium text-slate-700">Select an investigation and analytical task</p>
                <p className="text-xs text-slate-500 mt-1 max-w-md">
                  The server passes strictly authorised, grounded investigation entities, relationships, evidence references, and findings (with POPIA redaction active by default) to generate a reviewable draft.
                </p>
              </div>
            )}
            {loading && (
              <div className="space-y-3 animate-pulse py-4">
                <div className="h-4 bg-slate-200 rounded w-1/2" />
                <div className="h-3 bg-slate-100 rounded w-full" />
                <div className="h-3 bg-slate-100 rounded w-5/6" />
                <div className="h-3 bg-slate-100 rounded w-4/5" />
              </div>
            )}
            {result && (
              <div className="space-y-3">
                <div className="text-[11px] font-mono text-amber-900 bg-amber-50 border border-amber-200 px-3 py-1.5 rounded">
                  UNAPPROVED AI DRAFT · {result.model} · {result.redactedBeforeTransmission !== false ? 'POPIA REDACTED CONTEXT' : 'UNREDACTED AUTHORISED CONTEXT'} · {result.generatedAt.slice(0, 19).replace('T', ' ')} UTC
                </div>
                <pre className="whitespace-pre-wrap font-sans text-sm text-slate-800 leading-relaxed">{result.draft}</pre>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

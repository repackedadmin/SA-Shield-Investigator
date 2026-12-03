import { CheckCircle2, Globe, PlusCircle, RefreshCw, ShieldAlert } from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { apiFetch } from '../lib/api';
import { EnrichmentProviderInfo, EnrichmentRecord, InvestigationEntity } from '../types/investigation';

interface Props {
  investigationId: string;
  entities: InvestigationEntity[];
  enrichmentRecords: EnrichmentRecord[];
  onRefresh: () => void;
  onNotify: (msg: string) => void;
}

export function EnrichmentPanel({ investigationId, entities, enrichmentRecords, onRefresh, onNotify }: Props) {
  const [providers, setProviders] = useState<EnrichmentProviderInfo[]>([]);
  const [selectedProvider, setSelectedProvider] = useState('dns');
  const [selectedEntityId, setSelectedEntityId] = useState('');
  const [manualQuery, setManualQuery] = useState('');
  const [running, setRunning] = useState(false);

  // Per-record selected indicator indices for investigator-approved promotion
  const [selectedByRec, setSelectedByRec] = useState<Record<string, Record<number, boolean>>>({});
  const [promotingId, setPromotingId] = useState<string | null>(null);

  useEffect(() => {
    apiFetch<{ providers: EnrichmentProviderInfo[] }>('/api/enrichment/providers')
      .then((res) => setProviders(res.providers || []))
      .catch(() => {});
  }, []);

  const enrichableEntities = entities.filter((e) =>
    ['domain', 'subdomain', 'url', 'ip_address', 'crypto_wallet'].includes(e.entity_type)
  );

  async function handleRunEnrichment(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedEntityId && !manualQuery.trim()) return;
    setRunning(true);
    try {
      const res = await apiFetch<{ record: EnrichmentRecord }>(`/api/investigations/${investigationId}/enrich`, {
        method: 'POST',
        body: JSON.stringify({
          provider: selectedProvider,
          entity_id: selectedEntityId || undefined,
          query: manualQuery.trim() || undefined,
        }),
      });
      onNotify(`Passive ${selectedProvider.toUpperCase()} query finished (${res.record.status}): ${res.record.summary}`);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setRunning(false);
    }
  }

  async function handlePromote(rec: EnrichmentRecord) {
    const checks = selectedByRec[rec.id] || {};
    const indices = (rec.extracted || [])
      .map((_, idx) => idx)
      .filter((idx) => checks[idx] !== false);
    if (indices.length === 0) {
      onNotify('Select at least one extracted indicator to promote.');
      return;
    }
    setPromotingId(rec.id);
    try {
      const res = await apiFetch<{ promotedCount: number }>(`/api/enrichment/${rec.id}/promote`, {
        method: 'POST',
        body: JSON.stringify({ selected_indices: indices }),
      });
      onNotify(`Promoted ${res.promotedCount} verified infrastructure indicator(s) into the Investigation Tree & Graph.`);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setPromotingId(null);
    }
  }

  return (
    <div className="space-y-5">
      <div className="bg-cyan-50/70 border border-cyan-200 rounded-lg p-3.5 text-xs text-cyan-950 flex items-start gap-2.5">
        <ShieldAlert className="w-4 h-4 text-cyan-800 shrink-0 mt-0.5" />
        <div>
          <strong>Strictly Passive, SSRF-Protected Intelligence:</strong> Lookups never perform active vulnerability scanning, never crawl or auto-submit private URLs to public sandboxes, and block RFC1918 / loopback / cloud metadata targets server-side. Optional threat-intelligence adapters use server environment credentials only.
        </div>
      </div>

      {/* Passive Enrichment Runner */}
      <form onSubmit={handleRunEnrichment} className="bg-white border border-slate-200 rounded-lg p-5 space-y-4 text-xs">
        <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
          <Globe className="w-4 h-4 text-cyan-700" />
          Run Passive Infrastructure &amp; Blockchain Enrichment
        </h3>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label className="block font-semibold text-slate-700 mb-1">1. Select Passive Provider</label>
            <select
              value={selectedProvider}
              onChange={(e) => setSelectedProvider(e.target.value)}
              className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
            >
              {providers.map((p) => (
                <option key={p.code} value={p.code}>
                  {p.label} {p.configured ? '(Ready)' : '(Server Key Not Configured)'}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block font-semibold text-slate-700 mb-1">2. Existing Case Entity (Optional)</label>
            <select
              value={selectedEntityId}
              onChange={(e) => {
                setSelectedEntityId(e.target.value);
                if (e.target.value) setManualQuery('');
              }}
              className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
            >
              <option value="">-- Enter public target manually --</option>
              {enrichableEntities.map((ent) => (
                <option key={ent.id} value={ent.id}>
                  [{ent.entity_type}] {ent.label} ({ent.value})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block font-semibold text-slate-700 mb-1">Or Public Domain / IP / Wallet</label>
            <input
              value={manualQuery}
              onChange={(e) => {
                setManualQuery(e.target.value);
                if (e.target.value) setSelectedEntityId('');
              }}
              placeholder="e.g. example.com, 93.184.216.34, 0x..."
              className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono"
            />
          </div>
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={running || (!selectedEntityId && !manualQuery.trim())}
            className="inline-flex items-center gap-1.5 px-4 py-2 bg-[#0B192C] hover:bg-[#152D4A] text-white rounded-md font-medium cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-400 ${running ? 'animate-spin' : ''}`} />
            {running ? 'Querying Passive Source...' : 'Execute Passive Lookup'}
          </button>
        </div>

        {/* Provider Readiness Matrix (Read-only — Zero API Key UI!) */}
        {providers.length > 0 && (
          <details className="border-t border-slate-200 pt-3">
            <summary className="cursor-pointer font-semibold text-slate-700">
              Configured Passive Intelligence Providers ({providers.filter((p) => p.configured).length}/{providers.length} Ready)
            </summary>
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2 mt-2.5">
              {providers.map((p) => (
                <div key={p.code} className="p-2.5 rounded border border-slate-200 bg-slate-50/70 space-y-0.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-900">{p.label}</span>
                    <span className={`font-mono text-[10px] font-semibold ${p.configured ? 'text-emerald-700' : 'text-slate-500'}`}>
                      {p.configured ? 'ACTIVE' : 'ENV REQUIRED'}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-600">{p.notes}</p>
                </div>
              ))}
            </div>
          </details>
        )}
      </form>

      {/* Enrichment History & Approval Queue */}
      <div className="space-y-3.5">
        <h3 className="text-sm font-semibold text-slate-900">
          Passive Enrichment Ledger ({enrichmentRecords.length})
        </h3>
        {enrichmentRecords.map((rec) => {
          const checks = selectedByRec[rec.id] || {};
          return (
            <div key={rec.id} className="bg-white border border-slate-200 rounded-lg overflow-hidden text-xs">
              <div className="px-4 py-3 bg-slate-50 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-mono">
                  <span className="uppercase font-semibold text-cyan-900">{rec.provider}</span>
                  <span>·</span>
                  <span className="font-semibold text-slate-900">{rec.query_value}</span>
                  <span>·</span>
                  <span
                    className={
                      rec.status === 'SUCCESS'
                        ? 'text-emerald-700 font-semibold'
                        : rec.status === 'NOT_CONFIGURED'
                        ? 'text-amber-700 font-semibold'
                        : 'text-red-700 font-semibold'
                    }
                  >
                    {rec.status}
                  </span>
                </div>
                <span className="font-mono text-[11px] text-slate-500">
                  {rec.retrieved_at.slice(0, 19).replace('T', ' ')} UTC · {rec.investigator_name || rec.investigator_id}
                </span>
              </div>

              <div className="p-4 space-y-3">
                <p className="text-slate-800">{rec.summary}</p>

                {rec.extracted && rec.extracted.length > 0 && (
                  <div className="space-y-2 border-t border-slate-100 pt-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-slate-900">
                        Discovered Indicators ({rec.extracted.length})
                        {rec.promoted_count > 0 && (
                          <span className="text-emerald-700 ml-2 font-mono">
                            <CheckCircle2 className="w-3.5 h-3.5 inline mr-0.5" />
                            {rec.promoted_count} promoted
                          </span>
                        )}
                      </span>
                      <button
                        type="button"
                        disabled={promotingId === rec.id}
                        onClick={() => handlePromote(rec)}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-emerald-700 hover:bg-emerald-800 text-white rounded font-medium cursor-pointer disabled:opacity-50"
                      >
                        <PlusCircle className="w-3.5 h-3.5" />
                        {promotingId === rec.id ? 'Promoting...' : 'Approve & Add to Tree & Graph'}
                      </button>
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-1.5">
                      {rec.extracted.map((ind, idx) => {
                        const checked = checks[idx] !== false;
                        return (
                          <label key={idx} className="flex items-center gap-2 p-2 rounded border border-slate-200 bg-slate-50/70 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={(e) =>
                                setSelectedByRec((prev) => ({
                                  ...prev,
                                  [rec.id]: { ...(prev[rec.id] || {}), [idx]: e.target.checked },
                                }))
                              }
                            />
                            <span className="font-mono text-[10px] uppercase text-cyan-800 shrink-0">{ind.entity_type}</span>
                            <span className="font-mono text-[11px] text-slate-900 truncate" title={ind.value}>
                              {ind.value}
                            </span>
                          </label>
                        );
                      })}
                    </div>
                  </div>
                )}

                <details className="text-[11px] text-slate-600">
                  <summary className="cursor-pointer font-medium text-slate-700">Inspect Stored Passive Response Subset</summary>
                  <pre className="mt-2 p-2.5 rounded bg-slate-950 text-slate-200 font-mono text-[10px] overflow-x-auto max-h-48">
                    {JSON.stringify(rec.raw_subset, null, 2)}
                  </pre>
                </details>
              </div>
            </div>
          );
        })}
        {enrichmentRecords.length === 0 && (
          <div className="bg-white border border-slate-200 rounded-lg p-8 text-center text-xs text-slate-500">
            No passive DNS, RDAP, ASN, TLS Certificate Transparency, or Blockchain enrichments run yet on this case.
          </div>
        )}
      </div>
    </div>
  );
}

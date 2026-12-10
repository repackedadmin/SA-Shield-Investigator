import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  Copy,
  Database,
  Globe,
  Landmark,
  Phone,
  PlusCircle,
  Radio,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
} from 'lucide-react';
import { apiFetch } from '../lib/api';
import { Investigation } from '../types/investigation';

interface SaFeedProvider {
  id: string;
  name: string;
  short_name: string;
  jurisdiction: string;
  coverage: string;
  status: 'LIVE_STREAMING' | 'DEGRADED';
  latency_ms: number;
  last_sync: string;
  active_alerts_24h: number;
}

interface SaThreatAlert {
  id: string;
  indicator: string;
  indicator_type: 'domain' | 'bank_account' | 'ip_address' | 'telephone_number';
  scam_category: string;
  target_institution: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  confidence: number;
  feed_provider_id: string;
  feed_provider_name: string;
  first_seen: string;
  last_seen: string;
  victim_reports_24h: number;
  estimated_exposure_zar: number;
  asn_or_rail: string;
  recommended_action: string;
  summary: string;
  matched_case_id: string | null;
  matched_case_ref: string | null;
  matched_case_title: string | null;
  matched_entity_id: string | null;
}

interface SaThreatFeedPayload {
  generated_at: string;
  poll_tick: number;
  summary: {
    connected_sa_feeds: number;
    active_scam_alerts: number;
    critical_alerts: number;
    correlated_with_active_cases: number;
    total_estimated_exposure_zar: number;
  };
  providers: SaFeedProvider[];
  alerts: SaThreatAlert[];
}

interface Props {
  investigations?: Investigation[];
  onSelectInvestigation?: (id: string) => void;
  onRefresh?: () => void;
}

export function GlobalThreatFeed({ investigations = [], onSelectInvestigation, onRefresh }: Props) {
  const [data, setData] = useState<SaThreatFeedPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [polling, setPolling] = useState(false);
  const [pollTick, setPollTick] = useState(0);
  const [liveStreamEnabled, setLiveStreamEnabled] = useState(true);

  const [providerFilter, setProviderFilter] = useState<string>('ALL');
  const [typeFilter, setTypeFilter] = useState<string>('ALL');
  const [institutionFilter, setInstitutionFilter] = useState<string>('ALL');
  const [onlyCorrelated, setOnlyCorrelated] = useState<boolean>(false);
  const [searchQuery, setSearchQuery] = useState<string>('');

  const [targetCaseId, setTargetCaseId] = useState<string>('');
  const [promotingAlertId, setPromotingAlertId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);

  useEffect(() => {
    if (!targetCaseId && investigations.length > 0) {
      setTargetCaseId(investigations[0].id);
    }
  }, [investigations, targetCaseId]);

  const loadFeeds = useCallback(async (nextTick: number, isManualPoll = false) => {
    if (isManualPoll) {
      setPolling(true);
    }
    try {
      const res = await apiFetch<SaThreatFeedPayload>(`/api/dashboard/sa-banking-threat-feeds?pollTick=${nextTick}`);
      setData(res);
    } catch (err: any) {
      setStatusBanner(err?.message || 'Unable to sync South African banking & cyber threat feeds.');
    } finally {
      setLoading(false);
      setPolling(false);
    }
  }, []);

  useEffect(() => {
    loadFeeds(0, false);
  }, [loadFeeds]);

  // Real-time 15-second live polling stream when liveStreamEnabled is active
  useEffect(() => {
    if (!liveStreamEnabled) return;
    const timer = setInterval(() => {
      setPollTick((prev) => {
        const next = prev + 1;
        loadFeeds(next, false);
        return next;
      });
    }, 15000);
    return () => clearInterval(timer);
  }, [liveStreamEnabled, loadFeeds]);

  function handleManualPoll() {
    const next = pollTick + 1;
    setPollTick(next);
    loadFeeds(next, true);
  }

  function handleCopyIndicator(id: string, value: string) {
    navigator.clipboard.writeText(value);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1800);
  }

  async function handlePromoteAlert(alert: SaThreatAlert) {
    setPromotingAlertId(alert.id);
    setStatusBanner(null);
    try {
      const res = await apiFetch<{
        already_existed: boolean;
        entity_id: string;
        investigation_id: string;
        case_ref: string;
        case_title: string;
      }>('/api/dashboard/sa-banking-threat-feeds/promote', {
        method: 'POST',
        body: JSON.stringify({
          investigation_id: targetCaseId || undefined,
          indicator: alert.indicator,
          indicator_type: alert.indicator_type,
          target_institution: alert.target_institution,
          feed_provider_name: alert.feed_provider_name,
          summary: alert.summary,
        }),
      });
      setStatusBanner(
        res.already_existed
          ? `Indicator "${alert.indicator}" is already linked in case ${res.case_ref}.`
          : `Promoted "${alert.indicator}" (${alert.feed_provider_name}) into investigation ${res.case_ref} for graph correlation.`
      );
      await loadFeeds(pollTick, false);
      onRefresh?.();
    } catch (err: any) {
      setStatusBanner(err?.message || 'Failed to promote indicator to case.');
    } finally {
      setPromotingAlertId(null);
    }
  }

  const filteredAlerts = useMemo(() => {
    if (!data?.alerts) return [];
    return data.alerts.filter((a) => {
      if (providerFilter !== 'ALL' && a.feed_provider_id !== providerFilter) return false;
      if (typeFilter !== 'ALL' && a.indicator_type !== typeFilter) return false;
      if (onlyCorrelated && !a.matched_case_id) return false;
      if (institutionFilter !== 'ALL') {
        const inst = a.target_institution.toLowerCase();
        if (!inst.includes(institutionFilter.toLowerCase())) return false;
      }
      if (searchQuery.trim()) {
        const q = searchQuery.trim().toLowerCase();
        const hay = `${a.indicator} ${a.target_institution} ${a.scam_category} ${a.feed_provider_name} ${a.summary} ${a.asn_or_rail}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [data, providerFilter, typeFilter, onlyCorrelated, institutionFilter, searchQuery]);

  const formatTimeAgo = (iso: string) => {
    const diffSec = Math.max(1, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
    if (diffSec < 60) return `${diffSec}s ago`;
    const diffMin = Math.floor(diffSec / 60);
    if (diffMin < 60) return `${diffMin}m ago`;
    const diffHr = Math.floor(diffMin / 60);
    return `${diffHr}h ${diffMin % 60}m ago`;
  };

  return (
    <section
      aria-label="South African Banking & Cyber Threat Feeds"
      className="bg-white border border-slate-200 rounded-lg overflow-hidden"
    >
      {/* Top Header Bar */}
      <div className="px-5 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3 bg-slate-900 text-white">
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 rounded-md bg-red-500/15 border border-red-400/30 flex items-center justify-center text-red-400 shrink-0">
            <ShieldAlert className="w-4 h-4" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-sm font-semibold text-white">
                South African Banking &amp; Cyber Threat Feeds — Live Scam Alert Monitor
              </h2>
              <span className="inline-flex items-center gap-1.5 text-[11px] font-mono text-emerald-300">
                <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                {liveStreamEnabled ? 'LIVE STREAM (15s)' : 'PAUSED'}
              </span>
            </div>
            <p className="text-xs text-slate-300 mt-0.5">
              Real-time interbank phishing, PayShap/RTC mule velocity, .co.za lookalike domain CT logs &amp; ZA-CERT C2 telemetry auto-correlated against active cases
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {investigations.length > 0 && (
            <div className="flex items-center gap-1.5 text-xs">
              <span className="text-slate-400 text-[11px]">Target Case for IOC Promotion:</span>
              <select
                value={targetCaseId}
                onChange={(e) => setTargetCaseId(e.target.value)}
                aria-label="Target Case for IOC Promotion"
                className="px-2 py-1 rounded bg-slate-800 border border-slate-700 text-xs text-white font-mono"
              >
                {investigations.map((inv) => (
                  <option key={inv.id} value={inv.id}>
                    {inv.case_ref} · {inv.title.slice(0, 32)}
                  </option>
                ))}
              </select>
            </div>
          )}

          <button
            type="button"
            onClick={() => setLiveStreamEnabled((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded text-xs font-medium border cursor-pointer transition-colors ${
              liveStreamEnabled
                ? 'bg-emerald-950/80 text-emerald-300 border-emerald-700/70 hover:bg-emerald-900/70'
                : 'bg-slate-800 text-slate-300 border-slate-700 hover:bg-slate-700'
            }`}
          >
            <Radio className="w-3.5 h-3.5" />
            {liveStreamEnabled ? 'Auto-Stream: ON' : 'Auto-Stream: OFF'}
          </button>

          <button
            type="button"
            onClick={handleManualPoll}
            disabled={polling}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white cursor-pointer disabled:opacity-60"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${polling ? 'animate-spin' : ''}`} />
            Poll SA Threat Feeds
          </button>
        </div>
      </div>

      {statusBanner && (
        <div className="px-5 py-2.5 bg-blue-50 border-b border-blue-200 text-xs text-blue-950 flex items-center justify-between gap-3">
          <span>{statusBanner}</span>
          <button
            type="button"
            onClick={() => setStatusBanner(null)}
            className="text-blue-700 hover:underline font-medium cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* 5 Connected South African Feed Providers Strip */}
      {data && (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-px bg-slate-200 border-b border-slate-200">
          {data.providers.map((p) => {
            const isSelected = providerFilter === p.id;
            return (
              <button
                key={p.id}
                type="button"
                onClick={() => setProviderFilter((prev) => (prev === p.id ? 'ALL' : p.id))}
                className={`text-left p-3.5 transition-colors cursor-pointer ${
                  isSelected ? 'bg-slate-900 text-white' : 'bg-slate-50/70 hover:bg-white text-slate-900'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className={`text-xs font-semibold truncate ${isSelected ? 'text-white' : 'text-slate-900'}`}>
                    {p.short_name}
                  </span>
                  <span
                    className={`inline-flex items-center gap-1 text-[10px] font-mono tabular-nums ${
                      isSelected ? 'text-emerald-300' : 'text-emerald-700'
                    }`}
                  >
                    <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
                    {p.latency_ms}ms
                  </span>
                </div>
                <p className={`text-[11px] mt-0.5 truncate ${isSelected ? 'text-slate-300' : 'text-slate-500'}`}>
                  {p.jurisdiction}
                </p>
                <div className="flex items-center justify-between mt-2 pt-1.5 border-t border-slate-200/60 text-[11px] font-mono tabular-nums">
                  <span className={isSelected ? 'text-cyan-300' : 'text-slate-700'}>
                    {p.active_alerts_24h} alerts (24h)
                  </span>
                  <span className={isSelected ? 'text-slate-300' : 'text-slate-400'}>
                    {isSelected ? 'Filtered' : 'Filter →'}
                  </span>
                </div>
              </button>
            );
          })}
        </div>
      )}

      {/* Telemetry Summary & Filter Controls Bar */}
      <div className="px-5 py-3 bg-slate-50 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search SA domain, mule account, bank, MSISDN..."
              className="pl-8 pr-3 py-1 text-xs border border-slate-300 rounded bg-white text-slate-900 w-64"
            />
          </div>

          {/* Target SA Institution Filter */}
          <select
            value={institutionFilter}
            onChange={(e) => setInstitutionFilter(e.target.value)}
            aria-label="Filter by Target SA Institution"
            className="px-2.5 py-1 text-xs border border-slate-300 rounded bg-white text-slate-800"
          >
            <option value="ALL">All Targeted SA Institutions</option>
            <option value="FNB">First National Bank (FNB)</option>
            <option value="Capitec">Capitec Bank (RTC / PayShap)</option>
            <option value="Standard Bank">Standard Bank SA</option>
            <option value="Absa">Absa Bank</option>
            <option value="Nedbank">Nedbank</option>
            <option value="SARS">SARS eFiling</option>
            <option value="Schools">SA Schools (Bilingual BEC)</option>
          </select>

          {/* Indicator Type Filter */}
          <div className="flex items-center gap-1 bg-slate-200/70 p-0.5 rounded">
            {[
              { id: 'ALL', label: 'All IOCs' },
              { id: 'domain', label: '.co.za / Domains' },
              { id: 'bank_account', label: 'SA Mule Accounts' },
              { id: 'telephone_number', label: '+27 MSISDN' },
              { id: 'ip_address', label: 'C2 / Relay IPs' },
            ].map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setTypeFilter(tab.id)}
                className={`px-2 py-1 rounded text-xs font-medium cursor-pointer transition-colors ${
                  typeFilter === tab.id ? 'bg-white text-slate-900 shadow-2xs' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setOnlyCorrelated((v) => !v)}
            className={`px-2.5 py-1 rounded text-xs font-medium border cursor-pointer transition-colors ${
              onlyCorrelated
                ? 'bg-[#0F2942] text-white border-[#0F2942]'
                : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-100'
            }`}
          >
            Correlated in Active Cases ({data?.summary.correlated_with_active_cases ?? 0})
          </button>

          {(providerFilter !== 'ALL' || typeFilter !== 'ALL' || institutionFilter !== 'ALL' || onlyCorrelated || searchQuery) && (
            <button
              type="button"
              onClick={() => {
                setProviderFilter('ALL');
                setTypeFilter('ALL');
                setInstitutionFilter('ALL');
                setOnlyCorrelated(false);
                setSearchQuery('');
              }}
              className="text-xs text-blue-700 hover:underline font-medium cursor-pointer"
            >
              Reset Filters
            </button>
          )}
        </div>

        {data && (
          <div className="flex flex-wrap items-center gap-3 text-xs text-slate-600 font-mono tabular-nums">
            <span>
              Critical: <strong className="text-red-700">{data.summary.critical_alerts}</strong>
            </span>
            <span>·</span>
            <span>
              Case Matches: <strong className="text-emerald-700">{data.summary.correlated_with_active_cases}</strong>
            </span>
            <span>·</span>
            <span>
              Est. Exposure:{' '}
              <strong className="text-slate-900">
                R {data.summary.total_estimated_exposure_zar.toLocaleString('en-ZA')}
              </strong>
            </span>
          </div>
        )}
      </div>

      {/* Live Scam Alert Stream Table */}
      {loading ? (
        <div className="p-8 text-center text-xs text-slate-500">
          Connecting to SABRIC, CSIR ZA-CERT, ZADNA &amp; PASA/FIC threat telemetry...
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold text-slate-600">
                <th className="py-2.5 px-4">Indicator (IOC) &amp; Rail / ASN</th>
                <th className="py-2.5 px-4">Targeted SA Institution &amp; Scam Vector</th>
                <th className="py-2.5 px-4">SA Feed Source</th>
                <th className="py-2.5 px-4 text-right">24h Reports &amp; Exposure</th>
                <th className="py-2.5 px-4">Case Correlation &amp; Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-xs">
              {filteredAlerts.map((item) => {
                const isCritical = item.severity === 'CRITICAL';
                const isHigh = item.severity === 'HIGH';
                return (
                  <tr
                    key={item.id}
                    className={`hover:bg-slate-50/90 transition-colors ${
                      item.matched_case_id ? 'bg-amber-50/30' : ''
                    }`}
                  >
                    {/* Column 1: Indicator & Rail */}
                    <td className="py-3 px-4 align-top">
                      <div className="flex items-center gap-2">
                        <span className="text-slate-500 shrink-0">
                          {item.indicator_type === 'domain' && <Globe className="w-3.5 h-3.5 text-blue-700" />}
                          {item.indicator_type === 'bank_account' && (
                            <Landmark className="w-3.5 h-3.5 text-emerald-700" />
                          )}
                          {item.indicator_type === 'telephone_number' && (
                            <Phone className="w-3.5 h-3.5 text-amber-700" />
                          )}
                          {item.indicator_type === 'ip_address' && <Server className="w-3.5 h-3.5 text-purple-700" />}
                        </span>
                        <span className="font-mono font-semibold text-slate-900 break-all">{item.indicator}</span>
                        <button
                          type="button"
                          onClick={() => handleCopyIndicator(item.id, item.indicator)}
                          title="Copy indicator to clipboard"
                          className="p-1 text-slate-400 hover:text-slate-700 rounded cursor-pointer"
                        >
                          {copiedId === item.id ? (
                            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </div>
                      <p className="text-[11px] font-mono text-slate-500 mt-1">
                        {item.asn_or_rail} · Last seen {formatTimeAgo(item.last_seen)}
                      </p>
                    </td>

                    {/* Column 2: Targeted SA Institution & Scam Vector */}
                    <td className="py-3 px-4 align-top max-w-md">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          className={`inline-flex items-center gap-1 text-[11px] font-mono font-semibold ${
                            isCritical ? 'text-red-700' : isHigh ? 'text-amber-700' : 'text-blue-700'
                          }`}
                        >
                          <AlertTriangle className="w-3 h-3" />
                          {item.severity} ({item.confidence}%)
                        </span>
                        <span className="text-slate-400">·</span>
                        <span className="font-semibold text-slate-900">{item.target_institution}</span>
                      </div>
                      <p className="text-xs text-slate-600 mt-1 leading-relaxed">{item.summary}</p>
                      <p className="text-[11px] text-slate-500 mt-1">
                        <strong className="text-slate-700">Recommended Action:</strong> {item.recommended_action}
                      </p>
                    </td>

                    {/* Column 3: SA Feed Source */}
                    <td className="py-3 px-4 align-top">
                      <div className="font-medium text-slate-900">{item.feed_provider_name}</div>
                      <div className="text-[11px] font-mono text-slate-500 mt-0.5">{item.scam_category}</div>
                    </td>

                    {/* Column 4: 24h Reports & Exposure */}
                    <td className="py-3 px-4 align-top text-right font-mono tabular-nums whitespace-nowrap">
                      <div className="font-semibold text-slate-900">
                        R {item.estimated_exposure_zar.toLocaleString('en-ZA')}
                      </div>
                      <div className="text-[11px] text-slate-500 mt-0.5">{item.victim_reports_24h} victim reports</div>
                    </td>

                    {/* Column 5: Case Correlation & One-Click Promotion */}
                    <td className="py-3 px-4 align-top whitespace-nowrap">
                      {item.matched_case_id ? (
                        <div className="space-y-1.5">
                          <div className="inline-flex items-center gap-1.5 text-[11px] font-mono font-semibold text-emerald-800 bg-emerald-50 border border-emerald-200 px-2 py-0.5 rounded">
                            <Database className="w-3 h-3 text-emerald-600" />
                            Correlated: {item.matched_case_ref}
                          </div>
                          {onSelectInvestigation && (
                            <div>
                              <button
                                type="button"
                                onClick={() => onSelectInvestigation(item.matched_case_id!)}
                                className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:text-blue-900 hover:underline cursor-pointer"
                              >
                                Open Case Graph
                                <ArrowUpRight className="w-3.5 h-3.5" />
                              </button>
                            </div>
                          )}
                        </div>
                      ) : (
                        <button
                          type="button"
                          disabled={promotingAlertId === item.id}
                          onClick={() => handlePromoteAlert(item)}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded text-xs font-medium bg-[#0F2942] hover:bg-[#17395A] text-white cursor-pointer disabled:opacity-50"
                        >
                          <PlusCircle className="w-3.5 h-3.5" />
                          {promotingAlertId === item.id ? 'Promoting...' : 'Promote IOC to Case'}
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}

              {filteredAlerts.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-xs text-slate-500">
                    No South African banking or cyber threat alerts match the current filter criteria.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

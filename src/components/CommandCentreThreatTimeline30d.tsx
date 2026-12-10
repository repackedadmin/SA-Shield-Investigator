import { ArrowUpRight, CalendarClock, GitBranch, RefreshCw, Search } from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { apiFetch } from '../lib/api';

export interface ThreatTimelineWave {
  id: string;
  timestamp: string;
  days_ago: number;
  wave_type: 'FRAUD_CAMPAIGN' | 'MALWARE_DISTRIBUTION' | 'INFRASTRUCTURE_SURGE';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  title: string;
  campaign_or_family: string;
  target_sector: string;
  delivery_vector: string;
  indicators: string[];
  linked_case_id: string;
  linked_case_ref: string;
  verified_impact_zar: number;
  affected_targets_count: number;
  source_feed: string;
  mitigation_status: string;
  summary: string;
}

export interface DailyThreatSeriesBucket {
  date: string;
  label: string;
  days_ago: number;
  fraud_campaigns: number;
  malware_waves: number;
  infrastructure_spikes: number;
  total_events: number;
  flagged_iocs: number;
  verified_loss_zar: number;
}

interface ThreatTimelineResponse {
  window_days: number;
  generated_at: string;
  summary: {
    total_fraud_campaign_waves: number;
    total_malware_distribution_waves: number;
    total_infrastructure_surges: number;
    total_flagged_iocs_30d: number;
    total_verified_impact_zar_30d: number;
  };
  daily_series: DailyThreatSeriesBucket[];
  waves: ThreatTimelineWave[];
}

interface Props {
  onSelectInvestigation: (id: string, tab?: 'detail' | 'map' | 'export') => void;
}

function formatZar(val: number) {
  return `ZAR ${Number(val || 0).toLocaleString('en-ZA', { minimumFractionDigits: 0, maximumFractionDigits: 0 })}`;
}

export function CommandCentreThreatTimeline30d({ onSelectInvestigation }: Props) {
  const [data, setData] = useState<ThreatTimelineResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [waveFilter, setWaveFilter] = useState<'ALL' | 'FRAUD_CAMPAIGN' | 'MALWARE_DISTRIBUTION' | 'INFRASTRUCTURE_SURGE'>('ALL');
  const [severityFilter, setSeverityFilter] = useState<'ALL' | 'CRITICAL' | 'HIGH' | 'MEDIUM'>('ALL');
  const [selectedDayDate, setSelectedDayDate] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState<string>('');

  async function loadTimeline() {
    setLoading(true);
    try {
      const res = await apiFetch<ThreatTimelineResponse>('/api/dashboard/threat-timeline-30d');
      setData(res);
    } catch {
      // ignore
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadTimeline();
  }, []);

  const waves = data?.waves || [];
  const dailySeries = data?.daily_series || [];
  const maxDailyTotal = Math.max(1, ...dailySeries.map((d) => d.total_events));

  const filteredWaves = waves.filter((w) => {
    if (waveFilter !== 'ALL' && w.wave_type !== waveFilter) return false;
    if (severityFilter !== 'ALL' && w.severity !== severityFilter) return false;
    if (selectedDayDate && w.timestamp.slice(0, 10) !== selectedDayDate) return false;
    const q = searchQuery.trim().toLowerCase();
    if (!q) return true;
    return (
      w.title.toLowerCase().includes(q) ||
      w.campaign_or_family.toLowerCase().includes(q) ||
      w.target_sector.toLowerCase().includes(q) ||
      w.linked_case_ref.toLowerCase().includes(q) ||
      w.indicators.some((i) => i.toLowerCase().includes(q))
    );
  });

  return (
    <section
      aria-label="30-Day Chronological Threat Timeline"
      className="bg-white border border-slate-200 rounded-lg overflow-hidden"
    >
      {/* Header & Controls */}
      <div className="px-5 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <CalendarClock className="w-4 h-4 text-[#0F2942]" />
            <h2 className="text-base font-semibold text-slate-900">
              30-Day Chronological Threat Timeline — Fraud Campaigns &amp; Malware Distribution Waves
            </h2>
          </div>
          <p className="text-xs text-slate-600 mt-0.5">
            Chronological 30-day operational view of South African &amp; cross-border BEC/phishing fraud campaigns, banking overlay trojan waves, and C2 infrastructure surges correlated with active investigations.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter wave, IOC, malware, case..."
              className="pl-8 pr-3 py-1.5 text-xs border border-slate-300 rounded-md bg-white text-slate-900 w-56 focus:outline-none focus:border-[#0F2942]"
            />
          </div>
          <button
            type="button"
            onClick={loadTimeline}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh 30-Day Window
          </button>
        </div>
      </div>

      {/* 30-Day Quantitative Summary Strip */}
      {data?.summary && (
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-px bg-slate-200 border-b border-slate-200 text-xs">
          <div className="bg-slate-50/70 p-3.5">
            <div className="text-slate-500 font-medium">Active Window</div>
            <div className="text-base font-semibold font-mono tabular-nums text-slate-900 mt-0.5">Last 30 Days</div>
            <div className="text-[11px] text-slate-500 mt-0.5">Rolling daily telemetry</div>
          </div>
          <div className="bg-slate-50/70 p-3.5">
            <div className="text-slate-500 font-medium">Fraud Campaign Waves</div>
            <div className="text-base font-semibold font-mono tabular-nums text-blue-800 mt-0.5">
              {data.summary.total_fraud_campaign_waves} Major Waves
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">BEC · OTP Phishing · SIM-Swap</div>
          </div>
          <div className="bg-slate-50/70 p-3.5">
            <div className="text-slate-500 font-medium">Malware Distribution Waves</div>
            <div className="text-base font-semibold font-mono tabular-nums text-red-700 mt-0.5">
              {data.summary.total_malware_distribution_waves} Payload Waves
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">APK Overlay · InfoStealer · C2</div>
          </div>
          <div className="bg-slate-50/70 p-3.5">
            <div className="text-slate-500 font-medium">Correlated IOCs (30d)</div>
            <div className="text-base font-semibold font-mono tabular-nums text-slate-900 mt-0.5">
              {data.summary.total_flagged_iocs_30d} Indicators
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">Domains · IPs · Hashes · Mules</div>
          </div>
          <div className="bg-slate-50/70 p-3.5">
            <div className="text-slate-500 font-medium">Verified Wave Impact (30d)</div>
            <div className="text-base font-semibold font-mono tabular-nums text-red-700 mt-0.5">
              {formatZar(data.summary.total_verified_impact_zar_30d)}
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">Linked case EFT exposure</div>
          </div>
        </div>
      )}

      {/* 30-Day Daily Chronological Wave Histogram */}
      <div className="p-5 border-b border-slate-200 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="font-semibold text-slate-800">
            Daily Fraud Campaign &amp; Malware Wave Distribution (T-29 Days → Today)
          </div>
          <div className="flex flex-wrap items-center gap-4 text-[11px] text-slate-600">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 bg-[#0F2942] inline-block" />
              Fraud Campaigns (BEC / Phishing / Mule EFT)
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 bg-red-600 inline-block" />
              Malware Distribution Waves (Trojan APK / InfoStealer / C2)
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 bg-amber-500 inline-block" />
              Pre-Staged Infrastructure Surges
            </span>
            {selectedDayDate && (
              <button
                type="button"
                onClick={() => setSelectedDayDate(null)}
                className="text-blue-700 hover:underline font-medium cursor-pointer"
              >
                Clear day filter ({selectedDayDate})
              </button>
            )}
          </div>
        </div>

        {/* 30-Column Interactive Bar Strip */}
        <div className="grid grid-cols-[repeat(30,minmax(0,1fr))] gap-1 items-end h-28 pt-3 pb-1 px-2 bg-slate-50 border border-slate-200 rounded-md">
          {dailySeries.map((bucket) => {
            const fraudH = Math.round((bucket.fraud_campaigns / maxDailyTotal) * 68);
            const malwareH = Math.round((bucket.malware_waves / maxDailyTotal) * 68);
            const infraH = Math.round((bucket.infrastructure_spikes / maxDailyTotal) * 68);
            const isSelected = selectedDayDate === bucket.date;
            const hasMajorWave = waves.some((w) => w.days_ago === bucket.days_ago);

            return (
              <button
                key={bucket.date}
                type="button"
                onClick={() => setSelectedDayDate(isSelected ? null : bucket.date)}
                title={`${bucket.date} (${bucket.days_ago === 0 ? 'Today' : `T-${bucket.days_ago}d`}): ${bucket.fraud_campaigns} Fraud Campaign events, ${bucket.malware_waves} Malware Wave events, ${bucket.flagged_iocs} IOCs`}
                className={`group flex flex-col items-center justify-end h-full rounded px-0.5 transition-colors cursor-pointer ${
                  isSelected ? 'bg-blue-100/80 ring-1 ring-[#0F2942]' : 'hover:bg-slate-200/70'
                }`}
              >
                <div className="w-full flex flex-col justify-end items-stretch gap-px">
                  {bucket.infrastructure_spikes > 0 && (
                    <div
                      style={{ height: `${Math.max(4, infraH)}px` }}
                      className="w-full bg-amber-500 rounded-t-[1px]"
                    />
                  )}
                  {bucket.malware_waves > 0 && (
                    <div
                      style={{ height: `${Math.max(5, malwareH)}px` }}
                      className="w-full bg-red-600"
                    />
                  )}
                  {bucket.fraud_campaigns > 0 && (
                    <div
                      style={{ height: `${Math.max(5, fraudH)}px` }}
                      className="w-full bg-[#0F2942]"
                    />
                  )}
                </div>
                <span
                  className={`mt-1 text-[9px] font-mono tabular-nums whitespace-nowrap ${
                    hasMajorWave ? 'font-bold text-slate-900' : 'text-slate-400'
                  }`}
                >
                  {bucket.days_ago === 0 ? 'Now' : bucket.days_ago % 3 === 0 ? `-${bucket.days_ago}d` : '·'}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Filter Bar */}
      <div className="px-5 py-3 bg-slate-50 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-200/70 rounded-md">
          {[
            { id: 'ALL', label: `All 30-Day Waves (${waves.length})` },
            {
              id: 'FRAUD_CAMPAIGN',
              label: `Fraud Campaigns (${waves.filter((w) => w.wave_type === 'FRAUD_CAMPAIGN').length})`,
            },
            {
              id: 'MALWARE_DISTRIBUTION',
              label: `Malware Distribution Waves (${waves.filter((w) => w.wave_type === 'MALWARE_DISTRIBUTION').length})`,
            },
            {
              id: 'INFRASTRUCTURE_SURGE',
              label: `Infrastructure Surges (${waves.filter((w) => w.wave_type === 'INFRASTRUCTURE_SURGE').length})`,
            },
          ].map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setWaveFilter(tab.id as any)}
              className={`px-2.5 py-1 rounded font-medium transition-colors whitespace-nowrap cursor-pointer ${
                waveFilter === tab.id ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-1 p-1 bg-slate-200/70 rounded-md">
          {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM'] as const).map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setSeverityFilter(sev)}
              className={`px-2.5 py-1 rounded font-medium transition-colors whitespace-nowrap cursor-pointer ${
                severityFilter === sev ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {sev === 'ALL' ? 'All Severities' : sev}
            </button>
          ))}
        </div>
      </div>

      {/* Chronological Threat Wave Stream */}
      <div className="divide-y divide-slate-200">
        {filteredWaves.map((wave) => (
          <div key={wave.id} className="p-5 hover:bg-slate-50/70 transition-colors">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div className="space-y-1.5 max-w-4xl">
                {/* Clean Unboxed Metadata Line per Zero-Pill Discipline */}
                <div className="flex flex-wrap items-center gap-2 text-xs font-mono tabular-nums text-slate-600">
                  <span className="font-semibold text-slate-900">
                    {wave.timestamp.slice(0, 16).replace('T', ' ')} UTC (T-{wave.days_ago}d)
                  </span>
                  <span aria-hidden="true">·</span>
                  <span
                    className={
                      wave.wave_type === 'MALWARE_DISTRIBUTION'
                        ? 'font-semibold text-red-700'
                        : wave.wave_type === 'FRAUD_CAMPAIGN'
                        ? 'font-semibold text-[#0F2942]'
                        : 'font-semibold text-amber-800'
                    }
                  >
                    {wave.wave_type.replace(/_/g, ' ')}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span
                    className={
                      wave.severity === 'CRITICAL'
                        ? 'font-semibold text-red-700'
                        : wave.severity === 'HIGH'
                        ? 'font-semibold text-amber-700'
                        : 'text-slate-700'
                    }
                  >
                    Severity: {wave.severity}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>Status: {wave.mitigation_status.replace(/_/g, ' ')}</span>
                  <span aria-hidden="true">·</span>
                  <span>Source: {wave.source_feed}</span>
                </div>

                <h3 className="text-sm font-semibold text-slate-900">{wave.title}</h3>
                <p className="text-xs text-slate-600 leading-relaxed">{wave.summary}</p>

                <div className="pt-1 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-600">
                  <span>
                    <strong className="text-slate-800">Campaign / Malware Family:</strong>{' '}
                    <span className="font-mono">{wave.campaign_or_family}</span>
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>
                    <strong className="text-slate-800">Target Sector:</strong> {wave.target_sector}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>
                    <strong className="text-slate-800">Delivery Vector:</strong> {wave.delivery_vector}
                  </span>
                </div>

                <div className="pt-1 text-xs font-mono text-slate-700">
                  <span className="font-sans font-semibold text-slate-800 mr-2">Flagged Wave IOCs:</span>
                  {wave.indicators.join('  ·  ')}
                </div>
              </div>

              {/* Right Column: Quantitative Impact & Linked Case Actions */}
              <div className="flex flex-col items-start sm:items-end justify-between gap-2.5 shrink-0 text-xs">
                <div className="sm:text-right font-mono tabular-nums">
                  <div className="font-semibold text-slate-900">
                    {wave.verified_impact_zar > 0 ? formatZar(wave.verified_impact_zar) : 'Pre-Operational Stage'}
                  </div>
                  <div className="text-slate-500">
                    {wave.affected_targets_count} tracked incidents · Case {wave.linked_case_ref}
                  </div>
                </div>

                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => onSelectInvestigation(wave.linked_case_id, 'map')}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-100 rounded-md whitespace-nowrap cursor-pointer"
                  >
                    <GitBranch className="w-3.5 h-3.5" />
                    Graph ({wave.linked_case_ref})
                  </button>
                  <button
                    type="button"
                    onClick={() => onSelectInvestigation(wave.linked_case_id, 'detail')}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-md whitespace-nowrap cursor-pointer"
                  >
                    Inspect Case
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </div>
          </div>
        ))}

        {filteredWaves.length === 0 && (
          <div className="p-8 text-center text-xs text-slate-500">
            No fraud campaigns or malware distribution waves in the 30-day window match the current filter.
          </div>
        )}
      </div>
    </section>
  );
}

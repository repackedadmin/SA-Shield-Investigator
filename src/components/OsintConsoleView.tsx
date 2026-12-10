import {
  AlertTriangle,
  CheckCircle2,
  Clipboard,
  Download,
  FileArchive,
  History,
  Play,
  Plus,
  RefreshCw,
  Scale,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Wrench,
} from 'lucide-react';
import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { apiDownload, apiFetch } from '../lib/api';
import {
  EntityTypeCode,
  Investigation,
  OsintHostEnvironment,
  OsintPresetDef,
  OsintRunRecord,
  OsintToolId,
  OsintToolInfo,
} from '../types/investigation';

interface Props {
  investigations: Investigation[];
  initialInvestigationId?: string | null;
  onGlobalRefresh?: () => void;
}

interface ExtractedOsintIndicators {
  domains: string[];
  emails: string[];
  ips: string[];
  urls: string[];
}

interface ThreatFeedSourceInfo {
  id: string;
  name: string;
  region: string;
  status: string;
  protocol: string;
  indicator_count: number;
}

interface ThreatFeedHit {
  id: string;
  indicator: string;
  indicator_type: 'IP' | 'DOMAIN';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  feed_source: string;
  threat_category: string;
  confidence: number;
  first_seen: string;
  asn_or_registrar: string;
  description: string;
  recommended_action: string;
  requires_s205_subpoena: boolean;
}

export function OsintConsoleView({
  investigations,
  initialInvestigationId,
  onGlobalRefresh,
}: Props) {
  const [environment, setEnvironment] = useState<OsintHostEnvironment | null>(null);
  const [tools, setTools] = useState<OsintToolInfo[]>([]);
  const [recentRuns, setRecentRuns] = useState<OsintRunRecord[]>([]);
  const [scanning, setScanning] = useState<boolean>(true);

  const [selectedToolId, setSelectedToolId] = useState<OsintToolId>('theharvester');
  const [selectedPresetId, setSelectedPresetId] = useState<string>('');
  const [target, setTarget] = useState<string>('laerskool-pretoria-pay.co.za');
  const [linkedInvestigationId, setLinkedInvestigationId] = useState<string>(
    initialInvestigationId || investigations[0]?.id || ''
  );

  const [running, setRunning] = useState<boolean>(false);
  const [activeRun, setActiveRun] = useState<OsintRunRecord | null>(null);
  const [extracted, setExtracted] = useState<ExtractedOsintIndicators>({
    domains: ['laerskool-pretoria-pay.co.za', 'secure-fnb-verify-portal.co.za'],
    emails: ['finansies@laerskool-pretoria-pay.co.za'],
    ips: ['196.28.249.12', '104.21.48.192'],
    urls: ['https://laerskool-pretoria-pay.co.za/inv/2026-991'],
  });
  const [sealing, setSealing] = useState<boolean>(false);
  const [addingIndicatorKey, setAddingIndicatorKey] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: 'success' | 'error' | 'info'; text: string } | null>(
    null
  );

  // Real-Time Threat Intelligence Feeds & Automatic Malicious IP/Domain Flagging state
  const [feedSources, setFeedSources] = useState<ThreatFeedSourceInfo[]>([]);
  const [flaggedHits, setFlaggedHits] = useState<ThreatFeedHit[]>([]);
  const [customSweepInput, setCustomSweepInput] = useState<string>(
    'laerskool-pretoria-pay.co.za, 196.28.249.12, 104.21.48.192, secure-fnb-verify-portal.co.za, capitec-verify-security-za.co.za, 197.189.212.45'
  );
  const [sweepingFeeds, setSweepingFeeds] = useState<boolean>(false);
  const [autoFlagInCase, setAutoFlagInCase] = useState<boolean>(true);
  const [generating205Pdf, setGenerating205Pdf] = useState<boolean>(false);

  const loadThreatFeedsAndAutoScan = useCallback(
    async (rawToScan?: string, autoPromote = false) => {
      setSweepingFeeds(true);
      try {
        const [feedsRes, scanRes] = await Promise.all([
          apiFetch<{ feeds: ThreatFeedSourceInfo[]; indicators: ThreatFeedHit[] }>(
            '/api/osint/threat-intel-feeds'
          ),
          apiFetch<{
            flagged: ThreatFeedHit[];
            auto_flagged_in_case: string[];
          }>('/api/osint/threat-intel-scan', {
            method: 'POST',
            body: JSON.stringify({
              target,
              domains: extracted.domains,
              ips: extracted.ips,
              urls: extracted.urls,
              raw_text: rawToScan !== undefined ? rawToScan : customSweepInput,
              investigation_id: linkedInvestigationId || investigations[0]?.id || null,
              auto_flag_in_case: autoPromote,
            }),
          }),
        ]);
        setFeedSources(feedsRes.feeds || []);
        setFlaggedHits(scanRes.flagged || []);
        if (autoPromote && scanRes.auto_flagged_in_case?.length > 0) {
          setNotice({
            kind: 'success',
            text: `Real-time Threat Feed auto-flagged and promoted ${scanRes.auto_flagged_in_case.length} malicious IP/domain indicator(s) into the linked case: ${scanRes.auto_flagged_in_case.join(', ')}.`,
          });
          onGlobalRefresh?.();
        }
      } catch {
        // non-fatal feed poll
      } finally {
        setSweepingFeeds(false);
      }
    },
    [target, extracted.domains, extracted.ips, extracted.urls, customSweepInput, linkedInvestigationId, investigations, onGlobalRefresh]
  );

  const scanDesktopTools = useCallback(async () => {
    setScanning(true);
    try {
      const res = await apiFetch<{
        environment: OsintHostEnvironment;
        tools: OsintToolInfo[];
        recentRuns: OsintRunRecord[];
      }>('/api/osint/tools');
      setEnvironment(res.environment);
      setTools(res.tools || []);
      setRecentRuns(res.recentRuns || []);
    } catch (err: any) {
      setNotice({ kind: 'error', text: err?.message || 'Unable to scan desktop OSINT tools.' });
    } finally {
      setScanning(false);
    }
  }, []);

  useEffect(() => {
    scanDesktopTools();
    loadThreatFeedsAndAutoScan();
  }, [scanDesktopTools]);

  const flaggedLookup = useMemo(() => {
    const map = new Map<string, ThreatFeedHit>();
    for (const h of flaggedHits) {
      map.set(h.indicator.toLowerCase(), h);
    }
    return map;
  }, [flaggedHits]);

  async function handleOneClickSaps205Pdf() {
    const invId = linkedInvestigationId || investigations[0]?.id;
    if (!invId) {
      setNotice({ kind: 'error', text: 'Select a linked investigation case to generate the SAPS Section 205 Subpoena PDF.' });
      return;
    }
    setGenerating205Pdf(true);
    setNotice(null);
    try {
      const res = await apiFetch<{
        ok: boolean;
        export_ref: string;
        package_sha256: string;
        downloadUrl: string;
        filename: string;
      }>('/api/exports/saps-205-subpoena-pdf', {
        method: 'POST',
        body: JSON.stringify({
          investigation_id: invId,
          flagged_indicators: flaggedHits,
        }),
      });
      setNotice({
        kind: 'success',
        text: `Generated SAPS Section 205 CPA Subpoena Application PDF (${res.export_ref} · SHA-256: ${res.package_sha256.slice(0, 16)}...) including ${flaggedHits.length} flagged threat-feed IPs/domains.`,
      });
      onGlobalRefresh?.();
      await apiDownload(res.downloadUrl, res.filename);
    } catch (err: any) {
      setNotice({ kind: 'error', text: err?.message || 'Failed to generate SAPS Section 205 Subpoena PDF.' });
    } finally {
      setGenerating205Pdf(false);
    }
  }

  const selectedTool = useMemo(
    () => tools.find((t) => t.id === selectedToolId) || tools[0] || null,
    [tools, selectedToolId]
  );

  useEffect(() => {
    if (!selectedTool) return;
    if (!selectedTool.presets.some((p) => p.id === selectedPresetId)) {
      setSelectedPresetId(selectedTool.presets[0]?.id || '');
    }
  }, [selectedTool, selectedPresetId]);

  const selectedPreset: OsintPresetDef | null = useMemo(() => {
    if (!selectedTool) return null;
    return selectedTool.presets.find((p) => p.id === selectedPresetId) || selectedTool.presets[0] || null;
  }, [selectedTool, selectedPresetId]);

  const installedCount = useMemo(() => tools.filter((t) => t.installed).length, [tools]);

  const commandPreview = useMemo(() => {
    if (!selectedPreset) return '';
    const displayTarget = target.trim() || `<${selectedPreset.targetType}>`;
    return selectedPreset.previewTemplate.replace(/\{target\}/g, displayTarget);
  }, [selectedPreset, target]);

  async function handleRunTool(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedTool || !selectedPreset) return;
    if (selectedPreset.targetType !== 'none' && !target.trim()) {
      setNotice({ kind: 'error', text: `Enter a valid target (${selectedPreset.targetPlaceholder}).` });
      return;
    }

    setRunning(true);
    setNotice(null);
    try {
      const res = await apiFetch<{
        run: OsintRunRecord;
        extracted: ExtractedOsintIndicators;
        threatIntel?: { flagged: ThreatFeedHit[] };
      }>('/api/osint/run', {
        method: 'POST',
        body: JSON.stringify({
          tool_id: selectedTool.id,
          preset_id: selectedPreset.id,
          target: target.trim(),
          investigation_id: linkedInvestigationId || null,
        }),
      });
      setActiveRun(res.run);
      setExtracted(res.extracted || { domains: [], emails: [], ips: [], urls: [] });
      if (res.threatIntel?.flagged) {
        setFlaggedHits((prev) => {
          const merged = new Map<string, ThreatFeedHit>();
          for (const h of [...res.threatIntel!.flagged, ...prev]) {
            merged.set(h.indicator.toLowerCase(), h);
          }
          return Array.from(merged.values());
        });
      }
      setRecentRuns((prev) => [res.run, ...prev.filter((r) => r.id !== res.run.id)].slice(0, 25));

      const hitCount = res.threatIntel?.flagged?.length || 0;
      const hitSuffix =
        hitCount > 0 ? ` — AUTO-FLAGGED ${hitCount} MALICIOUS IP/DOMAIN(S) IN THREAT FEEDS!` : '';

      if (res.run.status === 'TOOL_NOT_INSTALLED') {
        setNotice({
          kind: hitCount > 0 ? 'error' : 'info',
          text: `${selectedTool.name} was not detected on this host, but Real-Time Threat Intelligence Feeds scanned target "${target.trim()}"${hitSuffix}`,
        });
      } else if (res.run.status === 'SUCCESS') {
        setNotice({
          kind: 'success',
          text: `${selectedTool.name} completed in ${(res.run.duration_ms / 1000).toFixed(1)}s${hitSuffix}`,
        });
      } else {
        setNotice({
          kind: 'error',
          text: `${selectedTool.name} finished with status ${res.run.status}${hitSuffix}`,
        });
      }
    } catch (err: any) {
      setNotice({ kind: 'error', text: err?.message || 'OSINT execution failed.' });
    } finally {
      setRunning(false);
    }
  }

  async function handleSealAsEvidence() {
    if (!activeRun) return;
    const invId = linkedInvestigationId || activeRun.investigation_id;
    if (!invId) {
      setNotice({
        kind: 'error',
        text: 'Select an investigation in "Link to Case" before sealing OSINT output to the Evidence Vault.',
      });
      return;
    }
    setSealing(true);
    setNotice(null);
    try {
      const res = await apiFetch<{ evidence_ref: string; sha256_hash: string }>(
        `/api/osint/runs/${activeRun.id}/save-evidence`,
        {
          method: 'POST',
          body: JSON.stringify({ investigation_id: invId }),
        }
      );
      setNotice({
        kind: 'success',
        text: `Sealed OSINT capture as ${res.evidence_ref} (SHA-256: ${res.sha256_hash.slice(0, 14)}...).`,
      });
      onGlobalRefresh?.();
    } catch (err: any) {
      setNotice({ kind: 'error', text: err?.message || 'Unable to seal OSINT output as evidence.' });
    } finally {
      setSealing(false);
    }
  }

  async function handlePromoteIndicator(entityType: EntityTypeCode, value: string) {
    const invId = linkedInvestigationId || activeRun?.investigation_id;
    if (!invId) {
      setNotice({
        kind: 'error',
        text: 'Select an investigation in "Link to Case" to promote extracted indicators.',
      });
      return;
    }
    const key = `${entityType}:${value}`;
    setAddingIndicatorKey(key);
    try {
      await apiFetch(`/api/investigations/${invId}/entities`, {
        method: 'POST',
        body: JSON.stringify({
          entity_type: entityType,
          label: value,
          value,
          tree_branch: entityType === 'email_address' ? 'COMMUNICATIONS' : 'INFRASTRUCTURE',
          confidence_level: 'MEDIUM',
          verification_status: 'SUSPECTED',
          notes: `Extracted via OSINT Console (${activeRun?.tool_id || selectedToolId} / ${activeRun?.target || target}).`,
        }),
      });
      setNotice({ kind: 'success', text: `Added ${value} to linked investigation indicators.` });
      onGlobalRefresh?.();
    } catch (err: any) {
      setNotice({ kind: 'error', text: err?.message || 'Failed to add indicator.' });
    } finally {
      setAddingIndicatorKey(null);
    }
  }

  async function handleCopyInstallHint(cmd: string) {
    try {
      await navigator.clipboard.writeText(cmd);
      setNotice({ kind: 'info', text: 'Copied Parrot Sec OS install command to clipboard.' });
    } catch {
      setNotice({ kind: 'info', text: cmd });
    }
  }

  const totalExtracted =
    extracted.domains.length +
    extracted.emails.length +
    extracted.ips.length +
    extracted.urls.length;

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-5">
      {/* Host Environment & Parrot Sec OS Auto-Detection Banner */}
      <div className="bg-[#0B192C] text-slate-100 rounded-lg border border-slate-800 p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-start gap-3">
          <div className="w-10 h-10 rounded-md bg-cyan-500/15 border border-cyan-500/30 text-cyan-400 flex items-center justify-center shrink-0">
            <Terminal className="w-5 h-5" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-base font-semibold text-white tracking-tight">
                SA Shield OSINT Console
              </h1>
              {environment?.isParrotOS ? (
                <span className="px-2 py-0.5 text-[10px] font-mono font-semibold uppercase rounded bg-emerald-500/20 text-emerald-300 border border-emerald-400/40">
                  Parrot Security OS Detected
                </span>
              ) : (
                <span className="px-2 py-0.5 text-[10px] font-mono uppercase rounded bg-slate-800 text-cyan-300 border border-slate-700">
                  {environment?.osPrettyName || 'Scanning Host OS...'}
                </span>
              )}
              <span className="px-2 py-0.5 text-[10px] font-mono rounded bg-slate-800 text-slate-300 border border-slate-700 tabular-nums">
                {installedCount} / {tools.length || 7} Desktop Tools Installed
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-1">
              Auto-detects local desktop installations of theHarvester, OWASP Amass, Recon-ng, Sherlock, Maigret, Holehe, and GHunt. Executes strictly via vetted presets without shell injection and seals forensic output directly into case evidence.
            </p>
            {environment && (
              <div className="text-[10px] font-mono text-slate-400 mt-1">
                Host: {environment.hostname} · {environment.platform}/{environment.arch} · Last Scan:{' '}
                {new Date(environment.detectedAt).toLocaleTimeString('en-ZA', { hour12: false })}
              </div>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleOneClickSaps205Pdf}
            disabled={generating205Pdf}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-amber-500 hover:bg-amber-400 text-slate-950 rounded-md cursor-pointer disabled:opacity-50"
          >
            <Scale className="w-3.5 h-3.5" />
            {generating205Pdf ? 'Generating Section 205 PDF...' : 'One-Click SAPS Section 205 Subpoena PDF'}
          </button>
          <button
            type="button"
            onClick={() => scanDesktopTools()}
            disabled={scanning}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-cyan-600 hover:bg-cyan-500 text-white rounded-md cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${scanning ? 'animate-spin' : ''}`} />
            {scanning ? 'Scanning Desktop...' : 'Re-Scan Desktop Tools'}
          </button>
        </div>
      </div>

      {/* REAL-TIME THREAT INTELLIGENCE FEED AUTO-FLAGGING PANEL */}
      <div className="bg-white border-2 border-red-200 rounded-lg overflow-hidden shadow-xs">
        <div className="px-4 py-3 bg-slate-900 text-white flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <span className="p-1.5 rounded bg-red-500/20 border border-red-400/40 text-red-300">
              <ShieldAlert className="w-4 h-4" />
            </span>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-xs font-semibold tracking-wide uppercase text-white">
                  Real-Time Threat Intelligence Feed Correlator — Auto-Flagged Malicious IPs &amp; Domains
                </h2>
                <span className="px-2 py-0.5 text-[10px] font-mono font-bold rounded bg-red-600 text-white">
                  {flaggedHits.length} MALICIOUS IOCs FLAGGED
                </span>
              </div>
              <p className="text-[11px] text-slate-300 mt-0.5">
                Live correlation against Cybercrime.org.za, Abuse.ch Feodo/URLhaus, SABRIC Banking Phishing, and Interpol Africa IOC feeds.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={autoFlagInCase}
                onChange={(e) => setAutoFlagInCase(e.target.checked)}
              />
              Auto-promote flagged IOCs to Linked Case
            </label>
            <button
              type="button"
              disabled={sweepingFeeds}
              onClick={() => loadThreatFeedsAndAutoScan(customSweepInput, autoFlagInCase)}
              className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-semibold bg-red-600 hover:bg-red-500 text-white rounded cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${sweepingFeeds ? 'animate-spin' : ''}`} />
              {sweepingFeeds ? 'Scanning Feeds...' : 'Scan & Auto-Flag Malicious IPs / Domains'}
            </button>
            <button
              type="button"
              disabled={generating205Pdf}
              onClick={handleOneClickSaps205Pdf}
              className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-semibold bg-amber-400 hover:bg-amber-300 text-slate-950 rounded cursor-pointer disabled:opacity-50"
            >
              <Download className="w-3.5 h-3.5" />
              Export Section 205 Subpoena PDF
            </button>
          </div>
        </div>

        {/* Feed Status Strip + Custom Batch IOC Scanner Input */}
        <div className="p-3.5 bg-slate-50 border-b border-slate-200 space-y-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[11px] font-semibold text-slate-600">Connected Threat Feeds:</span>
            {feedSources.map((fs) => (
              <span
                key={fs.id}
                className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-white border border-slate-300 text-[11px] font-mono text-slate-800"
              >
                <span className="w-2 h-2 rounded-full bg-emerald-500" />
                {fs.name} ({fs.protocol})
              </span>
            ))}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={customSweepInput}
              onChange={(e) => setCustomSweepInput(e.target.value)}
              placeholder="Paste domains, IPv4 addresses, URLs, or raw OSINT output to auto-flag against real-time threat feeds..."
              className="flex-1 min-w-[280px] px-3 py-1.5 font-mono text-xs bg-white border border-slate-300 rounded"
            />
          </div>
        </div>

        {/* Flagged Malicious IPs & Domains Table */}
        <div className="divide-y divide-slate-100 max-h-64 overflow-y-auto">
          {flaggedHits.length === 0 ? (
            <div className="p-4 text-xs text-slate-500 text-center">
              No malicious IPs or domains flagged in current console buffer. Click &quot;Scan &amp; Auto-Flag Malicious IPs / Domains&quot; above.
            </div>
          ) : (
            flaggedHits.map((hit) => {
              const entityType: EntityTypeCode = hit.indicator_type === 'IP' ? 'ip_address' : 'domain';
              const key = `${entityType}:${hit.indicator}`;
              return (
                <div
                  key={hit.id + hit.indicator}
                  className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 hover:bg-red-50/40 text-xs"
                >
                  <div className="space-y-0.5 min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`px-1.5 py-0.5 text-[10px] font-mono font-bold rounded ${
                          hit.severity === 'CRITICAL'
                            ? 'bg-red-700 text-white'
                            : 'bg-amber-600 text-white'
                        }`}
                      >
                        MALICIOUS {hit.indicator_type} · {hit.severity}
                      </span>
                      <span className="font-mono font-bold text-slate-900">{hit.indicator}</span>
                      <span className="text-[11px] font-semibold text-red-800">{hit.threat_category}</span>
                      <span className="text-[10px] font-mono text-slate-500">
                        Source: {hit.feed_source} · Confidence: {hit.confidence}%
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-600">
                      {hit.description} <span className="font-mono text-slate-500">({hit.asn_or_registrar})</span>
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    {hit.requires_s205_subpoena && (
                      <span className="px-2 py-0.5 text-[10px] font-mono font-semibold bg-amber-100 text-amber-900 border border-amber-300 rounded">
                        SAPS s205 Subpoena Ready
                      </span>
                    )}
                    <button
                      type="button"
                      disabled={addingIndicatorKey === key}
                      onClick={() => handlePromoteIndicator(entityType, hit.indicator)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-semibold bg-[#0B192C] text-white rounded hover:bg-[#152C4E] cursor-pointer"
                    >
                      <Plus className="w-3 h-3" />
                      Flag in Case
                    </button>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>

      {notice && (
        <div
          className={`px-4 py-2.5 rounded-md border text-xs flex items-center justify-between gap-3 ${
            notice.kind === 'success'
              ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
              : notice.kind === 'error'
              ? 'bg-red-50 border-red-200 text-red-900'
              : 'bg-cyan-50 border-cyan-200 text-cyan-950'
          }`}
        >
          <span>{notice.text}</span>
          <button type="button" onClick={() => setNotice(null)} className="underline text-[11px] cursor-pointer">
            Dismiss
          </button>
        </div>
      )}

      {/* Auto-Detected Tool Inventory Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-7 gap-2.5">
        {tools.map((tool) => {
          const active = selectedTool?.id === tool.id;
          return (
            <button
              key={tool.id}
              type="button"
              onClick={() => setSelectedToolId(tool.id)}
              className={`text-left p-3 rounded-lg border transition-colors cursor-pointer flex flex-col justify-between gap-2 ${
                active
                  ? 'border-cyan-600 bg-cyan-50/50 ring-1 ring-cyan-600'
                  : 'border-slate-200 bg-white hover:border-slate-300'
              }`}
            >
              <div className="flex items-start justify-between gap-1.5">
                <div className="font-semibold text-xs text-slate-900 leading-tight">{tool.name}</div>
                {tool.installed ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                ) : (
                  <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0" />
                )}
              </div>
              <div className="text-[10px] text-slate-500 leading-snug">{tool.category}</div>
              <div
                className={`text-[10px] font-mono px-1.5 py-0.5 rounded border w-fit ${
                  tool.installed
                    ? 'bg-emerald-50 text-emerald-800 border-emerald-200'
                    : 'bg-amber-50 text-amber-800 border-amber-200'
                }`}
              >
                {tool.installed ? 'INSTALLED' : 'NOT FOUND'}
              </div>
            </button>
          );
        })}
      </div>

      {/* Main Console Runner & Recent Runs */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Left: Selected Tool Runner & Terminal Output */}
        <div className="lg:col-span-8 space-y-4">
          {selectedTool && (
            <form
              onSubmit={handleRunTool}
              className="bg-white border border-slate-200 rounded-lg p-4 space-y-4 text-xs"
            >
              <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-slate-200">
                <div>
                  <div className="flex items-center gap-2">
                    <h2 className="text-sm font-semibold text-slate-900">{selectedTool.name}</h2>
                    <span className="text-[10px] font-mono uppercase text-slate-500">
                      {selectedTool.category}
                    </span>
                  </div>
                  <p className="text-slate-600 mt-0.5">{selectedTool.description}</p>
                </div>
                <div className="text-right font-mono text-[10px] text-slate-500">
                  {selectedTool.installed ? (
                    <div className="text-emerald-800">
                      <div>Path: {selectedTool.binaryPath}</div>
                      {selectedTool.version && <div className="truncate max-w-[240px]">{selectedTool.version}</div>}
                    </div>
                  ) : (
                    <div className="text-amber-700 font-semibold">Binary not detected in host PATH</div>
                  )}
                </div>
              </div>

              {!selectedTool.installed && (
                <div className="bg-amber-50 border border-amber-200 rounded-md p-3 space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-amber-950 flex items-center gap-1.5">
                      <Wrench className="w-3.5 h-3.5" />
                      Install {selectedTool.name} on Parrot Security OS
                    </span>
                    <button
                      type="button"
                      onClick={() => handleCopyInstallHint(selectedTool.parrotInstallHint)}
                      className="inline-flex items-center gap-1 px-2 py-0.5 text-[11px] bg-white border border-amber-300 rounded text-amber-900 hover:bg-amber-100 cursor-pointer"
                    >
                      <Clipboard className="w-3 h-3" />
                      Copy Command
                    </button>
                  </div>
                  <code className="block font-mono text-[11px] bg-slate-900 text-emerald-300 px-2.5 py-2 rounded overflow-x-auto">
                    {selectedTool.parrotInstallHint}
                  </code>
                </div>
              )}

              {/* Presets Grid */}
              <div>
                <label className="block font-semibold text-slate-700 mb-1.5">
                  Operational Presets
                </label>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                  {selectedTool.presets.map((preset) => {
                    const active = selectedPreset?.id === preset.id;
                    return (
                      <button
                        key={preset.id}
                        type="button"
                        onClick={() => setSelectedPresetId(preset.id)}
                        className={`text-left p-2.5 rounded border transition-colors cursor-pointer ${
                          active
                            ? 'border-cyan-600 bg-cyan-50/50 text-slate-900'
                            : 'border-slate-200 bg-slate-50/50 text-slate-700 hover:bg-slate-50'
                        }`}
                      >
                        <div className="font-semibold text-xs">{preset.label}</div>
                        <div className="text-[11px] text-slate-500 mt-0.5 leading-snug">
                          {preset.description}
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Target & Case Link Controls */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">
                    {selectedPreset?.targetType === 'none'
                      ? 'Target (Not Required for This Preset)'
                      : `Target (${selectedPreset?.targetType.replace(/_/g, ' ')}) *`}
                  </label>
                  <input
                    type="text"
                    disabled={selectedPreset?.targetType === 'none'}
                    value={target}
                    onChange={(e) => setTarget(e.target.value)}
                    placeholder={selectedPreset?.targetPlaceholder || 'Enter target...'}
                    className="w-full px-3 py-2 font-mono text-xs border border-slate-300 rounded bg-white disabled:bg-slate-100"
                  />
                </div>

                <div>
                  <label className="block font-semibold text-slate-700 mb-1">
                    Link Run to Investigation Case (Optional)
                  </label>
                  <select
                    value={linkedInvestigationId}
                    onChange={(e) => setLinkedInvestigationId(e.target.value)}
                    className="w-full px-3 py-2 text-xs border border-slate-300 rounded bg-white"
                  >
                    <option value="">Standalone Console Session (Unlinked)</option>
                    {investigations.map((inv) => (
                      <option key={inv.id} value={inv.id}>
                        {inv.case_ref} — {inv.title}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {/* Safe Argument Command Preview + Run CTA */}
              <div className="flex flex-wrap items-center justify-between gap-3 bg-slate-950 text-slate-100 rounded-md px-3 py-2.5 border border-slate-800">
                <div className="min-w-0 flex-1">
                  <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
                    Parameterised Command Preview (Direct Exec · No Shell)
                  </div>
                  <code className="block font-mono text-xs text-cyan-300 truncate mt-0.5">
                    $ {commandPreview}
                  </code>
                </div>
                <button
                  type="submit"
                  disabled={running}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white rounded cursor-pointer disabled:opacity-50 shrink-0"
                >
                  <Play className="w-3.5 h-3.5" />
                  {running ? 'Executing...' : 'Run Preset'}
                </button>
              </div>
            </form>
          )}

          {/* Terminal Output Console */}
          <div className="bg-slate-950 border border-slate-800 rounded-lg overflow-hidden text-slate-100">
            <div className="px-4 py-2.5 bg-slate-900 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex items-center gap-2 font-mono">
                <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                <span>Console Output</span>
                {activeRun && (
                  <>
                    <span className="text-slate-600">·</span>
                    <span
                      className={
                        activeRun.status === 'SUCCESS'
                          ? 'text-emerald-400'
                          : activeRun.status === 'TOOL_NOT_INSTALLED'
                          ? 'text-amber-400'
                          : 'text-rose-400'
                      }
                    >
                      {activeRun.status}
                    </span>
                    <span className="text-slate-500">
                      ({(activeRun.duration_ms / 1000).toFixed(2)}s)
                    </span>
                  </>
                )}
              </div>

              {activeRun && (
                <button
                  type="button"
                  onClick={handleSealAsEvidence}
                  disabled={sealing}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-medium bg-cyan-600 hover:bg-cyan-500 text-white rounded cursor-pointer disabled:opacity-50"
                >
                  <FileArchive className="w-3.5 h-3.5" />
                  {sealing ? 'Sealing...' : 'Seal Output to Case Evidence (SHA-256)'}
                </button>
              )}
            </div>

            <pre className="p-4 font-mono text-[11px] leading-relaxed text-slate-200 max-h-[380px] overflow-auto whitespace-pre-wrap break-words">
              {activeRun ? (
                <>
                  <span className="text-cyan-400">$ {activeRun.command_preview}</span>
                  {'\n\n'}
                  {activeRun.stdout || '(No standard output captured)'}
                  {activeRun.stderr ? `\n\n--- STDERR ---\n${activeRun.stderr}` : ''}
                </>
              ) : (
                'Select a desktop OSINT tool and preset above, enter an authorised investigation target, and click "Run Preset" to stream forensic output here.'
              )}
            </pre>
          </div>

          {/* Extracted Candidate Indicators */}
          {totalExtracted > 0 && (
            <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-3 text-xs">
              <div className="flex items-center justify-between">
                <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                  <ShieldCheck className="w-4 h-4 text-cyan-700" />
                  Extracted Candidate Indicators ({totalExtracted})
                </div>
                <span className="text-[11px] text-slate-500">
                  Click + to add directly to the linked investigation
                </span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {(
                  [
                    ['Domains', extracted.domains, 'domain'],
                    ['Email Addresses', extracted.emails, 'email_address'],
                    ['IPv4 Addresses', extracted.ips, 'ip_address'],
                    ['URLs', extracted.urls, 'url'],
                  ] as [string, string[], EntityTypeCode][]
                )
                  .filter(([, list]) => list.length > 0)
                  .map(([heading, list, typeCode]) => (
                    <div key={heading} className="border border-slate-200 rounded p-2.5 space-y-1.5">
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                        {heading} ({list.length})
                      </div>
                      <div className="max-h-36 overflow-y-auto space-y-1">
                        {list.map((val) => {
                          const k = `${typeCode}:${val}`;
                          const flaggedHit = flaggedLookup.get(val.toLowerCase());
                          return (
                            <div
                              key={val}
                              className={`flex items-center justify-between gap-2 px-2 py-1 rounded font-mono text-[11px] ${
                                flaggedHit
                                  ? 'bg-red-50 border border-red-300 text-red-950'
                                  : 'bg-slate-50'
                              }`}
                            >
                              <div className="flex items-center gap-1.5 min-w-0">
                                <span className="truncate font-semibold">{val}</span>
                                {flaggedHit && (
                                  <span
                                    title={`${flaggedHit.feed_source}: ${flaggedHit.threat_category}`}
                                    className="px-1.5 py-0.5 text-[9px] font-mono font-bold bg-red-700 text-white rounded shrink-0"
                                  >
                                    FLAGGED {flaggedHit.severity}
                                  </span>
                                )}
                              </div>
                              <button
                                type="button"
                                disabled={addingIndicatorKey === k}
                                onClick={() => handlePromoteIndicator(typeCode, val)}
                                className="inline-flex items-center gap-0.5 px-1.5 py-0.5 text-[10px] font-sans font-semibold bg-[#0B192C] text-white rounded hover:bg-[#13294B] cursor-pointer shrink-0"
                              >
                                <Plus className="w-3 h-3" />
                                Add
                              </button>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  ))}
              </div>
            </div>
          )}
        </div>

        {/* Right: Recent OSINT Console Runs */}
        <div className="lg:col-span-4">
          <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 bg-slate-50 flex items-center justify-between">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900">
                <History className="w-3.5 h-3.5 text-cyan-700" />
                Recent OSINT Runs ({recentRuns.length})
              </div>
              <span className="text-[10px] font-mono text-slate-500">SQLite Logged</span>
            </div>
            <div className="divide-y divide-slate-100 max-h-[620px] overflow-y-auto">
              {recentRuns.length === 0 ? (
                <div className="p-6 text-center text-xs text-slate-500">
                  No OSINT console executions recorded yet.
                </div>
              ) : (
                recentRuns.map((run) => {
                  const isSelected = activeRun?.id === run.id;
                  return (
                    <button
                      key={run.id}
                      type="button"
                      onClick={() => {
                        setActiveRun(run);
                        setExtracted({ domains: [], emails: [], ips: [], urls: [] });
                      }}
                      className={`w-full text-left p-3 text-xs transition-colors cursor-pointer space-y-1 ${
                        isSelected ? 'bg-cyan-50/70' : 'hover:bg-slate-50'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-slate-900">{run.tool_id}</span>
                        <span
                          className={`text-[10px] font-mono uppercase px-1.5 py-0.5 rounded border ${
                            run.status === 'SUCCESS'
                              ? 'bg-emerald-50 text-emerald-800 border-emerald-200'
                              : run.status === 'TOOL_NOT_INSTALLED'
                              ? 'bg-amber-50 text-amber-800 border-amber-200'
                              : 'bg-rose-50 text-rose-800 border-rose-200'
                          }`}
                        >
                          {run.status}
                        </span>
                      </div>
                      <div className="font-mono text-[11px] text-cyan-900 truncate">
                        {run.target || run.preset_id}
                      </div>
                      <div className="flex items-center justify-between text-[10px] text-slate-500">
                        <span>{run.case_ref || 'Unlinked'}</span>
                        <span>{new Date(run.created_at).toLocaleString('en-ZA', { hour12: false })}</span>
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

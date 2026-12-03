import {
  AlertTriangle,
  CheckCircle2,
  Clipboard,
  FileArchive,
  History,
  Play,
  Plus,
  RefreshCw,
  ShieldCheck,
  Terminal,
  Wrench,
} from 'lucide-react';
import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../lib/api';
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
  const [target, setTarget] = useState<string>('');
  const [linkedInvestigationId, setLinkedInvestigationId] = useState<string>(
    initialInvestigationId || ''
  );

  const [running, setRunning] = useState<boolean>(false);
  const [activeRun, setActiveRun] = useState<OsintRunRecord | null>(null);
  const [extracted, setExtracted] = useState<ExtractedOsintIndicators>({
    domains: [],
    emails: [],
    ips: [],
    urls: [],
  });
  const [sealing, setSealing] = useState<boolean>(false);
  const [addingIndicatorKey, setAddingIndicatorKey] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: 'success' | 'error' | 'info'; text: string } | null>(
    null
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
  }, [scanDesktopTools]);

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
      setRecentRuns((prev) => [res.run, ...prev.filter((r) => r.id !== res.run.id)].slice(0, 25));

      if (res.run.status === 'TOOL_NOT_INSTALLED') {
        setNotice({
          kind: 'info',
          text: `${selectedTool.name} was not detected on this host. Review the Parrot Sec OS installation command below.`,
        });
      } else if (res.run.status === 'SUCCESS') {
        setNotice({
          kind: 'success',
          text: `${selectedTool.name} completed in ${(res.run.duration_ms / 1000).toFixed(1)}s.`,
        });
      } else {
        setNotice({
          kind: 'error',
          text: `${selectedTool.name} finished with status ${res.run.status}. Inspect stderr output below.`,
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

        <button
          type="button"
          onClick={() => scanDesktopTools()}
          disabled={scanning}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-cyan-600 hover:bg-cyan-500 text-white rounded-md cursor-pointer disabled:opacity-50 shrink-0"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${scanning ? 'animate-spin' : ''}`} />
          {scanning ? 'Scanning Desktop...' : 'Re-Scan Desktop Tools'}
        </button>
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
                          return (
                            <div
                              key={val}
                              className="flex items-center justify-between gap-2 bg-slate-50 px-2 py-1 rounded font-mono text-[11px]"
                            >
                              <span className="truncate">{val}</span>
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

import {
  ArrowLeft,
  Eye,
  EyeOff,
  FileText,
  MousePointerClick,
  PlusSquare,
  Printer,
  RotateCcw,
  Settings2,
  ShieldCheck,
  Sliders,
  Video,
} from 'lucide-react';
import React, { useState } from 'react';
import {
  BlurCategory,
  BlurIntensity,
  usePrivacyBlur,
} from '../lib/privacyContext';
import {
  ENTITY_TYPE_CATALOG,
  EvidenceItem,
  INVESTIGATION_CLASSIFICATIONS,
  Investigation,
  InvestigationEntity,
  InvestigationFinding,
  LawEnforcementReferral,
  TakedownRequest,
  TimelineEvent,
} from '../types/investigation';
import { BlurrableField, SensitiveText, SensitiveValue } from './SensitiveValue';

interface Props {
  investigation: Investigation;
  entities: InvestigationEntity[];
  evidence: EvidenceItem[];
  findings: InvestigationFinding[];
  timeline: TimelineEvent[];
  takedowns: TakedownRequest[];
  referrals: LawEnforcementReferral[];
  onBackToWorkspace?: () => void;
  onOpenReportStudio?: () => void;
}

const REPORT_BLUR_CHIPS: { id: BlurCategory; label: string }[] = [
  { id: 'ip', label: 'IPs' },
  { id: 'phone', label: 'Phones / WhatsApp' },
  { id: 'email', label: 'Emails' },
  { id: 'financial', label: 'Financial / ZAR' },
  { id: 'personal', label: 'Personal / Victim' },
  { id: 'domains', label: 'Domains / URLs' },
];

function formatZar(amount: number) {
  return `R ${Number(amount || 0).toLocaleString('en-ZA', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

/**
 * Clean white-background Interactive Investigation Report built specifically for
 * live presentations and screen-recording videos: every field, indicator, finding,
 * victim statement, timeline entry, and financial figure can be selectively blurred
 * by saved Redaction Profile, category, or single click while recording.
 */
export function InteractiveCaseReportView({
  investigation: inv,
  entities,
  evidence,
  findings,
  timeline,
  takedowns,
  referrals,
  onBackToWorkspace,
  onOpenReportStudio,
}: Props) {
  const {
    blurEnabled,
    blurPersonalInfo,
    toggleBlurPersonalInfo,
    redactionProfiles,
    activeRedactionProfileId,
    applyRedactionProfile,
    blurCategories,
    blurIntensity,
    clickToBlurMode,
    blurBoxes,
    toggleBlurCategory,
    setBlurIntensity,
    toggleClickToBlurMode,
    blurAll,
    revealAll,
    resetSelectiveBlurs,
    addBlurBox,
  } = usePrivacyBlur();

  const [hideControlsForVideo, setHideControlsForVideo] = useState(false);

  const classMeta = INVESTIGATION_CLASSIFICATIONS[inv.classification] || INVESTIGATION_CLASSIFICATIONS.OTHER;
  const indicatorEntities = entities.filter((e) => e.entity_type !== 'investigation');
  const quickProfiles = redactionProfiles.filter((p) =>
    ['red-full-pii', 'red-partial-mask', 'red-pii-only'].includes(p.id) || !p.is_system
  );

  return (
    <div className="max-w-5xl mx-auto space-y-4 pb-10">
      {/* Sticky Recording Blur Studio Bar (can be hidden cleanly for broadcast-grade video) */}
      {!hideControlsForVideo ? (
        <div className="sticky top-0 z-20 bg-[#0B192C] text-slate-100 border border-slate-800 rounded-lg px-4 py-3 shadow-md space-y-2.5 print:hidden">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 text-xs">
              <Video className="w-4 h-4 text-cyan-400 shrink-0" />
              <span className="font-semibold text-white">Live Interactive Report — Video Recording Blur Controls</span>
              <span className="text-slate-400 hidden lg:inline">
                · Click any info below to blur/unblur individually
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
              {onBackToWorkspace && (
                <button
                  type="button"
                  onClick={onBackToWorkspace}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 cursor-pointer"
                >
                  <ArrowLeft className="w-3 h-3" /> Workspace
                </button>
              )}
              {onOpenReportStudio && (
                <button
                  type="button"
                  onClick={onOpenReportStudio}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 cursor-pointer"
                >
                  <FileText className="w-3 h-3 text-cyan-400" /> Report Studio &amp; PDF
                </button>
              )}
              <button
                type="button"
                onClick={() => window.print()}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold cursor-pointer"
              >
                <Printer className="w-3 h-3" /> Print
              </button>
              <button
                type="button"
                onClick={() => setHideControlsForVideo(true)}
                title="Hide this toolbar for a clean screen recording"
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 cursor-pointer"
              >
                <EyeOff className="w-3 h-3" /> Clean Recording View
              </button>
            </div>
          </div>

          {/* Row 2: Quick Redaction Profile Switcher + Persistent Blur Personal Information Toggle */}
          <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800 text-[11px]">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="inline-flex items-center gap-1 text-slate-400 mr-1">
                <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
                Redaction Profiles:
              </span>
              {quickProfiles.slice(0, 5).map((prof) => {
                const isSelected = activeRedactionProfileId === prof.id;
                return (
                  <button
                    key={prof.id}
                    type="button"
                    onClick={() => applyRedactionProfile(isSelected ? null : prof.id)}
                    title={prof.description}
                    className={`px-2 py-1 rounded border font-medium transition-colors cursor-pointer ${
                      isSelected
                        ? 'bg-cyan-500 text-slate-950 border-cyan-400 font-semibold'
                        : 'bg-slate-900 border-slate-700 text-slate-200 hover:border-cyan-400'
                    }`}
                  >
                    {prof.name}
                  </button>
                );
              })}
              {redactionProfiles.length > 0 && (
                <select
                  value={activeRedactionProfileId || ''}
                  onChange={(e) => applyRedactionProfile(e.target.value || null)}
                  className="px-2 py-1 rounded border border-slate-700 bg-slate-900 text-slate-200"
                >
                  <option value="">All Saved Profiles ({redactionProfiles.length})…</option>
                  {redactionProfiles.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))}
                </select>
              )}
              {onOpenReportStudio && (
                <button
                  type="button"
                  onClick={onOpenReportStudio}
                  title="Create or manage custom Redaction Profiles in Report Studio Settings"
                  className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-700 bg-slate-900/60 text-slate-300 hover:text-cyan-300 cursor-pointer"
                >
                  <Settings2 className="w-3 h-3" /> Manage
                </button>
              )}
            </div>

            <button
              type="button"
              onClick={toggleBlurPersonalInfo}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded border font-semibold cursor-pointer ${
                blurPersonalInfo
                  ? 'bg-cyan-500/20 border-cyan-400 text-cyan-200'
                  : 'bg-slate-900 border-slate-700 text-slate-300 hover:border-slate-500'
              }`}
            >
              {blurPersonalInfo ? <EyeOff className="w-3.5 h-3.5 text-cyan-400" /> : <Eye className="w-3.5 h-3.5" />}
              Blur Personal Info: {blurPersonalInfo ? 'ON' : 'OFF'}
            </button>
          </div>

          {/* Row 3: Category Selective Blur Chips + Brush / Blur Box / Strength */}
          <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-800 text-[11px]">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-slate-400 mr-1">Blur Categories:</span>
              {REPORT_BLUR_CHIPS.map((cat) => {
                const active =
                  (blurEnabled && blurCategories[cat.id]) ||
                  (blurPersonalInfo && (cat.id === 'personal' || cat.id === 'email' || cat.id === 'phone'));
                return (
                  <button
                    key={cat.id}
                    type="button"
                    onClick={() => {
                      if (!blurEnabled) blurAll();
                      toggleBlurCategory(cat.id);
                    }}
                    className={`px-2 py-1 rounded border font-medium transition-colors cursor-pointer ${
                      active
                        ? 'bg-cyan-500/20 border-cyan-400 text-cyan-200'
                        : 'bg-slate-900 border-slate-700 text-slate-300 hover:border-slate-500'
                    }`}
                  >
                    {active ? 'Blurred: ' : ''}
                    {cat.label}
                  </button>
                );
              })}
            </div>

            {/* Brush, Box, Strength, Reset */}
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={toggleClickToBlurMode}
                className={`inline-flex items-center gap-1 px-2 py-1 rounded border font-medium cursor-pointer ${
                  clickToBlurMode
                    ? 'bg-cyan-500 text-slate-950 border-cyan-400'
                    : 'bg-slate-900 border-slate-700 text-slate-200 hover:border-slate-500'
                }`}
              >
                <MousePointerClick className="w-3 h-3" />
                {clickToBlurMode ? 'Click-to-Blur ON' : 'Click-to-Blur'}
              </button>

              <button
                type="button"
                onClick={addBlurBox}
                className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-700 bg-slate-900 text-slate-200 hover:border-cyan-400 cursor-pointer"
              >
                <PlusSquare className="w-3 h-3 text-cyan-400" />
                + Blur Box {blurBoxes.length > 0 ? `(${blurBoxes.length})` : ''}
              </button>

              <div className="inline-flex items-center gap-1 bg-slate-900 border border-slate-700 rounded p-0.5">
                <Sliders className="w-3 h-3 text-slate-400 ml-1" />
                {(['light', 'medium', 'heavy'] as BlurIntensity[]).map((lvl) => (
                  <button
                    key={lvl}
                    type="button"
                    onClick={() => setBlurIntensity(lvl)}
                    className={`px-1.5 py-0.5 rounded capitalize cursor-pointer ${
                      blurIntensity === lvl ? 'bg-cyan-500 text-slate-950 font-semibold' : 'text-slate-300 hover:text-white'
                    }`}
                  >
                    {lvl}
                  </button>
                ))}
              </div>

              <button
                type="button"
                onClick={() => (blurEnabled ? revealAll() : blurAll())}
                className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-700 bg-slate-900 text-slate-200 hover:border-slate-500 cursor-pointer"
              >
                {blurEnabled ? <Eye className="w-3 h-3" /> : <EyeOff className="w-3 h-3" />}
                {blurEnabled ? 'Reveal All' : 'Blur All'}
              </button>

              <button
                type="button"
                onClick={resetSelectiveBlurs}
                title="Clear manual click blurs and overlay boxes"
                className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-700 bg-slate-900 text-slate-300 hover:text-white cursor-pointer"
              >
                <RotateCcw className="w-3 h-3" />
              </button>
            </div>
          </div>
        </div>
      ) : (
        <div className="flex justify-end print:hidden">
          <button
            type="button"
            onClick={() => setHideControlsForVideo(false)}
            className="text-[11px] text-slate-400 hover:text-cyan-800 underline cursor-pointer"
          >
            Show Recording Blur Controls
          </button>
        </div>
      )}

      {/* Clean White-Background Printable Investigation Report Sheet */}
      <article className="bg-white border border-slate-200 rounded-lg shadow-sm overflow-hidden text-slate-900">
        {/* Institutional Report Header */}
        <header className="px-8 py-6 border-b-2 border-[#0B192C] bg-white">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="space-y-1.5 min-w-0">
              <div className="text-[11px] font-semibold tracking-wider text-cyan-800 uppercase">
                SA Shield Investigator — Case Intelligence Report
              </div>
              <BlurrableField itemKey={`rep-title-${inv.id}`} alwaysInteractive>
                <h1 className="text-2xl font-bold text-slate-950 tracking-tight leading-snug">
                  {inv.title}
                </h1>
              </BlurrableField>
              <div className="flex flex-wrap items-center gap-2 text-xs text-slate-600 font-mono">
                <BlurrableField itemKey={`rep-ref-${inv.id}`} inline alwaysInteractive>
                  <span className="font-semibold text-slate-900">{inv.case_ref}</span>
                </BlurrableField>
                <span>·</span>
                <span>{classMeta.label}</span>
                <span>·</span>
                <span>Severity: {inv.severity}</span>
                <span>·</span>
                <span>Status: {inv.status.replace(/_/g, ' ')}</span>
              </div>
            </div>

            <div className="text-right text-xs space-y-1 shrink-0">
              <div className="font-semibold text-slate-900">
                Confidentiality: <span className="font-mono">{inv.confidentiality}</span>
              </div>
              <div className="text-slate-600">
                Lead Investigator:{' '}
                <BlurrableField itemKey={`rep-lead-${inv.id}`} category="personal" inline alwaysInteractive>
                  <span className="font-medium text-slate-900">
                    {inv.lead_investigator_name || inv.lead_investigator_id}
                  </span>
                </BlurrableField>
              </div>
              {inv.saps_cas_number && (
                <div className="text-slate-600">
                  SAPS CAS:{' '}
                  <BlurrableField itemKey={`rep-cas-${inv.id}`} category="personal" inline alwaysInteractive>
                    <span className="font-mono font-semibold text-slate-900">{inv.saps_cas_number}</span>
                  </BlurrableField>
                </div>
              )}
              <div className="text-[11px] font-mono text-slate-500">
                Updated {inv.updated_at.slice(0, 16).replace('T', ' ')} UTC
              </div>
            </div>
          </div>
        </header>

        <div className="p-8 space-y-8 text-sm leading-relaxed">
          {/* Section 1: Executive Summary & Financial Impact */}
          <section className="space-y-3">
            <h2 className="text-base font-bold text-[#0B192C] border-b border-slate-200 pb-1.5">
              1. Executive Summary &amp; Case Overview
            </h2>
            <BlurrableField itemKey={`rep-summary-${inv.id}`} alwaysInteractive className="p-1 -m-1">
              <p className="text-slate-800 whitespace-pre-wrap">
                <SensitiveText text={inv.summary || 'No executive summary documented yet.'} keyPrefix={`rep-sum-${inv.id}`} />
              </p>
            </BlurrableField>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 pt-2">
              <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-md">
                <div className="text-[11px] text-slate-500">Reported Financial Loss</div>
                <BlurrableField itemKey={`rep-loss-rep-${inv.id}`} category="financial" alwaysInteractive>
                  <div className="text-base font-bold font-mono tabular-nums text-slate-900 mt-0.5">
                    {formatZar(inv.reported_loss_zar)}
                  </div>
                </BlurrableField>
              </div>
              <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-md">
                <div className="text-[11px] text-slate-500">Verified Financial Loss</div>
                <BlurrableField itemKey={`rep-loss-ver-${inv.id}`} category="financial" alwaysInteractive>
                  <div className="text-base font-bold font-mono tabular-nums text-red-700 mt-0.5">
                    {formatZar(inv.verified_loss_zar)}
                  </div>
                </BlurrableField>
              </div>
              <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-md">
                <div className="text-[11px] text-slate-500">Recovered Funds</div>
                <BlurrableField itemKey={`rep-loss-rec-${inv.id}`} category="financial" alwaysInteractive>
                  <div className="text-base font-bold font-mono tabular-nums text-emerald-700 mt-0.5">
                    {formatZar(inv.recovered_funds_zar)}
                  </div>
                </BlurrableField>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs pt-1">
              <div>
                <span className="font-semibold text-slate-600 block">Affected Organisations</span>
                <BlurrableField itemKey={`rep-aff-${inv.id}`} category="personal" alwaysInteractive className="mt-0.5">
                  <span className="text-slate-900">{inv.affected_organisations || 'Not specified'}</span>
                </BlurrableField>
              </div>
              <div>
                <span className="font-semibold text-slate-600 block">Impersonated Brands / Entities</span>
                <BlurrableField itemKey={`rep-brands-${inv.id}`} alwaysInteractive className="mt-0.5">
                  <span className="text-slate-900">{inv.impersonated_brands || 'Not specified'}</span>
                </BlurrableField>
              </div>
            </div>
          </section>

          {/* Section 2: Incident Details & Victim Statement */}
          <section className="space-y-3">
            <h2 className="text-base font-bold text-[#0B192C] border-b border-slate-200 pb-1.5">
              2. Incident Narrative &amp; Victim Statement
            </h2>
            {inv.incident_description && (
              <div className="space-y-1">
                <div className="text-xs font-semibold text-slate-600">Incident Description</div>
                <BlurrableField itemKey={`rep-inc-desc-${inv.id}`} alwaysInteractive className="p-2 bg-slate-50 border border-slate-200 rounded">
                  <p className="text-xs text-slate-800 whitespace-pre-wrap">
                    <SensitiveText text={inv.incident_description} keyPrefix={`rep-inc-${inv.id}`} />
                  </p>
                </BlurrableField>
              </div>
            )}
            <div className="space-y-1">
              <div className="text-xs font-semibold text-slate-600">Victim Statement (Click to Blur / Unblur)</div>
              <BlurrableField
                itemKey={`rep-victim-stmt-${inv.id}`}
                category="personal"
                alwaysInteractive
                className="p-3 bg-slate-50 border border-slate-200 rounded"
              >
                <p className="text-xs text-slate-800 whitespace-pre-wrap">
                  <SensitiveText
                    text={inv.victim_statement || 'No victim statement recorded yet.'}
                    keyPrefix={`rep-vs-${inv.id}`}
                  />
                </p>
              </BlurrableField>
            </div>
          </section>

          {/* Section 3: Discovered Indicators & Entities */}
          <section className="space-y-3">
            <h2 className="text-base font-bold text-[#0B192C] border-b border-slate-200 pb-1.5">
              3. Discovered Indicators &amp; Infrastructure ({indicatorEntities.length})
            </h2>
            {indicatorEntities.length === 0 ? (
              <p className="text-xs text-slate-500">No indicators recorded yet.</p>
            ) : (
              <div className="border border-slate-200 rounded-md overflow-hidden">
                <table className="w-full text-xs text-left">
                  <thead className="bg-slate-50 border-b border-slate-200 text-[11px] text-slate-600">
                    <tr>
                      <th className="px-3 py-2 font-semibold">Type</th>
                      <th className="px-3 py-2 font-semibold">Label</th>
                      <th className="px-3 py-2 font-semibold">Indicator Value (Click to Blur)</th>
                      <th className="px-3 py-2 font-semibold">Verification</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {indicatorEntities.map((ent) => (
                      <tr key={ent.id} className="hover:bg-slate-50/70">
                        <td className="px-3 py-2 text-slate-600 whitespace-nowrap">
                          {ENTITY_TYPE_CATALOG[ent.entity_type]?.label || ent.entity_type}
                        </td>
                        <td className="px-3 py-2 font-medium text-slate-900">
                          <BlurrableField itemKey={`rep-ent-lbl-${ent.id}`} inline alwaysInteractive>
                            {ent.label}
                          </BlurrableField>
                        </td>
                        <td className="px-3 py-2 font-mono text-slate-800 break-all">
                          <SensitiveValue
                            value={ent.value}
                            itemKey={`rep-ent-val-${ent.id}`}
                            entityType={ent.entity_type}
                            compact
                          />
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px] text-slate-600 whitespace-nowrap">
                          {ent.verification_status} · {ent.confidence_level}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Section 4: Structured Investigative Findings */}
          <section className="space-y-3">
            <h2 className="text-base font-bold text-[#0B192C] border-b border-slate-200 pb-1.5">
              4. Investigative Findings ({findings.length})
            </h2>
            {findings.length === 0 ? (
              <p className="text-xs text-slate-500">No structured findings logged yet.</p>
            ) : (
              <div className="space-y-3">
                {findings.map((f) => (
                  <div key={f.id} className="p-3.5 border border-slate-200 rounded-md space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-500">
                      <span className="font-semibold text-cyan-800">
                        {f.finding_ref} · {f.classification.replace(/_/g, ' ')}
                      </span>
                      <span>Confidence: {f.confidence_level}</span>
                    </div>
                    <BlurrableField itemKey={`rep-fnd-title-${f.id}`} alwaysInteractive>
                      <div className="text-sm font-semibold text-slate-900">{f.title}</div>
                    </BlurrableField>
                    <BlurrableField itemKey={`rep-fnd-desc-${f.id}`} alwaysInteractive>
                      <p className="text-xs text-slate-700 whitespace-pre-wrap">
                        <SensitiveText text={f.description} keyPrefix={`rep-fnd-${f.id}`} />
                      </p>
                    </BlurrableField>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Section 5: Chronological Timeline */}
          {timeline.length > 0 && (
            <section className="space-y-3">
              <h2 className="text-base font-bold text-[#0B192C] border-b border-slate-200 pb-1.5">
                5. Chronological Investigation Timeline ({timeline.length})
              </h2>
              <div className="space-y-2 text-xs">
                {timeline.map((ev) => (
                  <div key={ev.id} className="flex items-start gap-3 py-1.5 border-b border-slate-100 last:border-0">
                    <span className="font-mono text-[11px] text-slate-500 whitespace-nowrap shrink-0">
                      {ev.event_timestamp.slice(0, 16).replace('T', ' ')}
                    </span>
                    <div className="min-w-0">
                      <BlurrableField itemKey={`rep-tl-t-${ev.id}`} inline alwaysInteractive>
                        <span className="font-semibold text-slate-900">{ev.title}</span>
                      </BlurrableField>
                      {ev.description && (
                        <BlurrableField itemKey={`rep-tl-d-${ev.id}`} alwaysInteractive>
                          <p className="text-slate-600 mt-0.5">
                            <SensitiveText text={ev.description} keyPrefix={`rep-tl-${ev.id}`} />
                          </p>
                        </BlurrableField>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}

          {/* Section 6: Evidence, Takedowns & Referrals Summary */}
          <section className="space-y-3">
            <h2 className="text-base font-bold text-[#0B192C] border-b border-slate-200 pb-1.5">
              6. Evidence Registry, Disruption &amp; Referrals
            </h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
              <div className="border border-slate-200 rounded-md p-3.5 space-y-2">
                <div className="font-semibold text-slate-900">Sealed Evidence Artifacts ({evidence.length})</div>
                {evidence.length === 0 ? (
                  <p className="text-slate-500">No evidence artifacts uploaded.</p>
                ) : (
                  <ul className="space-y-1.5">
                    {evidence.map((ev) => (
                      <li key={ev.id} className="flex items-center justify-between gap-2">
                        <BlurrableField itemKey={`rep-ev-${ev.id}`} inline alwaysInteractive className="truncate">
                          <span className="font-mono text-cyan-900 mr-1">{ev.evidence_ref}</span>
                          <span>{ev.title}</span>
                        </BlurrableField>
                        <span className="font-mono text-[10px] text-slate-400 shrink-0">
                          {ev.sha256_hash.slice(0, 10)}…
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="border border-slate-200 rounded-md p-3.5 space-y-2">
                <div className="font-semibold text-slate-900">
                  Takedowns ({takedowns.length}) &amp; SAPS Referrals ({referrals.length})
                </div>
                {takedowns.length === 0 && referrals.length === 0 ? (
                  <p className="text-slate-500">No takedowns or referrals logged yet.</p>
                ) : (
                  <ul className="space-y-1.5">
                    {takedowns.map((td) => (
                      <li key={td.id} className="text-slate-700">
                        <span className="font-mono text-cyan-900 mr-1">{td.request_ref}</span>
                        <BlurrableField itemKey={`rep-td-${td.id}`} inline alwaysInteractive>
                          {td.provider_name} — <SensitiveValue value={td.reported_indicator} itemKey={`rep-td-ind-${td.id}`} compact />
                        </BlurrableField>{' '}
                        <span className="font-mono text-[10px] text-slate-500">({td.status})</span>
                      </li>
                    ))}
                    {referrals.map((r) => (
                      <li key={r.id} className="text-slate-700">
                        <span className="font-mono text-emerald-800 mr-1">{r.referral_ref}</span>
                        <BlurrableField itemKey={`rep-ref-item-${r.id}`} category="personal" inline alwaysInteractive>
                          {r.agency} {r.saps_cas_number ? `· CAS ${r.saps_cas_number}` : ''}
                        </BlurrableField>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </section>

          <footer className="pt-4 border-t border-slate-200 text-[11px] text-slate-500">
            Analytical Notice: Prepared by SA Shield Investigator for investigative documentation and awareness reporting. Shared technical infrastructure or contact indicators demonstrate correlation only and do not constitute proof of common ownership or criminal liability.
          </footer>
        </div>
      </article>
    </div>
  );
}

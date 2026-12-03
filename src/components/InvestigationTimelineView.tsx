import {
  Activity,
  ArrowDownUp,
  CheckCircle2,
  Clock,
  Crosshair,
  FileArchive,
  FileCheck,
  Flag,
  Plus,
  Scale,
  Search,
  ShieldCheck,
} from 'lucide-react';
import React, { useMemo, useState } from 'react';
import {
  EvidenceItem,
  InvestigationEntity,
  InvestigationFinding,
  LawEnforcementReferral,
  TakedownRequest,
  TimelineEvent,
} from '../types/investigation';
import { SensitiveText } from './SensitiveValue';

export interface WorkspaceAuditRecord {
  id: string;
  actor_name: string;
  action: string;
  target_type: string;
  target_id: string;
  details: string | Record<string, unknown>;
  created_at: string;
  entry_hash: string;
}

type TimelineSourceType =
  | 'ALL'
  | 'AUDIT_LOG'
  | 'TIMELINE_EVENT'
  | 'DISCOVERY'
  | 'EVIDENCE'
  | 'FINDING'
  | 'EXTERNAL';

interface UnifiedTimelineItem {
  id: string;
  source: Exclude<TimelineSourceType, 'ALL'>;
  timestamp: string;
  lane: string;
  title: string;
  description: string;
  actor: string;
  badgeText: string;
  logHash?: string;
  entityRef?: InvestigationEntity;
  evidenceRef?: EvidenceItem;
}

interface Props {
  timeline: TimelineEvent[];
  auditLogs: WorkspaceAuditRecord[];
  entities: InvestigationEntity[];
  evidence: EvidenceItem[];
  findings: InvestigationFinding[];
  takedowns: TakedownRequest[];
  referrals: LawEnforcementReferral[];
  onAddTimelineEvent: () => void;
  onSelectEntity?: (entity: InvestigationEntity) => void;
  onSelectEvidence?: (ev: EvidenceItem) => void;
}

function formatTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString('en-ZA', { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
}

function formatDayHeading(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return 'Undated Events';
  return d.toLocaleDateString('en-ZA', {
    weekday: 'short',
    year: 'numeric',
    month: 'short',
    day: '2-digit',
  });
}

function dayKey(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '0000-00-00';
  return d.toISOString().slice(0, 10);
}

function humaniseAuditAction(action: string): string {
  return action
    .replace(/_/g, ' ')
    .toLowerCase()
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

function inferAuditLane(action: string): string {
  const a = action.toUpperCase();
  if (a.includes('EVIDENCE')) return 'EVIDENCE';
  if (a.includes('TAKEDOWN')) return 'TAKEDOWN';
  if (a.includes('REFERRAL') || a.includes('SAPS') || a.includes('EXPORT')) return 'LAW_ENFORCEMENT';
  if (a.includes('EMAIL') || a.includes('MESSAGING') || a.includes('SMS')) return 'COMMUNICATION';
  if (a.includes('FINANCIAL') || a.includes('TRANSACTION')) return 'FINANCIAL';
  if (a.includes('ENTITY') || a.includes('ENRICHMENT') || a.includes('OSINT') || a.includes('GRAPH')) return 'INFRASTRUCTURE';
  return 'CASE_LOG';
}

function summariseAuditDetails(raw: string | Record<string, unknown> | undefined): string {
  if (!raw) return '';
  let details: Record<string, unknown> | null = null;
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        details = parsed as Record<string, unknown>;
      } else {
        return raw;
      }
    } catch {
      return raw;
    }
  } else if (typeof raw === 'object') {
    details = raw;
  }
  if (!details) return '';
  const parts: string[] = [];
  for (const [k, v] of Object.entries(details)) {
    if (v === null || v === undefined || v === '') continue;
    if (typeof v === 'object') {
      const str = JSON.stringify(v);
      parts.push(`${k.replace(/_/g, ' ')}: ${str.length > 90 ? `${str.slice(0, 90)}...` : str}`);
    } else {
      parts.push(`${k.replace(/_/g, ' ')}: ${String(v)}`);
    }
    if (parts.length >= 4) break;
  }
  return parts.join(' · ');
}

const SOURCE_META: Record<
  Exclude<TimelineSourceType, 'ALL'>,
  { label: string; dotClass: string; badgeClass: string; icon: React.ComponentType<{ className?: string }> }
> = {
  AUDIT_LOG: {
    label: 'Case Log',
    dotClass: 'bg-slate-700 ring-slate-200',
    badgeClass: 'bg-slate-100 text-slate-800 border-slate-300',
    icon: ShieldCheck,
  },
  TIMELINE_EVENT: {
    label: 'Chronology',
    dotClass: 'bg-cyan-600 ring-cyan-100',
    badgeClass: 'bg-cyan-50 text-cyan-900 border-cyan-200',
    icon: Clock,
  },
  DISCOVERY: {
    label: 'Discovery',
    dotClass: 'bg-indigo-600 ring-indigo-100',
    badgeClass: 'bg-indigo-50 text-indigo-900 border-indigo-200',
    icon: Crosshair,
  },
  EVIDENCE: {
    label: 'Evidence',
    dotClass: 'bg-emerald-600 ring-emerald-100',
    badgeClass: 'bg-emerald-50 text-emerald-900 border-emerald-200',
    icon: FileArchive,
  },
  FINDING: {
    label: 'Finding',
    dotClass: 'bg-amber-600 ring-amber-100',
    badgeClass: 'bg-amber-50 text-amber-900 border-amber-200',
    icon: FileCheck,
  },
  EXTERNAL: {
    label: 'External Action',
    dotClass: 'bg-rose-600 ring-rose-100',
    badgeClass: 'bg-rose-50 text-rose-900 border-rose-200',
    icon: Flag,
  },
};

export function InvestigationTimelineView({
  timeline,
  auditLogs,
  entities,
  evidence,
  findings,
  takedowns,
  referrals,
  onAddTimelineEvent,
  onSelectEntity,
  onSelectEvidence,
}: Props) {
  const [sourceFilter, setSourceFilter] = useState<TimelineSourceType>('ALL');
  const [laneFilter, setLaneFilter] = useState<string>('ALL');
  const [search, setSearch] = useState<string>('');
  const [sortOrder, setSortOrder] = useState<'ASC' | 'DESC'>('ASC');

  const unifiedItems = useMemo<UnifiedTimelineItem[]>(() => {
    const items: UnifiedTimelineItem[] = [];

    // 1. Manual & Structured Investigation Timeline Events
    for (const ev of timeline) {
      items.push({
        id: `tl-${ev.id}`,
        source: 'TIMELINE_EVENT',
        timestamp: ev.event_timestamp,
        lane: ev.lane || 'INCIDENT',
        title: ev.title,
        description: ev.description || '',
        actor: 'Investigator Chronology',
        badgeText: ev.verification_status || 'RECORDED',
      });
    }

    // 2. Immutable Case Audit Logs (Investigative Actions)
    for (const log of auditLogs) {
      const detailText = summariseAuditDetails(log.details);
      items.push({
        id: `log-${log.id}`,
        source: 'AUDIT_LOG',
        timestamp: log.created_at,
        lane: inferAuditLane(log.action),
        title: humaniseAuditAction(log.action),
        description: detailText || `Action recorded on ${log.target_type} (${log.target_id}).`,
        actor: log.actor_name || 'System',
        badgeText: log.target_type,
        logHash: log.entry_hash,
      });
    }

    // 3. Entity & Indicator Discoveries
    for (const ent of entities) {
      items.push({
        id: `ent-${ent.id}`,
        source: 'DISCOVERY',
        timestamp: ent.created_at,
        lane:
          ent.entity_type === 'bank_account' ||
          ent.entity_type === 'crypto_wallet' ||
          ent.entity_type === 'financial_transaction'
            ? 'FINANCIAL'
            : ent.entity_type === 'email_address' ||
              ent.entity_type === 'telephone_number' ||
              ent.entity_type === 'whatsapp_account' ||
              ent.entity_type === 'sms_message'
            ? 'COMMUNICATION'
            : 'INFRASTRUCTURE',
        title: `Indicator Discovered: ${ent.label}`,
        description: `${ent.entity_type.replace(/_/g, ' ')} — ${ent.value}${ent.notes ? ` · ${ent.notes}` : ''}`,
        actor: 'Entity Graph',
        badgeText: ent.verification_status,
        entityRef: ent,
      });
    }

    // 4. Sealed Digital Evidence Uploads
    for (const ev of evidence) {
      items.push({
        id: `ev-${ev.id}`,
        source: 'EVIDENCE',
        timestamp: ev.collected_at,
        lane: 'EVIDENCE',
        title: `Evidence Sealed: ${ev.evidence_ref} — ${ev.title}`,
        description: `${ev.file_name} (${ev.category}) · SHA-256: ${ev.sha256_hash.slice(0, 16)}...${ev.tags?.length ? ` · Tags: ${ev.tags.join(', ')}` : ''}`,
        actor: ev.collected_by || 'Investigator',
        badgeText: ev.category,
        evidenceRef: ev,
      });
    }

    // 5. Formal Investigation Findings
    for (const f of findings) {
      items.push({
        id: `fnd-${f.id}`,
        source: 'FINDING',
        timestamp: f.created_at,
        lane: 'INCIDENT',
        title: `Finding Logged: ${f.title}`,
        description: f.description,
        actor: f.created_by || 'Investigator',
        badgeText: f.classification.replace(/_/g, ' '),
      });
    }

    // 6. External Takedown Requests
    for (const td of takedowns) {
      items.push({
        id: `td-${td.id}`,
        source: 'EXTERNAL',
        timestamp: td.submitted_at || td.created_at,
        lane: 'TAKEDOWN',
        title: `Takedown ${td.request_ref}: ${td.provider_name}`,
        description: `${td.request_type.replace(/_/g, ' ')} · Target: ${td.reported_indicator} · Status: ${td.status}`,
        actor: td.investigator_name || 'Takedown Centre',
        badgeText: td.status,
      });
    }

    // 7. Law Enforcement / SAPS Referrals
    for (const ref of referrals) {
      items.push({
        id: `ref-${ref.id}`,
        source: 'EXTERNAL',
        timestamp: ref.submitted_at || ref.created_at,
        lane: 'LAW_ENFORCEMENT',
        title: `Law Enforcement Referral: ${ref.referral_ref}`,
        description: `${ref.agency}${ref.station_or_unit ? ` (${ref.station_or_unit})` : ''}${ref.saps_cas_number ? ` · CAS: ${ref.saps_cas_number}` : ''} · Status: ${ref.status}`,
        actor: 'SAPS Referral Desk',
        badgeText: ref.status,
      });
    }

    return items.sort((a, b) => {
      const ta = new Date(a.timestamp).getTime() || 0;
      const tb = new Date(b.timestamp).getTime() || 0;
      return sortOrder === 'ASC' ? ta - tb : tb - ta;
    });
  }, [timeline, auditLogs, entities, evidence, findings, takedowns, referrals, sortOrder]);

  const filteredItems = useMemo(() => {
    const q = search.trim().toLowerCase();
    return unifiedItems.filter((item) => {
      if (sourceFilter !== 'ALL' && item.source !== sourceFilter) return false;
      if (laneFilter !== 'ALL' && item.lane !== laneFilter) return false;
      if (q) {
        const hay = `${item.title} ${item.description} ${item.actor} ${item.lane} ${item.badgeText}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [unifiedItems, sourceFilter, laneFilter, search]);

  const groupedByDay = useMemo(() => {
    const groups: { day: string; heading: string; items: UnifiedTimelineItem[] }[] = [];
    for (const item of filteredItems) {
      const k = dayKey(item.timestamp);
      const existing = groups[groups.length - 1];
      if (existing && existing.day === k) {
        existing.items.push(item);
      } else {
        groups.push({ day: k, heading: formatDayHeading(item.timestamp), items: [item] });
      }
    }
    return groups;
  }, [filteredItems]);

  const sourceCounts = useMemo(() => {
    const counts: Record<TimelineSourceType, number> = {
      ALL: unifiedItems.length,
      AUDIT_LOG: 0,
      TIMELINE_EVENT: 0,
      DISCOVERY: 0,
      EVIDENCE: 0,
      FINDING: 0,
      EXTERNAL: 0,
    };
    for (const item of unifiedItems) {
      counts[item.source] += 1;
    }
    return counts;
  }, [unifiedItems]);

  return (
    <div className="max-w-5xl space-y-4">
      {/* Header Bar */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <Activity className="w-4 h-4 text-cyan-700" />
            Chronological Investigation Timeline
            <span className="font-mono text-xs text-slate-500 font-normal">
              ({filteredItems.length} of {unifiedItems.length} events)
            </span>
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Unified visual sequence automatically synthesised from immutable case audit logs, manual timeline entries, indicator discoveries, SHA-256 sealed evidence, findings, takedowns, and SAPS referrals.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setSortOrder((o) => (o === 'ASC' ? 'DESC' : 'ASC'))}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium bg-white border border-slate-300 rounded hover:bg-slate-50 text-slate-700 cursor-pointer"
          >
            <ArrowDownUp className="w-3.5 h-3.5 text-slate-500" />
            {sortOrder === 'ASC' ? 'Oldest → Newest' : 'Newest → Oldest'}
          </button>
          <button
            type="button"
            onClick={onAddTimelineEvent}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#0B192C] text-white rounded hover:bg-[#13294B] cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5 text-cyan-400" />
            Add Timeline Event
          </button>
        </div>
      </div>

      {/* Filter Toolbar */}
      <div className="bg-white border border-slate-200 rounded-lg p-3 space-y-2.5">
        <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
          {(
            [
              ['ALL', 'All Activity'],
              ['AUDIT_LOG', 'Case Logs'],
              ['TIMELINE_EVENT', 'Manual Events'],
              ['DISCOVERY', 'Discoveries'],
              ['EVIDENCE', 'Evidence'],
              ['FINDING', 'Findings'],
              ['EXTERNAL', 'Takedowns & SAPS'],
            ] as [TimelineSourceType, string][]
          ).map(([key, label]) => {
            const active = sourceFilter === key;
            return (
              <button
                key={key}
                type="button"
                onClick={() => setSourceFilter(key)}
                className={`px-2.5 py-1 rounded border font-medium transition-colors cursor-pointer ${
                  active
                    ? 'bg-[#0B192C] text-white border-[#0B192C]'
                    : 'bg-slate-50 text-slate-700 border-slate-200 hover:bg-slate-100'
                }`}
              >
                {label} <span className="font-mono opacity-75">({sourceCounts[key]})</span>
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search actions, indicators, SHA-256 refs, investigators..."
              className="w-full pl-8 pr-3 py-1.5 text-xs border border-slate-300 rounded bg-white"
            />
          </div>
          <select
            value={laneFilter}
            onChange={(e) => setLaneFilter(e.target.value)}
            className="px-2.5 py-1.5 text-xs border border-slate-300 rounded bg-white"
          >
            <option value="ALL">All Operational Lanes</option>
            <option value="CASE_LOG">Case Audit Log</option>
            <option value="INCIDENT">Incident</option>
            <option value="INFRASTRUCTURE">Infrastructure</option>
            <option value="COMMUNICATION">Communication</option>
            <option value="FINANCIAL">Financial</option>
            <option value="EVIDENCE">Evidence</option>
            <option value="TAKEDOWN">Takedown</option>
            <option value="LAW_ENFORCEMENT">Law Enforcement</option>
          </select>
        </div>
      </div>

      {/* Visual Vertical Timeline Sequence */}
      {groupedByDay.length === 0 ? (
        <div className="bg-white border border-slate-200 rounded-lg p-8 text-center text-xs text-slate-500">
          No investigative actions or timeline events match your active filter.
        </div>
      ) : (
        <div className="space-y-6">
          {groupedByDay.map((group) => (
            <div key={group.day} className="space-y-2.5">
              <div className="flex items-center gap-3">
                <span className="text-[11px] font-mono font-semibold uppercase tracking-wider text-slate-600 bg-slate-100 border border-slate-200 px-2.5 py-0.5 rounded">
                  {group.heading}
                </span>
                <div className="flex-1 h-px bg-slate-200" />
                <span className="text-[11px] font-mono text-slate-400">
                  {group.items.length} event{group.items.length === 1 ? '' : 's'}
                </span>
              </div>

              <div className="relative pl-6 border-l-2 border-slate-200 ml-3 space-y-3">
                {group.items.map((item) => {
                  const meta = SOURCE_META[item.source];
                  const Icon = meta.icon;
                  const interactive = Boolean(
                    (item.entityRef && onSelectEntity) || (item.evidenceRef && onSelectEvidence)
                  );
                  return (
                    <div
                      key={item.id}
                      onClick={() => {
                        if (item.entityRef && onSelectEntity) onSelectEntity(item.entityRef);
                        else if (item.evidenceRef && onSelectEvidence) onSelectEvidence(item.evidenceRef);
                      }}
                      className={`relative bg-white border border-slate-200 rounded-lg p-3.5 text-xs transition-colors ${
                        interactive ? 'hover:border-cyan-500 cursor-pointer' : ''
                      }`}
                    >
                      {/* Spine marker */}
                      <span
                        className={`w-3 h-3 rounded-full ring-4 ${meta.dotClass} absolute -left-[31px] top-4`}
                      />

                      <div className="flex flex-wrap items-center justify-between gap-2 mb-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-[11px] font-semibold text-cyan-900 tabular-nums">
                            {formatTime(item.timestamp)}
                          </span>
                          <span
                            className={`inline-flex items-center gap-1 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide border rounded ${meta.badgeClass}`}
                          >
                            <Icon className="w-3 h-3" />
                            {meta.label}
                          </span>
                          <span className="text-[10px] font-mono uppercase text-slate-500">
                            {item.lane.replace(/_/g, ' ')}
                          </span>
                          <span className="text-slate-300">·</span>
                          <span className="text-[11px] text-slate-600">{item.actor}</span>
                        </div>

                        <div className="flex items-center gap-2">
                          {item.logHash && (
                            <span
                              title={`Audit ledger SHA-256: ${item.logHash}`}
                              className="inline-flex items-center gap-1 font-mono text-[10px] text-emerald-800 bg-emerald-50 border border-emerald-200 px-1.5 py-0.5 rounded"
                            >
                              <CheckCircle2 className="w-3 h-3" />
                              {item.logHash.slice(0, 10)}
                            </span>
                          )}
                          <span className="text-[10px] font-mono text-slate-500 uppercase">
                            {item.badgeText}
                          </span>
                        </div>
                      </div>

                      <div className="font-semibold text-slate-900">
                        <SensitiveText text={item.title} keyPrefix={`utl-title-${item.id}`} />
                      </div>
                      {item.description && (
                        <p className="text-slate-600 leading-relaxed mt-0.5 break-words">
                          <SensitiveText text={item.description} keyPrefix={`utl-desc-${item.id}`} />
                        </p>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

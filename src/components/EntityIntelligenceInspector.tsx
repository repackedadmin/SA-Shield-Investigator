import {
  Bookmark,
  CheckCircle2,
  Eye,
  FileCheck,
  FileUp,
  Flag,
  GitBranch,
  Globe,
  Link2,
  Lock,
  Save,
  Sparkles,
  Star,
} from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { apiFetch } from '../lib/api';
import {
  ConfidenceLevel,
  ENTITY_TYPE_CATALOG,
  EntityRelationship,
  EnrichmentRecord,
  EvidenceItem,
  InvestigationEntity,
  InvestigatorUser,
  RELATIONSHIP_TYPE_LABELS,
  RelationshipTypeCode,
  VerificationStatus,
} from '../types/investigation';
import { EntityIcon } from './EntityIcon';
import { SensitiveValue } from './SensitiveValue';

interface Props {
  investigationId: string;
  entity: InvestigationEntity;
  allEntities: InvestigationEntity[];
  relationships: EntityRelationship[];
  evidence: EvidenceItem[];
  enrichmentRecords: EnrichmentRecord[];
  activeUser: InvestigatorUser | null;
  onRefresh: () => void;
  onNotify: (msg: string) => void;
  onOpenEvidenceModal: (entity: InvestigationEntity) => void;
  onOpenFindingModal: (entity: InvestigationEntity) => void;
  onOpenRelatedCase: (caseRefOrId: string) => void;
  onLaunchTakedown: (entity: InvestigationEntity) => void;
  onSelectEntity: (entity: InvestigationEntity) => void;
  isBookmarked?: boolean;
  onToggleBookmark?: (entity: InvestigationEntity) => void;
}

export function EntityIntelligenceInspector({
  investigationId,
  entity,
  allEntities,
  relationships,
  evidence,
  enrichmentRecords,
  activeUser,
  onRefresh,
  onNotify,
  onOpenEvidenceModal,
  onOpenFindingModal,
  onOpenRelatedCase,
  onLaunchTakedown,
  onSelectEntity,
  isBookmarked = false,
  onToggleBookmark,
}: Props) {
  const meta = ENTITY_TYPE_CATALOG[entity.entity_type] || ENTITY_TYPE_CATALOG.digital_evidence;

  const [confidence, setConfidence] = useState<ConfidenceLevel>(entity.confidence_level);
  const [verification, setVerification] = useState<VerificationStatus>(entity.verification_status);
  const [branch, setBranch] = useState<string>(entity.tree_branch || 'Malicious Infrastructure');
  const [notes, setNotes] = useState<string>(entity.notes || '');
  const [saving, setSaving] = useState(false);

  // Server-audited single-field reveal
  const [auditedValue, setAuditedValue] = useState<{ value: string; normalized: string; revealedAt: string } | null>(null);
  const [revealing, setRevealing] = useState(false);

  // Quick Create Relationship inline panel
  const [showRelForm, setShowRelForm] = useState(false);
  const [relTargetId, setRelTargetId] = useState('');
  const [relType, setRelType] = useState<RelationshipTypeCode>('ASSOCIATED_WITH');
  const [relStatus, setRelStatus] = useState<VerificationStatus>('VERIFIED');
  const [relExplanation, setRelExplanation] = useState('');

  // Inline passive enrichment
  const [enriching, setEnriching] = useState(false);
  const [watchlisting, setWatchlisting] = useState(false);

  useEffect(() => {
    setConfidence(entity.confidence_level);
    setVerification(entity.verification_status);
    setBranch(entity.tree_branch || 'Malicious Infrastructure');
    setNotes(entity.notes || '');
    setAuditedValue(null);
    setShowRelForm(false);
  }, [entity.id, entity.confidence_level, entity.verification_status, entity.tree_branch, entity.notes]);

  const supportingEvidence = evidence.filter((ev) => (entity.evidence_ids || []).includes(ev.id));
  const connectedRels = relationships.filter(
    (r) => r.source_entity_id === entity.id || r.target_entity_id === entity.id
  );
  const entityEnrichments = enrichmentRecords.filter(
    (er) =>
      er.entity_id === entity.id ||
      er.query_value.toLowerCase() === (entity.normalized_value || entity.value || '').toLowerCase()
  );

  const canEnrich = ['domain', 'subdomain', 'url', 'ip_address', 'crypto_wallet'].includes(entity.entity_type);

  async function handleSaveEntity() {
    setSaving(true);
    try {
      await apiFetch(`/api/entities/${entity.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          confidence_level: confidence,
          verification_status: verification,
          tree_branch: branch,
          notes,
        }),
      });
      onNotify(`Updated intelligence profile for ${entity.label}.`);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setSaving(false);
    }
  }

  async function handleAuditedReveal() {
    setRevealing(true);
    try {
      const res = await apiFetch<{ value: string; normalized_value: string; revealedAt: string }>(
        `/api/investigations/${investigationId}/reveal-field`,
        {
          method: 'POST',
          body: JSON.stringify({ entity_id: entity.id, reason: 'Entity Intelligence Inspector review' }),
        }
      );
      setAuditedValue({ value: res.value, normalized: res.normalized_value, revealedAt: res.revealedAt });
      onNotify('Sensitive indicator revealed under RBAC authorisation and recorded in SHA-256 audit log.');
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setRevealing(false);
    }
  }

  async function handleRunQuickEnrich() {
    setEnriching(true);
    try {
      const provider =
        entity.entity_type === 'crypto_wallet'
          ? 'blockchain'
          : entity.entity_type === 'ip_address'
          ? 'asn'
          : 'dns';
      const res = await apiFetch<{ record: EnrichmentRecord }>(`/api/investigations/${investigationId}/enrich`, {
        method: 'POST',
        body: JSON.stringify({ entity_id: entity.id, provider }),
      });
      onNotify(`Passive ${provider.toUpperCase()} enrichment completed (${res.record.status}): ${res.record.summary}`);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setEnriching(false);
    }
  }

  async function handleAddWatchlist() {
    setWatchlisting(true);
    try {
      await apiFetch(`/api/investigations/${investigationId}/watchlist`, {
        method: 'POST',
        body: JSON.stringify({
          entity_id: entity.id,
          notes: `Watchlisted from Entity Intelligence Inspector (${entity.label}).`,
        }),
      });
      onNotify(`Added ${entity.label} to active investigation watchlist.`);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setWatchlisting(false);
    }
  }

  async function handleCreateRelationship(e: React.FormEvent) {
    e.preventDefault();
    if (!relTargetId) return;
    try {
      await apiFetch(`/api/investigations/${investigationId}/relationships`, {
        method: 'POST',
        body: JSON.stringify({
          source_entity_id: entity.id,
          target_entity_id: relTargetId,
          relationship_type: relType,
          verification_status: relStatus,
          confidence_level: 'HIGH',
          explanation: relExplanation || 'Linked from Entity Intelligence Inspector.',
        }),
      });
      setShowRelForm(false);
      setRelTargetId('');
      setRelExplanation('');
      onNotify('Relationship added to investigation graph and tree.');
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  const displayObserved = auditedValue ? auditedValue.value : entity.value;
  const displayNormalised = auditedValue ? auditedValue.normalized : entity.normalized_value || entity.value;

  return (
    <div className="space-y-3.5 text-xs">
      {/* Header */}
      <div className="flex items-start gap-2.5 pb-2.5 border-b border-slate-200">
        <div
          className="w-8 h-8 rounded-md flex items-center justify-center shrink-0 border border-slate-200"
          style={{ backgroundColor: meta.bgTint, color: meta.color }}
        >
          <EntityIcon type={entity.entity_type} className="w-4 h-4" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="font-semibold text-slate-900 leading-snug break-words">{entity.label}</div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            {meta.label} · {meta.category}
            {entity.is_watchlisted && <span className="text-amber-700 font-semibold"> · Watchlisted</span>}
          </div>
        </div>
        {onToggleBookmark && (
          <button
            type="button"
            onClick={() => onToggleBookmark(entity)}
            title={isBookmarked ? 'Remove from workspace bookmarks' : 'Star node to workspace bookmarks'}
            className={`p-1.5 rounded-md border transition-colors shrink-0 cursor-pointer ${
              isBookmarked
                ? 'bg-amber-50 border-amber-300 text-amber-500 hover:bg-amber-100'
                : 'bg-white border-slate-200 text-slate-400 hover:text-amber-500 hover:border-amber-300'
            }`}
          >
            <Star className={`w-4 h-4 ${isBookmarked ? 'fill-amber-400' : ''}`} />
          </button>
        )}
      </div>

      {/* 1 & 2. Observed & Normalised Values + Server-Audited Reveal */}
      <div className="p-2.5 rounded-md bg-slate-50 border border-slate-200 space-y-2">
        <div>
          <div className="text-[10px] font-semibold text-slate-500 uppercase tracking-wider">Original Observed Value</div>
          <div className="font-mono text-[11px] text-slate-900 break-all mt-0.5">
            <SensitiveValue value={displayObserved} itemKey={`insp-obs-${entity.id}`} entityType={entity.entity_type} />
          </div>
        </div>
        <div>
          <div className="text-[10px] font-semibold text-slate-500 uppercase tracking-wider">Normalised Value</div>
          <div className="font-mono text-[11px] text-slate-700 break-all mt-0.5">
            <SensitiveValue value={displayNormalised} itemKey={`insp-norm-${entity.id}`} entityType={entity.entity_type} />
          </div>
        </div>
        {entity.is_masked && !auditedValue && (
          <button
            type="button"
            disabled={!activeUser?.can_view_sensitive || revealing}
            onClick={handleAuditedReveal}
            className={`w-full inline-flex items-center justify-center gap-1.5 py-1.5 px-2 rounded border text-[11px] font-medium ${
              activeUser?.can_view_sensitive
                ? 'border-amber-300 bg-amber-50 text-amber-950 hover:bg-amber-100 cursor-pointer'
                : 'border-slate-200 bg-slate-100 text-slate-400 cursor-not-allowed'
            }`}
          >
            {activeUser?.can_view_sensitive ? <Eye className="w-3.5 h-3.5" /> : <Lock className="w-3.5 h-3.5" />}
            {activeUser?.can_view_sensitive
              ? revealing
                ? 'Auditing Reveal...'
                : 'Reveal Sensitive Value (Server Audited)'
              : 'Restricted by Role Clearance'}
          </button>
        )}
        {auditedValue && (
          <div className="text-[10px] font-mono text-amber-800">
            Audited reveal at {auditedValue.revealedAt.slice(11, 19)} UTC · auto re-masks on switch
          </div>
        )}
      </div>

      {/* 3, 4, 5, 6. Classification, First/Last Observed, Source */}
      <div className="grid grid-cols-2 gap-2 text-[11px] bg-white border border-slate-200 rounded-md p-2.5">
        <div>
          <span className="text-slate-400 block text-[10px]">Classification</span>
          <span className="font-medium text-slate-800">{meta.label}</span>
        </div>
        <div>
          <span className="text-slate-400 block text-[10px]">Source</span>
          <span className="font-medium text-slate-800 break-words">{entity.source || 'Investigator entry'}</span>
        </div>
        <div>
          <span className="text-slate-400 block text-[10px]">First Observed</span>
          <span className="font-mono text-slate-700">{(entity.first_observed_at || entity.created_at).slice(0, 16).replace('T', ' ')}</span>
        </div>
        <div>
          <span className="text-slate-400 block text-[10px]">Last Observed</span>
          <span className="font-mono text-slate-700">{(entity.last_observed_at || entity.created_at).slice(0, 16).replace('T', ' ')}</span>
        </div>
      </div>

      {/* 7. Context-Sensitive Actions (All 7 Required Actions) */}
      <div className="space-y-1.5">
        <div className="text-[10px] font-semibold text-slate-500 uppercase tracking-wider">Context Actions</div>
        <div className="grid grid-cols-2 gap-1.5">
          <button
            type="button"
            onClick={() => onOpenEvidenceModal(entity)}
            className="inline-flex items-center gap-1 px-2 py-1.5 rounded border border-slate-200 bg-white hover:bg-slate-50 text-[11px] text-slate-800 cursor-pointer"
          >
            <FileUp className="w-3 h-3 text-cyan-700 shrink-0" />
            <span className="truncate">Add Evidence</span>
          </button>
          <button
            type="button"
            onClick={() => setShowRelForm((v) => !v)}
            className="inline-flex items-center gap-1 px-2 py-1.5 rounded border border-slate-200 bg-white hover:bg-slate-50 text-[11px] text-slate-800 cursor-pointer"
          >
            <GitBranch className="w-3 h-3 text-cyan-700 shrink-0" />
            <span className="truncate">Link Entity</span>
          </button>
          <button
            type="button"
            onClick={() => onOpenFindingModal(entity)}
            className="inline-flex items-center gap-1 px-2 py-1.5 rounded border border-slate-200 bg-white hover:bg-slate-50 text-[11px] text-slate-800 cursor-pointer"
          >
            <FileCheck className="w-3 h-3 text-cyan-700 shrink-0" />
            <span className="truncate">Add Finding</span>
          </button>
          <button
            type="button"
            disabled={!canEnrich || enriching}
            onClick={handleRunQuickEnrich}
            title={canEnrich ? 'Run passive DNS / ASN / Blockchain enrichment' : 'Available for domains, URLs, IPs, and wallets'}
            className="inline-flex items-center gap-1 px-2 py-1.5 rounded border border-slate-200 bg-white hover:bg-slate-50 text-[11px] text-slate-800 disabled:opacity-40 cursor-pointer"
          >
            <Globe className="w-3 h-3 text-cyan-700 shrink-0" />
            <span className="truncate">{enriching ? 'Enriching...' : 'Passive Enrich'}</span>
          </button>
          <button
            type="button"
            onClick={() => onLaunchTakedown(entity)}
            className="inline-flex items-center gap-1 px-2 py-1.5 rounded border border-red-200 bg-red-50/70 hover:bg-red-100 text-[11px] text-red-900 cursor-pointer"
          >
            <Flag className="w-3 h-3 text-red-700 shrink-0" />
            <span className="truncate">Abuse Report</span>
          </button>
          <button
            type="button"
            disabled={watchlisting || Boolean(entity.is_watchlisted)}
            onClick={handleAddWatchlist}
            className="inline-flex items-center gap-1 px-2 py-1.5 rounded border border-amber-200 bg-amber-50/70 hover:bg-amber-100 text-[11px] text-amber-950 disabled:opacity-60 cursor-pointer"
          >
            <Bookmark className="w-3 h-3 text-amber-700 shrink-0" />
            <span className="truncate">{entity.is_watchlisted ? 'Watchlisted' : 'Add Watchlist'}</span>
          </button>
        </div>
      </div>

      {/* Inline Create Relationship Form */}
      {showRelForm && (
        <form onSubmit={handleCreateRelationship} className="p-2.5 rounded-md border border-cyan-200 bg-cyan-50/40 space-y-2">
          <div className="font-semibold text-[11px] text-slate-900">Create Evidence-Based Relationship</div>
          <select
            required
            value={relTargetId}
            onChange={(e) => setRelTargetId(e.target.value)}
            className="w-full px-2 py-1 text-[11px] border border-slate-300 rounded bg-white"
          >
            <option value="">Select target entity...</option>
            {allEntities
              .filter((e) => e.id !== entity.id)
              .map((e) => (
                <option key={e.id} value={e.id}>
                  {e.label} ({e.entity_type})
                </option>
              ))}
          </select>
          <div className="grid grid-cols-2 gap-1.5">
            <select
              value={relType}
              onChange={(e) => setRelType(e.target.value as RelationshipTypeCode)}
              className="px-2 py-1 text-[11px] border border-slate-300 rounded bg-white"
            >
              {Object.entries(RELATIONSHIP_TYPE_LABELS).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </select>
            <select
              value={relStatus}
              onChange={(e) => setRelStatus(e.target.value as VerificationStatus)}
              className="px-2 py-1 text-[11px] border border-slate-300 rounded bg-white"
            >
              <option value="CONFIRMED">Confirmed</option>
              <option value="VERIFIED">Verified</option>
              <option value="SUSPECTED">Suspected</option>
              <option value="UNVERIFIED">Unverified</option>
            </select>
          </div>
          <input
            value={relExplanation}
            onChange={(e) => setRelExplanation(e.target.value)}
            placeholder="Analytical justification..."
            className="w-full px-2 py-1 text-[11px] border border-slate-300 rounded bg-white"
          />
          <div className="flex justify-end gap-1.5">
            <button type="button" onClick={() => setShowRelForm(false)} className="px-2 py-1 text-[11px] border border-slate-300 rounded bg-white cursor-pointer">
              Cancel
            </button>
            <button type="submit" className="px-2.5 py-1 text-[11px] font-medium bg-[#0B192C] text-white rounded cursor-pointer">
              Create Link
            </button>
          </div>
        </form>
      )}

      {/* 8, 9, 12. Confidence, Verification Status, Branch & Investigator Notes */}
      <div className="space-y-2 border-t border-slate-200 pt-2.5">
        <div className="grid grid-cols-2 gap-2">
          <div>
            <label className="block text-[10px] font-semibold text-slate-500 uppercase mb-0.5">Confidence</label>
            <select
              value={confidence}
              onChange={(e) => setConfidence(e.target.value as ConfidenceLevel)}
              className="w-full px-2 py-1 text-[11px] border border-slate-300 rounded bg-white"
            >
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>
          </div>
          <div>
            <label className="block text-[10px] font-semibold text-slate-500 uppercase mb-0.5">Verification</label>
            <select
              value={verification}
              onChange={(e) => setVerification(e.target.value as VerificationStatus)}
              className="w-full px-2 py-1 text-[11px] border border-slate-300 rounded bg-white"
            >
              <option value="CONFIRMED">Confirmed</option>
              <option value="VERIFIED">Verified</option>
              <option value="SUSPECTED">Suspected</option>
              <option value="UNVERIFIED">Unverified</option>
              <option value="DISPUTED">Disputed</option>
            </select>
          </div>
        </div>

        <div>
          <label className="block text-[10px] font-semibold text-slate-500 uppercase mb-0.5">Investigation Tree Branch</label>
          <input
            value={branch}
            onChange={(e) => setBranch(e.target.value)}
            className="w-full px-2 py-1 text-[11px] border border-slate-300 rounded bg-white"
          />
        </div>

        <div>
          <label className="block text-[10px] font-semibold text-slate-500 uppercase mb-0.5">Investigator Notes</label>
          <textarea
            rows={3}
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            className="w-full px-2 py-1.5 text-[11px] border border-slate-300 rounded bg-white"
          />
        </div>

        <button
          type="button"
          disabled={saving}
          onClick={handleSaveEntity}
          className="w-full inline-flex items-center justify-center gap-1.5 py-1.5 px-3 bg-[#0B192C] hover:bg-[#152D4A] text-white rounded text-[11px] font-medium cursor-pointer disabled:opacity-50"
        >
          <Save className="w-3.5 h-3.5" />
          {saving ? 'Saving...' : 'Save Entity Intelligence'}
        </button>
      </div>

      {/* 7. Supporting Evidence */}
      <div className="border-t border-slate-200 pt-2.5 space-y-1">
        <div className="text-[10px] font-semibold text-slate-500 uppercase tracking-wider">
          Supporting Evidence ({supportingEvidence.length})
        </div>
        {supportingEvidence.length === 0 ? (
          <p className="text-[11px] text-slate-400">No evidence linked yet.</p>
        ) : (
          <div className="space-y-1">
            {supportingEvidence.map((ev) => (
              <div key={ev.id} className="p-1.5 rounded bg-slate-50 border border-slate-200 text-[11px]">
                <div className="font-mono text-cyan-800">{ev.evidence_ref}</div>
                <div className="text-slate-700 truncate">{ev.title}</div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* 11. Connected Entities */}
      <div className="border-t border-slate-200 pt-2.5 space-y-1">
        <div className="text-[10px] font-semibold text-slate-500 uppercase tracking-wider">
          Connected Entities ({connectedRels.length})
        </div>
        {connectedRels.length === 0 ? (
          <p className="text-[11px] text-slate-400">No graph links recorded yet.</p>
        ) : (
          <div className="space-y-1 max-h-36 overflow-y-auto">
            {connectedRels.map((r) => {
              const isSource = r.source_entity_id === entity.id;
              const peerId = isSource ? r.target_entity_id : r.source_entity_id;
              const peer = allEntities.find((e) => e.id === peerId);
              if (!peer) return null;
              return (
                <button
                  key={r.id}
                  type="button"
                  onClick={() => onSelectEntity(peer)}
                  className="w-full text-left p-1.5 rounded border border-slate-200 hover:border-cyan-400 bg-white text-[11px] cursor-pointer"
                >
                  <div className="font-mono text-[10px] text-slate-500">
                    {isSource ? '→' : '←'} {RELATIONSHIP_TYPE_LABELS[r.relationship_type] || r.relationship_type} ({r.verification_status})
                  </div>
                  <div className="font-medium text-slate-900 truncate">{peer.label}</div>
                </button>
              );
            })}
          </div>
        )}
      </div>

      {/* 10. Associated / Related Investigations */}
      <div className="border-t border-slate-200 pt-2.5 space-y-1">
        <div className="text-[10px] font-semibold text-slate-500 uppercase tracking-wider">
          Associated Investigations ({entity.related_cases?.length || 0})
        </div>
        {!entity.related_cases || entity.related_cases.length === 0 ? (
          <p className="text-[11px] text-slate-400">Indicator not currently matched in other authorised cases.</p>
        ) : (
          <div className="space-y-1">
            {entity.related_cases.map((rc) => (
              <button
                key={rc.id}
                type="button"
                onClick={() => onOpenRelatedCase(rc.case_ref)}
                className="w-full text-left p-1.5 rounded bg-amber-50/70 border border-amber-200 hover:bg-amber-100 text-[11px] flex items-center gap-1.5 cursor-pointer"
              >
                <Link2 className="w-3 h-3 text-amber-700 shrink-0" />
                <span className="font-mono font-semibold text-amber-950">{rc.case_ref}</span>
                <span className="text-slate-700 truncate">{rc.title}</span>
              </button>
            ))}
          </div>
        )}
      </div>

      {/* 13. Enrichment History */}
      <div className="border-t border-slate-200 pt-2.5 space-y-1">
        <div className="text-[10px] font-semibold text-slate-500 uppercase tracking-wider">
          Passive Enrichment History ({entityEnrichments.length})
        </div>
        {entityEnrichments.length === 0 ? (
          <p className="text-[11px] text-slate-400">No passive enrichment records yet.</p>
        ) : (
          <div className="space-y-1">
            {entityEnrichments.slice(0, 4).map((er) => (
              <div key={er.id} className="p-1.5 rounded bg-slate-50 border border-slate-200 text-[11px]">
                <div className="flex items-center justify-between font-mono text-[10px] text-slate-500">
                  <span className="uppercase font-semibold text-cyan-800">{er.provider}</span>
                  <span>{er.status}</span>
                </div>
                <div className="text-slate-700 line-clamp-2 mt-0.5">{er.summary}</div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* 14. Available Reporting Actions */}
      <div className="border-t border-slate-200 pt-2.5 text-[11px] text-slate-600 flex items-center justify-between">
        <span className="inline-flex items-center gap-1">
          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-700" />
          Ready for Report &amp; Takedown
        </span>
        <button
          type="button"
          onClick={() => onLaunchTakedown(entity)}
          className="text-cyan-800 font-semibold hover:underline cursor-pointer inline-flex items-center gap-1"
        >
          <Sparkles className="w-3 h-3" />
          Takedown
        </button>
      </div>
    </div>
  );
}

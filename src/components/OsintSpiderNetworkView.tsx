import React, { useEffect, useState, useRef } from 'react';
import { Network, Users, Building2, Shield, Search, Plus, Link2, GitBranch, Terminal, FolderOpen, ChevronRight, Check } from 'lucide-react';
import { apiFetch } from '../lib/api';
import { Investigation, InvestigationEntity, EntityRelationship, EntityTypeCode, ConfidenceLevel, VerificationStatus } from '../types/investigation';
import { EntityIcon } from './EntityIcon';

interface Props {
  investigations: Investigation[];
  activeInvestigationId: string | null;
  onSelectInvestigation: (id: string) => void;
  onGlobalRefresh: () => void;
}

export function OsintSpiderNetworkView({
  investigations,
  activeInvestigationId,
  onSelectInvestigation,
  onGlobalRefresh,
}: Props) {
  const [selectedInvId, setSelectedInvId] = useState<string>(activeInvestigationId || investigations[0]?.id || '');
  const [entities, setEntities] = useState<InvestigationEntity[]>([]);
  const [relationships, setRelationships] = useState<EntityRelationship[]>([]);
  const [loading, setLoading] = useState(false);
  const [searchFilter, setSearchFilter] = useState('');
  const [selectedEntityId, setSelectedEntityId] = useState<string | null>(null);

  // Link Modal state
  const [showLinkModal, setShowLinkModal] = useState(false);
  const [sourceId, setSourceId] = useState('');
  const [targetId, setTargetId] = useState('');
  const [relType, setRelType] = useState('ASSOCIATED_WITH');
  const [relExplanation, setRelExplanation] = useState('');

  // Create entity form state
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [newLabel, setNewLabel] = useState('');
  const [newValue, setNewValue] = useState('');
  const [newType, setNewType] = useState<EntityTypeCode>('organisation');
  const [newBranch, setNewBranch] = useState('Syndicate Dossier');

  useEffect(() => {
    if (activeInvestigationId && activeInvestigationId !== selectedInvId) {
      setSelectedInvId(activeInvestigationId);
    } else if (!selectedInvId && investigations.length > 0) {
      setSelectedInvId(investigations[0].id);
    }
  }, [activeInvestigationId, investigations]);

  useEffect(() => {
    if (!selectedInvId) return;
    setLoading(true);
    apiFetch<{ entities: InvestigationEntity[]; relationships: EntityRelationship[] }>(
      `/api/investigations/${selectedInvId}`
    )
      .then((res) => {
        setEntities(res.entities || []);
        setRelationships(res.relationships || []);
      })
      .catch(() => {
        setEntities([]);
        setRelationships([]);
      })
      .finally(() => setLoading(false));
  }, [selectedInvId]);

  const selectedInv = investigations.find((i) => i.id === selectedInvId) || investigations[0];

  async function handleCreateEntity(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedInvId || !newValue.trim()) return;
    try {
      await apiFetch(`/api/investigations/${selectedInvId}/entities`, {
        method: 'POST',
        body: JSON.stringify({
          entity_type: newType,
          label: newLabel.trim() || newValue.trim(),
          value: newValue.trim(),
          tree_branch: newBranch,
          confidence_level: 'HIGH',
          verification_status: 'VERIFIED',
          notes: 'Added via OSINT Analyst Spider Dossier Workspace.',
        }),
      });
      setShowCreateModal(false);
      setNewLabel('');
      setNewValue('');
      onGlobalRefresh();
      // reload entities
      const res = await apiFetch<{ entities: InvestigationEntity[]; relationships: EntityRelationship[] }>(
        `/api/investigations/${selectedInvId}`
      );
      setEntities(res.entities || []);
      setRelationships(res.relationships || []);
    } catch (err: any) {
      alert(err.message || 'Failed to add entity.');
    }
  }

  async function handleCreateRelationship(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedInvId || !sourceId || !targetId || sourceId === targetId) {
      alert('Select distinct source and target entities.');
      return;
    }
    try {
      await apiFetch(`/api/investigations/${selectedInvId}/relationships`, {
        method: 'POST',
        body: JSON.stringify({
          source_entity_id: sourceId,
          target_entity_id: targetId,
          relationship_type: relType,
          confidence_level: 'HIGH',
          verification_status: 'VERIFIED',
          explanation: relExplanation.trim() || 'Spider web connection established by OSINT analyst.',
        }),
      });
      setShowLinkModal(false);
      setSourceId('');
      setTargetId('');
      setRelExplanation('');
      onGlobalRefresh();
      const res = await apiFetch<{ entities: InvestigationEntity[]; relationships: EntityRelationship[] }>(
        `/api/investigations/${selectedInvId}`
      );
      setEntities(res.entities || []);
      setRelationships(res.relationships || []);
    } catch (err: any) {
      alert(err.message || 'Failed to create entity link.');
    }
  }

  const filteredEntities = entities.filter(
    (e) =>
      !searchFilter.trim() ||
      e.label.toLowerCase().includes(searchFilter.toLowerCase()) ||
      e.value.toLowerCase().includes(searchFilter.toLowerCase()) ||
      e.entity_type.toLowerCase().includes(searchFilter.toLowerCase())
  );

  const selectedEntity = entities.find((e) => e.id === selectedEntityId);

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-6 text-xs">
      {/* Top Banner */}
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-4">
        <div>
          <h1 className="text-lg font-semibold text-slate-900 tracking-tight flex items-center gap-2">
            <Network className="w-5 h-5 text-cyan-700" />
            OSINT Analyst Spider Network &amp; Dossier Workspace
          </h1>
          <p className="text-xs text-slate-500 mt-1">
            Investigate past and current investigations as cards, connect individuals to businesses and organised crime syndicates, and string together spider web relationships across people, IP addresses, domains, and bank accounts.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setShowCreateModal(true)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-[#0B192C] hover:bg-[#13294B] rounded-md cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5 text-cyan-400" />
            Add Entity to Dossier
          </button>
          <button
            type="button"
            onClick={() => setShowLinkModal(true)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md cursor-pointer"
          >
            <Link2 className="w-3.5 h-3.5 text-cyan-700" />
            Connect Strings (Link Entities)
          </button>
        </div>
      </div>

      {/* Investigations Sub-Menu Cards */}
      <div className="space-y-3">
        <h2 className="text-xs font-semibold text-slate-700 uppercase tracking-wider">
          Investigations Sub-Menu ({investigations.length} Cases)
        </h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {investigations.map((inv) => {
            const active = inv.id === selectedInvId;
            return (
              <button
                key={inv.id}
                type="button"
                onClick={() => {
                  setSelectedInvId(inv.id);
                  onSelectInvestigation(inv.id);
                }}
                className={`text-left p-3.5 rounded-lg border transition-all cursor-pointer space-y-2 ${
                  active
                    ? 'border-cyan-600 bg-cyan-50/50 shadow-xs ring-1 ring-cyan-600'
                    : 'border-slate-200 bg-white hover:border-slate-300'
                }`}
              >
                <div className="flex items-center justify-between text-[11px]">
                  <span className="font-mono font-semibold text-cyan-800">{inv.case_ref}</span>
                  <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono uppercase ${
                    inv.status === 'CLOSED' ? 'bg-slate-100 text-slate-600' : 'bg-emerald-50 text-emerald-800 border border-emerald-200'
                  }`}>
                    {inv.status}
                  </span>
                </div>
                <div className="font-semibold text-slate-900 truncate">{inv.title}</div>
                <div className="text-[11px] text-slate-500 flex items-center justify-between font-mono pt-1 border-t border-slate-100">
                  <span>{inv.classification}</span>
                  <span className="text-cyan-700 font-semibold">Select Dossier →</span>
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Spider Network & Entity Graph Canvas */}
      {selectedInv && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Left: Entity & Spider Connections List */}
          <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-3 lg:col-span-1">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900">
                {selectedInv.case_ref} Entities ({filteredEntities.length})
              </h3>
              <div className="relative w-40">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2 top-1/2 -translate-y-1/2" />
                <input
                  value={searchFilter}
                  onChange={(e) => setSearchFilter(e.target.value)}
                  placeholder="Filter entities..."
                  className="w-full pl-7 pr-2 py-1 text-xs border border-slate-300 rounded bg-white"
                />
              </div>
            </div>

            <div className="divide-y divide-slate-100 border border-slate-200 rounded-md max-h-[480px] overflow-y-auto">
              {filteredEntities.map((ent) => {
                const isSelected = ent.id === selectedEntityId;
                const linkCount = relationships.filter(
                  (r) => r.source_entity_id === ent.id || r.target_entity_id === ent.id
                ).length;
                return (
                  <button
                    key={ent.id}
                    type="button"
                    onClick={() => setSelectedEntityId(ent.id)}
                    className={`w-full text-left p-2.5 flex items-center justify-between gap-2 transition-colors cursor-pointer ${
                      isSelected ? 'bg-cyan-50 border-l-4 border-cyan-600' : 'hover:bg-slate-50'
                    }`}
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <EntityIcon type={ent.entity_type} className="w-4 h-4 text-cyan-700 shrink-0" />
                      <div className="min-w-0">
                        <div className="font-semibold text-slate-900 truncate">{ent.label}</div>
                        <div className="font-mono text-[10px] text-slate-500 truncate">{ent.value}</div>
                      </div>
                    </div>
                    <span className="px-1.5 py-0.5 bg-slate-100 text-slate-700 rounded text-[10px] font-mono shrink-0">
                      {linkCount} link{linkCount === 1 ? '' : 's'}
                    </span>
                  </button>
                );
              })}
              {filteredEntities.length === 0 && (
                <div className="p-6 text-center text-slate-400">No entities found.</div>
              )}
            </div>
          </div>

          {/* Right: Spider Web Graph Visualisation & Dossier Inspector */}
          <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4 lg:col-span-2 flex flex-col">
            <div className="flex items-center justify-between border-b border-slate-100 pb-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
                  <GitBranch className="w-4 h-4 text-cyan-700" />
                  Spider Web Connections &amp; Dossier Relationships
                </h3>
                <p className="text-xs text-slate-500">
                  Connecting individuals to businesses, shell companies, IPs, communication channels, and organised crime syndicates.
                </p>
              </div>
              <span className="font-mono text-xs text-slate-500">
                {relationships.length} active string connection{relationships.length === 1 ? '' : 's'}
              </span>
            </div>

            {/* Spider Visual Representation */}
            <div className="bg-slate-900 text-slate-100 rounded-lg p-6 min-h-[300px] flex flex-col items-center justify-center relative overflow-hidden">
              <div className="absolute inset-0 opacity-10 bg-[radial-gradient(#38bdf8_1px,transparent_1px)] [background-size:16px_16px]" />
              
              <div className="relative z-10 w-full max-w-lg space-y-4">
                <div className="text-center font-mono text-xs text-cyan-400 mb-2">
                  🔗 Spider Web Network Map for {selectedInv.case_ref}
                </div>
                
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  {entities.slice(0, 6).map((e, idx) => (
                    <div key={e.id} className="bg-slate-800 border border-slate-700 rounded-lg p-3 text-center space-y-1 shadow-md">
                      <div className="font-mono text-[10px] text-cyan-400 uppercase">{e.entity_type}</div>
                      <div className="font-semibold text-white truncate">{e.label}</div>
                      <div className="font-mono text-[10px] text-slate-400 truncate">{e.value}</div>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* Selected Entity Dossier Inspector */}
            {selectedEntity ? (
              <div className="p-4 bg-slate-50 border border-slate-200 rounded-lg space-y-3">
                <div className="flex items-center justify-between border-b border-slate-200 pb-2">
                  <div className="font-semibold text-slate-900 text-sm flex items-center gap-2">
                    <EntityIcon type={selectedEntity.entity_type} className="w-4 h-4 text-cyan-700" />
                    {selectedEntity.label}
                  </div>
                  <button
                    type="button"
                    onClick={() => setSelectedEntityId(null)}
                    className="text-slate-400 hover:text-slate-700 cursor-pointer text-xs"
                  >
                    Close
                  </button>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                  <div>
                    <span className="text-slate-500 font-semibold">Value / Identifier:</span>
                    <div className="font-mono text-slate-900">{selectedEntity.value}</div>
                  </div>
                  <div>
                    <span className="text-slate-500 font-semibold">Classification:</span>
                    <div className="font-mono text-slate-900 uppercase">{selectedEntity.entity_type}</div>
                  </div>
                  <div>
                    <span className="text-slate-500 font-semibold">Confidence &amp; Verification:</span>
                    <div className="font-mono text-slate-900">{selectedEntity.confidence_level} · {selectedEntity.verification_status}</div>
                  </div>
                  <div>
                    <span className="text-slate-500 font-semibold">Branch / Dossier:</span>
                    <div className="font-mono text-slate-900">{selectedEntity.tree_branch || 'General'}</div>
                  </div>
                </div>

                <div className="pt-2 border-t border-slate-200">
                  <div className="font-semibold text-slate-700 text-xs mb-1.5">Connected Relationships &amp; Strings</div>
                  <div className="space-y-1">
                    {relationships
                      .filter((r) => r.source_entity_id === selectedEntity.id || r.target_entity_id === selectedEntity.id)
                      .map((rel) => {
                        const otherId = rel.source_entity_id === selectedEntity.id ? rel.target_entity_id : rel.source_entity_id;
                        const otherEnt = entities.find((e) => e.id === otherId);
                        return (
                          <div key={rel.id} className="p-2 bg-white border border-slate-200 rounded flex items-center justify-between text-xs">
                            <span className="font-mono text-cyan-800 font-semibold">[{rel.relationship_type}]</span>
                            <span className="text-slate-900 font-medium">→ {otherEnt?.label || otherId}</span>
                            <span className="font-mono text-[10px] text-slate-500">{rel.verification_status}</span>
                          </div>
                        );
                      })}
                    {relationships.filter((r) => r.source_entity_id === selectedEntity.id || r.target_entity_id === selectedEntity.id).length === 0 && (
                      <div className="text-slate-400 text-xs italic">No active connections for this entity yet. Use "Connect Strings" above.</div>
                    )}
                  </div>
                </div>
              </div>
            ) : (
              <div className="p-4 bg-slate-50 border border-slate-200 rounded-lg text-center text-xs text-slate-500">
                Click any entity on the left to inspect its dossier and connected spider web strings.
              </div>
            )}
          </div>
        </div>
      )}

      {/* Modal: Add Entity */}
      {showCreateModal && (
        <div className="fixed inset-0 bg-slate-950/60 z-50 flex items-center justify-center p-4">
          <form onSubmit={handleCreateEntity} className="bg-white rounded-lg shadow-xl max-w-md w-full p-6 space-y-4 text-xs">
            <h2 className="text-sm font-semibold text-slate-900">Add Entity to Investigation Dossier</h2>
            <div className="space-y-3">
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Entity Type</label>
                <select
                  value={newType}
                  onChange={(e) => setNewType(e.target.value as EntityTypeCode)}
                  className="w-full px-3 py-2 border border-slate-300 rounded bg-white text-xs"
                >
                  <option value="organisation">Business / Corporation / Company</option>
                  <option value="threat_actor">Individual / Threat Actor / Director</option>
                  <option value="scam_campaign">Organised Crime Syndicate</option>
                  <option value="domain">Domain / Web Portal</option>
                  <option value="ip_address">IP Address</option>
                  <option value="bank_account">Bank Account / Mule Account</option>
                  <option value="crypto_wallet">Crypto Wallet Address</option>
                  <option value="telephone_number">Telephone / Mobile</option>
                  <option value="email_address">Email Address</option>
                </select>
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Entity Name / Label *</label>
                <input
                  required
                  value={newLabel}
                  onChange={(e) => setNewLabel(e.target.value)}
                  placeholder="e.g. Apex Trading (Pty) Ltd or John Doe..."
                  className="w-full px-3 py-2 border border-slate-300 rounded"
                />
              </div>
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Identifier Value / Account / IP *</label>
                <input
                  required
                  value={newValue}
                  onChange={(e) => setNewValue(e.target.value)}
                  placeholder="e.g. 2024/123456/07 or 196.25.18.201..."
                  className="w-full px-3 py-2 border border-slate-300 rounded font-mono"
                />
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2 border-t border-slate-100">
              <button type="button" onClick={() => setShowCreateModal(false)} className="px-3 py-1.5 border border-slate-300 rounded cursor-pointer">
                Cancel
              </button>
              <button type="submit" className="px-4 py-1.5 bg-[#0B192C] text-white rounded cursor-pointer font-medium">
                Add Entity
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Modal: Connect Strings (Link Entities) */}
      {showLinkModal && (
        <div className="fixed inset-0 bg-slate-950/60 z-50 flex items-center justify-center p-4">
          <form onSubmit={handleCreateRelationship} className="bg-white rounded-lg shadow-xl max-w-md w-full p-6 space-y-4 text-xs">
            <h2 className="text-sm font-semibold text-slate-900">Connect Strings (Link Entities)</h2>
            <p className="text-[11px] text-slate-500">
              Link an individual to a business, director to a corporation, wallet to a syndicate, or IP to a domain.
            </p>
            <div className="space-y-3">
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Source Entity (e.g. Individual / Director)</label>
                <select
                  value={sourceId}
                  onChange={(e) => setSourceId(e.target.value)}
                  className="w-full px-3 py-2 border border-slate-300 rounded bg-white text-xs font-mono"
                >
                  <option value="">Select source entity...</option>
                  {entities.map((e) => (
                    <option key={e.id} value={e.id}>
                      {e.label} ({e.entity_type})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block font-semibold text-slate-700 mb-1">Relationship Type</label>
                <select
                  value={relType}
                  onChange={(e) => setRelType(e.target.value)}
                  className="w-full px-3 py-2 border border-slate-300 rounded bg-white text-xs font-mono"
                >
                  <option value="DIRECTOR_OF">DIRECTOR_OF (Individual → Business)</option>
                  <option value="OWNER_OF">OWNER_OF (Individual/Business → Asset)</option>
                  <option value="MEMBER_OF">MEMBER_OF (Individual → Syndicate)</option>
                  <option value="EMPLOYED_BY">EMPLOYED_BY</option>
                  <option value="CONTROLS_INFRASTRUCTURE">CONTROLS_INFRASTRUCTURE (Entity → IP/Domain)</option>
                  <option value="ASSOCIATED_WITH">ASSOCIATED_WITH</option>
                  <option value="TRANSFERRED_FUNDS_TO">TRANSFERRED_FUNDS_TO (Account → Wallet)</option>
                </select>
              </div>

              <div>
                <label className="block font-semibold text-slate-700 mb-1">Target Entity (e.g. Business / Syndicate / IP)</label>
                <select
                  value={targetId}
                  onChange={(e) => setTargetId(e.target.value)}
                  className="w-full px-3 py-2 border border-slate-300 rounded bg-white text-xs font-mono"
                >
                  <option value="">Select target entity...</option>
                  {entities.map((e) => (
                    <option key={e.id} value={e.id}>
                      {e.label} ({e.entity_type})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block font-semibold text-slate-700 mb-1">Explanation / Evidence Reference</label>
                <input
                  value={relExplanation}
                  onChange={(e) => setRelExplanation(e.target.value)}
                  placeholder="e.g. CIPC director records confirm individual is active director..."
                  className="w-full px-3 py-2 border border-slate-300 rounded"
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-100">
              <button type="button" onClick={() => setShowLinkModal(false)} className="px-3 py-1.5 border border-slate-300 rounded cursor-pointer">
                Cancel
              </button>
              <button type="submit" className="px-4 py-1.5 bg-[#0B192C] text-white rounded cursor-pointer font-medium">
                Connect String
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}

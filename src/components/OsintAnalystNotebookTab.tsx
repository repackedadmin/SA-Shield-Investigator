import React, { useState } from 'react';
import { BookOpen, Plus, Shield, Trash2, Edit3, Check, X, Terminal, Globe, Tag, Users, Building2, Wallet } from 'lucide-react';
import { apiFetch } from '../lib/api';
import { ConfidenceLevel, VerificationStatus } from '../types/investigation';

export interface OsintNotebookEntry {
  id: string;
  investigation_id: string;
  target_identifier: string;
  target_type: 'DOMAIN' | 'IP_ADDRESS' | 'EMAIL' | 'TELEPHONE' | 'USERNAME' | 'WALLET' | 'SOCIAL' | 'OTHER';
  subject_category: 'INDIVIDUAL' | 'BUSINESS_CORPORATION' | 'ORGANISED_CRIME_SYNDICATE' | 'STATE_SPONSORED_GROUP' | 'CRYPTO_ENTITY' | 'OTHER';
  rdap_whois_summary: string;
  dns_footprint: string;
  social_footprint: string;
  breach_records: string;
  ttps_tags: string[];
  linked_associates_json?: string;
  operational_infrastructure_json?: string;
  financial_accounts_json?: string;
  confidence_level: ConfidenceLevel;
  verification_status: VerificationStatus;
  analyst_hypothesis: string;
  created_by: string;
  created_by_name?: string;
  created_at: string;
  updated_at: string;
}

interface Props {
  investigationId: string;
  entries: OsintNotebookEntry[];
  onRefresh: () => void;
  onNotify: (msg: string) => void;
}

export function OsintAnalystNotebookTab({ investigationId, entries, onRefresh, onNotify }: Props) {
  const [targetIdentifier, setTargetIdentifier] = useState('');
  const [targetType, setTargetType] = useState<OsintNotebookEntry['target_type']>('DOMAIN');
  const [subjectCategory, setSubjectCategory] = useState<OsintNotebookEntry['subject_category']>('INDIVIDUAL');
  const [rdapSummary, setRdapSummary] = useState('');
  const [dnsFootprint, setDnsFootprint] = useState('');
  const [socialFootprint, setSocialFootprint] = useState('');
  const [breachRecords, setBreachRecords] = useState('');
  const [linkedAssociates, setLinkedAssociates] = useState('');
  const [operationalInfra, setOperationalInfra] = useState('');
  const [financialAccounts, setFinancialAccounts] = useState('');
  const [ttpsInput, setTtpsInput] = useState('phishing-kit, credential-harvesting');
  const [confidence, setConfidence] = useState<ConfidenceLevel>('MEDIUM');
  const [verification, setVerification] = useState<VerificationStatus>('SUSPECTED');
  const [hypothesis, setHypothesis] = useState('');

  const [editingId, setEditingId] = useState<string | null>(null);
  const [editHypothesis, setEditHypothesis] = useState('');

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!targetIdentifier.trim()) return;
    try {
      const ttps = ttpsInput
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean);
      await apiFetch(`/api/investigations/${investigationId}/osint-notebook`, {
        method: 'POST',
        body: JSON.stringify({
          target_identifier: targetIdentifier.trim(),
          target_type: targetType,
          subject_category: subjectCategory,
          rdap_whois_summary: rdapSummary.trim(),
          dns_footprint: dnsFootprint.trim(),
          social_footprint: socialFootprint.trim(),
          breach_records: breachRecords.trim(),
          linked_associates: linkedAssociates.trim(),
          operational_infrastructure: operationalInfra.trim(),
          financial_accounts: financialAccounts.trim(),
          ttps_tags: ttps,
          confidence_level: confidence,
          verification_status: verification,
          analyst_hypothesis: hypothesis.trim(),
        }),
      });
      setTargetIdentifier('');
      setRdapSummary('');
      setDnsFootprint('');
      setSocialFootprint('');
      setBreachRecords('');
      setLinkedAssociates('');
      setOperationalInfra('');
      setFinancialAccounts('');
      setHypothesis('');
      onNotify('Created OSINT analyst dossier entry for individual/business/syndicate.');
      onRefresh();
    } catch (err: any) {
      onNotify(err.message || 'Failed to create OSINT dossier.');
    }
  }

  async function handleUpdateHypothesis(id: string) {
    try {
      await apiFetch(`/api/osint-notebook/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ analyst_hypothesis: editHypothesis.trim() }),
      });
      setEditingId(null);
      onNotify('Updated OSINT dossier analyst hypothesis.');
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  async function handleDelete(id: string) {
    try {
      await apiFetch(`/api/osint-notebook/${id}`, { method: 'DELETE' });
      onNotify('Deleted OSINT notebook entry.');
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  return (
    <div className="space-y-6 text-xs">
      {/* New OSINT Dossier Form */}
      <form onSubmit={handleCreate} className="bg-white border border-slate-200 rounded-lg p-5 space-y-4 shadow-xs">
        <div className="flex items-center justify-between border-b border-slate-100 pb-3">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-cyan-700" />
            <h3 className="text-sm font-semibold text-slate-900">
              OSINT Analyst Dossier — Investigating Individuals, Businesses &amp; Syndicates
            </h3>
          </div>
          <span className="text-[11px] text-slate-500 font-mono">
            Parrot SEC OSINT Console &amp; Relationship Linking
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label className="block font-semibold text-slate-700 mb-1">Subject Category</label>
            <select
              value={subjectCategory}
              onChange={(e) => setSubjectCategory(e.target.value as OsintNotebookEntry['subject_category'])}
              className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white font-medium"
            >
              <option value="INDIVIDUAL">Individual Target</option>
              <option value="BUSINESS_CORPORATION">Business / Corporation / Shell Co</option>
              <option value="ORGANISED_CRIME_SYNDICATE">Organised Crime Syndicate</option>
              <option value="STATE_SPONSORED_GROUP">State-Sponsored / APT Group</option>
              <option value="CRYPTO_ENTITY">Crypto Wallet / Exchange Node</option>
              <option value="OTHER">Other Subject Entity</option>
            </select>
          </div>

          <div>
            <label className="block font-semibold text-slate-700 mb-1">Target Type</label>
            <select
              value={targetType}
              onChange={(e) => setTargetType(e.target.value as OsintNotebookEntry['target_type'])}
              className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white"
            >
              <option value="DOMAIN">Domain / Subdomain</option>
              <option value="IP_ADDRESS">IP Address / CIDR</option>
              <option value="EMAIL">Email Address</option>
              <option value="TELEPHONE">Telephone / Mobile</option>
              <option value="USERNAME">Username / Handle (Sherlock/Maigret)</option>
              <option value="WALLET">Crypto Wallet Address</option>
              <option value="SOCIAL">Social Media Profile</option>
              <option value="OTHER">Other Indicator</option>
            </select>
          </div>

          <div>
            <label className="block font-semibold text-slate-700 mb-1">Target Identifier *</label>
            <input
              required
              value={targetIdentifier}
              onChange={(e) => setTargetIdentifier(e.target.value)}
              placeholder="e.g. John Doe / Apex Trading (Pty) Ltd / Syndicate X..."
              className="w-full px-3 py-1.5 border border-slate-300 rounded font-mono"
            />
          </div>
        </div>

        {/* Linking & Syndicate Associates */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label className="block font-semibold text-slate-700 mb-1 flex items-center gap-1">
              <Users className="w-3.5 h-3.5 text-cyan-700" />
              Linked Associates / Co-Conspirators
            </label>
            <textarea
              rows={2}
              value={linkedAssociates}
              onChange={(e) => setLinkedAssociates(e.target.value)}
              placeholder="Known associates, directors, aliases, co-conspirators..."
              className="w-full px-3 py-1.5 border border-slate-300 rounded"
            />
          </div>

          <div>
            <label className="block font-semibold text-slate-700 mb-1 flex items-center gap-1">
              <Globe className="w-3.5 h-3.5 text-cyan-700" />
              Operational Infrastructure
            </label>
            <textarea
              rows={2}
              value={operationalInfra}
              onChange={(e) => setOperationalInfra(e.target.value)}
              placeholder="Servers, proxy nodes, phishing kits, registrar accounts..."
              className="w-full px-3 py-1.5 border border-slate-300 rounded"
            />
          </div>

          <div>
            <label className="block font-semibold text-slate-700 mb-1 flex items-center gap-1">
              <Wallet className="w-3.5 h-3.5 text-cyan-700" />
              Financial Accounts &amp; Wallets
            </label>
            <textarea
              rows={2}
              value={financialAccounts}
              onChange={(e) => setFinancialAccounts(e.target.value)}
              placeholder="Bank accounts, crypto deposit addresses, merchant gateways..."
              className="w-full px-3 py-1.5 border border-slate-300 rounded"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div>
            <label className="block font-semibold text-slate-700 mb-1">RDAP / WHOIS &amp; Corporate Registration</label>
            <textarea
              rows={2}
              value={rdapSummary}
              onChange={(e) => setRdapSummary(e.target.value)}
              placeholder="Registrar, CIPC registration records, directors, physical address..."
              className="w-full px-3 py-1.5 border border-slate-300 rounded"
            />
          </div>
          <div>
            <label className="block font-semibold text-slate-700 mb-1">DNS &amp; Digital Footprint (Amass / theHarvester)</label>
            <textarea
              rows={2}
              value={dnsFootprint}
              onChange={(e) => setDnsFootprint(e.target.value)}
              placeholder="Domains, subdomains, hosting ASN, email security records..."
              className="w-full px-3 py-1.5 border border-slate-300 rounded"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div>
            <label className="block font-semibold text-slate-700 mb-1">Social Footprint &amp; OSINT (Sherlock / Maigret)</label>
            <textarea
              rows={2}
              value={socialFootprint}
              onChange={(e) => setSocialFootprint(e.target.value)}
              placeholder="Profiles across platforms, avatars, linked emails, GHunt results..."
              className="w-full px-3 py-1.5 border border-slate-300 rounded"
            />
          </div>
          <div>
            <label className="block font-semibold text-slate-700 mb-1">Breach &amp; Leak Records (Holehe)</label>
            <textarea
              rows={2}
              value={breachRecords}
              onChange={(e) => breachRecords !== undefined && setBreachRecords(e.target.value)}
              placeholder="Credential leaks, breached services, exposed databases..."
              className="w-full px-3 py-1.5 border border-slate-300 rounded"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <div>
            <label className="block font-semibold text-slate-700 mb-1">TTPs Tags (Comma-separated)</label>
            <input
              value={ttpsInput}
              onChange={(e) => setTtpsInput(e.target.value)}
              placeholder="phishing-kit, corporate-impersonation..."
              className="w-full px-2.5 py-1.5 border border-slate-300 rounded"
            />
          </div>
          <div>
            <label className="block font-semibold text-slate-700 mb-1">Confidence Level</label>
            <select
              value={confidence}
              onChange={(e) => setConfidence(e.target.value as ConfidenceLevel)}
              className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white font-mono"
            >
              <option value="HIGH">High Confidence</option>
              <option value="MEDIUM">Medium Confidence</option>
              <option value="LOW">Low Confidence</option>
            </select>
          </div>
          <div>
            <label className="block font-semibold text-slate-700 mb-1">Verification Status</label>
            <select
              value={verification}
              onChange={(e) => setVerification(e.target.value as VerificationStatus)}
              className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white font-mono"
            >
              <option value="CONFIRMED">Confirmed</option>
              <option value="VERIFIED">Verified</option>
              <option value="SUSPECTED">Suspected</option>
              <option value="UNVERIFIED">Unverified</option>
              <option value="DISPUTED">Disputed</option>
            </select>
          </div>
          <div className="flex items-end">
            <button
              type="submit"
              className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 font-medium text-white bg-[#0B192C] hover:bg-[#152D4A] rounded-md cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              Save OSINT Dossier
            </button>
          </div>
        </div>

        <div>
          <label className="block font-semibold text-slate-700 mb-1">Analyst Hypothesis / Syndicate Attribution Assessment</label>
          <textarea
            rows={2}
            value={hypothesis}
            onChange={(e) => setHypothesis(e.target.value)}
            placeholder="Analytical deduction regarding individual role, corporate shell structure, or organised syndicate operations..."
            className="w-full px-3 py-1.5 border border-slate-300 rounded"
          />
        </div>
      </form>

      {/* Existing Entries */}
      <div className="space-y-4">
        <h3 className="text-xs font-semibold text-slate-700 uppercase tracking-wider">
          Investigation OSINT Analyst Dossiers ({entries.length})
        </h3>
        {entries.length === 0 ? (
          <div className="bg-white border border-slate-200 rounded-lg p-8 text-center text-slate-500">
            No OSINT dossiers recorded for this investigation yet. Populate subject details above or import results from the OSINT Console.
          </div>
        ) : (
          entries.map((ent) => {
            const isEditing = editingId === ent.id;
            return (
              <div key={ent.id} className="bg-white border border-slate-200 rounded-lg p-4 space-y-3 shadow-xs">
                <div className="flex flex-wrap items-start justify-between gap-2 border-b border-slate-100 pb-2.5">
                  <div className="space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="px-2 py-0.5 font-mono text-[10px] font-semibold bg-indigo-50 text-indigo-800 border border-indigo-200 rounded">
                        {ent.subject_category || 'INDIVIDUAL'}
                      </span>
                      <span className="px-2 py-0.5 font-mono text-[10px] font-semibold bg-cyan-50 text-cyan-800 border border-cyan-200 rounded">
                        {ent.target_type}
                      </span>
                      <span className="font-mono text-xs font-bold text-slate-900">{ent.target_identifier}</span>
                      <span className="text-slate-300">·</span>
                      <span className="text-slate-500 font-mono text-[11px]">
                        Confidence: <strong className="text-slate-800">{ent.confidence_level}</strong>
                      </span>
                      <span className="text-slate-300">·</span>
                      <span className="text-slate-500 font-mono text-[11px]">
                        Status: <strong className="text-slate-800">{ent.verification_status}</strong>
                      </span>
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        setEditingId(ent.id);
                        setEditHypothesis(ent.analyst_hypothesis);
                      }}
                      className="p-1 text-slate-500 hover:text-slate-900 rounded cursor-pointer"
                      title="Edit hypothesis"
                    >
                      <Edit3 className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDelete(ent.id)}
                      className="p-1 text-slate-400 hover:text-red-600 rounded cursor-pointer"
                      title="Delete dossier"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-[11px]">
                  {ent.linked_associates_json && ent.linked_associates_json !== '' && (
                    <div className="p-2.5 bg-slate-50 border border-slate-200 rounded">
                      <div className="font-semibold text-slate-700 mb-0.5 flex items-center gap-1">
                        <Users className="w-3 h-3 text-cyan-700" /> Linked Associates
                      </div>
                      <div className="text-slate-600 whitespace-pre-wrap">{ent.linked_associates_json}</div>
                    </div>
                  )}
                  {ent.operational_infrastructure_json && ent.operational_infrastructure_json !== '' && (
                    <div className="p-2.5 bg-slate-50 border border-slate-200 rounded">
                      <div className="font-semibold text-slate-700 mb-0.5 flex items-center gap-1">
                        <Globe className="w-3 h-3 text-cyan-700" /> Operational Infra
                      </div>
                      <div className="text-slate-600 whitespace-pre-wrap font-mono">{ent.operational_infrastructure_json}</div>
                    </div>
                  )}
                  {ent.financial_accounts_json && ent.financial_accounts_json !== '' && (
                    <div className="p-2.5 bg-slate-50 border border-slate-200 rounded">
                      <div className="font-semibold text-slate-700 mb-0.5 flex items-center gap-1">
                        <Wallet className="w-3 h-3 text-cyan-700" /> Financial &amp; Wallets
                      </div>
                      <div className="text-slate-600 whitespace-pre-wrap font-mono">{ent.financial_accounts_json}</div>
                    </div>
                  )}
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px]">
                  {ent.rdap_whois_summary && (
                    <div className="p-2.5 bg-slate-50 border border-slate-200 rounded">
                      <div className="font-semibold text-slate-700 mb-0.5">RDAP / Corporate Records</div>
                      <div className="text-slate-600 whitespace-pre-wrap">{ent.rdap_whois_summary}</div>
                    </div>
                  )}
                  {ent.dns_footprint && (
                    <div className="p-2.5 bg-slate-50 border border-slate-200 rounded">
                      <div className="font-semibold text-slate-700 mb-0.5">DNS &amp; Digital Footprint</div>
                      <div className="text-slate-600 whitespace-pre-wrap font-mono">{ent.dns_footprint}</div>
                    </div>
                  )}
                  {ent.social_footprint && (
                    <div className="p-2.5 bg-slate-50 border border-slate-200 rounded">
                      <div className="font-semibold text-slate-700 mb-0.5">Social Footprint</div>
                      <div className="text-slate-600 whitespace-pre-wrap">{ent.social_footprint}</div>
                    </div>
                  )}
                  {ent.breach_records && (
                    <div className="p-2.5 bg-slate-50 border border-slate-200 rounded">
                      <div className="font-semibold text-slate-700 mb-0.5">Breach &amp; Leak Records</div>
                      <div className="text-slate-600 whitespace-pre-wrap">{ent.breach_records}</div>
                    </div>
                  )}
                </div>

                {ent.ttps_tags && ent.ttps_tags.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5 pt-1">
                    <Tag className="w-3 h-3 text-slate-400" />
                    {ent.ttps_tags.map((tag, i) => (
                      <span key={i} className="px-2 py-0.5 bg-slate-100 text-slate-700 rounded text-[10px] font-mono">
                        {tag}
                      </span>
                    ))}
                  </div>
                )}

                <div className="p-3 bg-cyan-50/60 border border-cyan-100 rounded">
                  <div className="font-semibold text-cyan-950 mb-0.5">Analyst Hypothesis / Attribution</div>
                  {isEditing ? (
                    <div className="space-y-2 mt-1">
                      <textarea
                        rows={2}
                        value={editHypothesis}
                        onChange={(e) => setEditHypothesis(e.target.value)}
                        className="w-full px-2.5 py-1.5 border border-cyan-300 rounded bg-white"
                      />
                      <div className="flex justify-end gap-2">
                        <button type="button" onClick={() => setEditingId(null)} className="px-2.5 py-1 border border-slate-300 rounded bg-white cursor-pointer">
                          Cancel
                        </button>
                        <button type="button" onClick={() => handleUpdateHypothesis(ent.id)} className="px-3 py-1 bg-[#0B192C] text-white rounded cursor-pointer">
                          Save Hypothesis
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="text-cyan-900">{ent.analyst_hypothesis || 'No analyst hypothesis recorded.'}</div>
                  )}
                </div>

                <div className="text-[10px] text-slate-400 font-mono pt-1">
                  Recorded by {ent.created_by_name || ent.created_by} · {ent.updated_at.slice(0, 16).replace('T', ' ')}
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}

import { CheckCircle2, Database, Lock, RefreshCw, ShieldCheck } from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { apiFetch } from '../lib/api';
import { InvestigatorUser, RedactionProfile } from '../types/investigation';

interface Props {
  users: InvestigatorUser[];
  refreshKey: number;
}

export function AuditComplianceView({ users, refreshKey }: Props) {
  const [logs, setLogs] = useState<any[]>([]);
  const [integrity, setIntegrity] = useState<{ valid: boolean; totalEntries: number; brokenAtId: number | null } | null>(null);
  const [profiles, setProfiles] = useState<RedactionProfile[]>([]);
  const [verifying, setVerifying] = useState(false);
  const [backingUp, setBackingUp] = useState(false);
  const [backupInfo, setBackupInfo] = useState<{ fileName: string; sizeBytes: number; sha256: string; createdAt: string } | null>(null);
  const [backupError, setBackupError] = useState<string | null>(null);

  async function loadAll() {
    try {
      const [auditRes, metaRes] = await Promise.all([
        apiFetch<any>('/api/audit-logs'),
        apiFetch<any>('/api/exports/meta'),
      ]);
      setLogs(auditRes.logs || []);
      setIntegrity(auditRes.integrity || null);
      setProfiles(metaRes.redactionProfiles || []);
    } catch {
      // ignore
    }
  }

  useEffect(() => {
    loadAll();
  }, [refreshKey]);

  async function handleVerifyChain() {
    setVerifying(true);
    try {
      const res = await apiFetch<any>('/api/audit-logs/verify');
      setIntegrity(res);
    } finally {
      setVerifying(false);
    }
  }

  async function handleCreateBackup() {
    setBackingUp(true);
    setBackupError(null);
    try {
      const res = await apiFetch<{ backup: { fileName: string; sizeBytes: number; sha256: string; createdAt: string } }>(
        '/api/admin/backup',
        { method: 'POST' }
      );
      setBackupInfo(res.backup);
      await loadAll();
    } catch (err: any) {
      setBackupError(err?.message || 'Backup creation failed.');
    } finally {
      setBackingUp(false);
    }
  }

  return (
    <div className="p-6 max-w-[1440px] mx-auto space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-slate-200 pb-5">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 tracking-tight">Security, POPIA Compliance &amp; Tamper-Evident Audit</h1>
          <p className="text-sm text-slate-600 mt-1">
            Cryptographic SHA-256 hash-chained audit ledger, role-based clearance matrix, operational SQLite backups, and server-side POPIA redaction profiles.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={handleCreateBackup}
            disabled={backingUp}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-sm font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg whitespace-nowrap cursor-pointer disabled:opacity-50"
          >
            <Database className="w-4 h-4 text-cyan-700" />
            {backingUp ? 'Creating Backup...' : 'Create SQLite Backup'}
          </button>
          <button
            onClick={handleVerifyChain}
            disabled={verifying}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-[#0F2942] hover:bg-[#17395A] rounded-lg whitespace-nowrap cursor-pointer"
          >
            <RefreshCw className={`w-4 h-4 ${verifying ? 'animate-spin' : ''}`} />
            Verify Audit Hash Chain
          </button>
        </div>
      </div>

      {backupInfo && (
        <div className="p-3.5 rounded-lg border border-cyan-200 bg-cyan-50 text-cyan-950 text-xs flex flex-wrap items-center justify-between gap-2">
          <div>
            <span className="font-semibold">Consistent SQLite Backup Created:</span>{' '}
            <span className="font-mono">{backupInfo.fileName}</span> ({(backupInfo.sizeBytes / 1024).toFixed(1)} KB) · SHA-256:{' '}
            <span className="font-mono">{backupInfo.sha256.slice(0, 24)}...</span>
          </div>
          <button onClick={() => setBackupInfo(null)} className="underline cursor-pointer">Dismiss</button>
        </div>
      )}
      {backupError && (
        <div className="p-3.5 rounded-lg border border-red-200 bg-red-50 text-red-900 text-xs">{backupError}</div>
      )}

      {/* Chain Integrity Result */}
      {integrity && (
        <div
          className={`p-4 rounded-lg border flex items-center justify-between gap-4 text-xs ${
            integrity.valid
              ? 'bg-emerald-50 border-emerald-200 text-emerald-950'
              : 'bg-red-50 border-red-200 text-red-950'
          }`}
        >
          <div className="flex items-center gap-2.5">
            {integrity.valid ? <CheckCircle2 className="w-5 h-5 text-emerald-700" /> : <ShieldCheck className="w-5 h-5 text-red-700" />}
            <div>
              <p className="font-semibold">
                {integrity.valid
                  ? `Tamper-Evident SHA-256 Audit Chain Verified (${integrity.totalEntries} sequential ledger entries intact)`
                  : `Audit Chain Integrity Failure at Entry #${integrity.brokenAtId}`}
              </p>
              <p className="opacity-85 mt-0.5">
                Every evidence access, sensitive view toggle, relationship modification, approval, and external disclosure is chained cryptographically.
              </p>
            </div>
          </div>
        </div>
      )}

      {/* RBAC Matrix & POPIA Profiles */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <section className="lg:col-span-6 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex items-center gap-2">
            <Lock className="w-4 h-4 text-[#0F2942]" />
            <h2 className="text-sm font-semibold text-slate-900">Investigator Access &amp; Clearance Matrix</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="bg-slate-50 border-b border-slate-200 text-slate-600 font-semibold">
                  <th className="py-2 px-4">Investigator</th>
                  <th className="py-2 px-4">Clearance</th>
                  <th className="py-2 px-4">View Sensitive</th>
                  <th className="py-2 px-4">Four-Eyes Approve</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {users.map((u) => (
                  <tr key={u.id}>
                    <td className="py-2.5 px-4">
                      <div className="font-semibold text-slate-900">{u.full_name}</div>
                      <div className="font-mono text-[11px] text-slate-500">{u.role} · {u.badge_number}</div>
                    </td>
                    <td className="py-2.5 px-4 font-mono">{u.clearance_level}</td>
                    <td className="py-2.5 px-4 font-medium">{u.can_view_sensitive ? 'Authorised' : 'Masked Only'}</td>
                    <td className="py-2.5 px-4 font-medium">{u.can_approve_disclosures ? 'Yes' : 'No'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="lg:col-span-6 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200">
            <h2 className="text-sm font-semibold text-slate-900">Server-Side POPIA Redaction Profiles</h2>
          </div>
          <div className="divide-y divide-slate-100 text-xs">
            {profiles.map((p) => (
              <div key={p.id} className="p-4 space-y-1">
                <div className="font-semibold text-slate-900">{p.name}</div>
                <p className="text-slate-600">{p.description}</p>
                <div className="font-mono text-[11px] text-slate-500">
                  Victim ID: {p.mask_victim_identity ? 'STRIPPED' : 'INCLUDED'} · Contact: {p.mask_victim_contact ? 'STRIPPED' : 'INCLUDED'} · Banks: {p.mask_bank_accounts ? 'MASKED' : 'INCLUDED'}
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* Audit Ledger Table */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200">
          <h2 className="text-sm font-semibold text-slate-900">Tamper-Evident Audit Ledger (Authorised Scope)</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs border-collapse">
            <thead>
              <tr className="bg-slate-50 border-b border-slate-200 text-slate-600 font-semibold">
                <th className="py-2 px-4">ID</th>
                <th className="py-2 px-4">Timestamp</th>
                <th className="py-2 px-4">Actor</th>
                <th className="py-2 px-4">Event Action</th>
                <th className="py-2 px-4">Details</th>
                <th className="py-2 px-4">SHA-256 Chain Digest</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {logs.map((l) => (
                <tr key={l.id} className="hover:bg-slate-50">
                  <td className="py-2.5 px-4 font-mono text-slate-500">#{l.id}</td>
                  <td className="py-2.5 px-4 font-mono text-slate-600 whitespace-nowrap">{String(l.timestamp).slice(0, 19).replace('T', ' ')}</td>
                  <td className="py-2.5 px-4 font-medium text-slate-900 whitespace-nowrap">{l.actor_name}</td>
                  <td className="py-2.5 px-4 font-mono text-slate-800 whitespace-nowrap">{l.action}</td>
                  <td className="py-2.5 px-4 text-slate-600">{l.details}</td>
                  <td className="py-2.5 px-4 font-mono text-[11px] text-slate-400">{String(l.entry_hash).slice(0, 18)}...</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

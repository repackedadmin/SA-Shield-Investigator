import React, { useEffect, useState } from 'react';
import { Database, HardDrive, ShieldCheck, X } from 'lucide-react';
import { apiFetch } from '../lib/api';
import { DatabaseStatusInfo } from '../types/investigation';

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function DatabaseStatus() {
  const [dbInfo, setDbInfo] = useState<DatabaseStatusInfo | null>(null);
  const [expanded, setExpanded] = useState(false);
  const [loading, setLoading] = useState(false);

  async function fetchStatus() {
    setLoading(true);
    try {
      const res = await apiFetch<{ database: DatabaseStatusInfo }>('/api/settings');
      if (res?.database) {
        setDbInfo(res.database);
      }
    } catch {
      // ignore
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    fetchStatus();
    const interval = setInterval(fetchStatus, 60000); // refresh every minute
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="fixed bottom-3 right-3 z-50">
      {expanded ? (
        <div className="bg-[#0B192C] text-slate-100 border border-slate-700 rounded-lg shadow-xl p-3.5 w-80 text-xs space-y-3">
          <div className="flex items-center justify-between border-b border-slate-800 pb-2">
            <div className="flex items-center gap-2 font-semibold">
              <Database className="w-4 h-4 text-cyan-400" />
              <span>Built-in SQLite Database</span>
            </div>
            <button
              type="button"
              onClick={() => setExpanded(false)}
              className="text-slate-400 hover:text-white cursor-pointer p-0.5"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          {dbInfo ? (
            <div className="space-y-2 text-[11px] font-mono">
              <div className="flex justify-between">
                <span className="text-slate-400">Mode:</span>
                <span className="text-emerald-300 font-semibold">{dbInfo.mode}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Engine:</span>
                <span>{dbInfo.engine}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Journal:</span>
                <span>{dbInfo.journalMode.toUpperCase()} (FK: {dbInfo.foreignKeysEnabled ? 'ON' : 'OFF'})</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Size & Schema:</span>
                <span>{formatBytes(dbInfo.fileSizeBytes)} (v{dbInfo.schemaVersion})</span>
              </div>
              <div className="pt-1.5 border-t border-slate-800 grid grid-cols-3 gap-1 text-center">
                <div className="bg-slate-900 p-1 rounded">
                  <div className="text-[10px] text-slate-400">Cases</div>
                  <div className="font-bold text-cyan-300">{dbInfo.counts.investigations}</div>
                </div>
                <div className="bg-slate-900 p-1 rounded">
                  <div className="text-[10px] text-slate-400">Evidence</div>
                  <div className="font-bold text-cyan-300">{dbInfo.counts.evidence}</div>
                </div>
                <div className="bg-slate-900 p-1 rounded">
                  <div className="text-[10px] text-slate-400">Audit</div>
                  <div className="font-bold text-cyan-300">{dbInfo.counts.auditLogs}</div>
                </div>
              </div>
            </div>
          ) : (
            <div className="text-slate-400 text-center py-2">Loading database telemetry...</div>
          )}

          <div className="flex justify-between items-center pt-1 border-t border-slate-800 text-[10px] text-slate-400">
            <span>Hourly auto-backup active</span>
            <button
              type="button"
              onClick={fetchStatus}
              className="text-cyan-400 hover:underline cursor-pointer"
            >
              {loading ? 'Refreshing...' : 'Refresh'}
            </button>
          </div>
        </div>
      ) : (
        <button
          type="button"
          onClick={() => setExpanded(true)}
          title="Built-in SQLite Database Connected (Click for telemetry)"
          className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-[#0B192C] text-slate-100 hover:bg-[#13294B] border border-slate-700 rounded-full shadow-lg text-[11px] font-mono cursor-pointer transition-transform hover:scale-105"
        >
          <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
          <Database className="w-3.5 h-3.5 text-cyan-400" />
          <span>SQLite DB Active</span>
          {dbInfo ? <span className="text-slate-400 text-[10px]">({formatBytes(dbInfo.fileSizeBytes)})</span> : null}
        </button>
      )}
    </div>
  );
}

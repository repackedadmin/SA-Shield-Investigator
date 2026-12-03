import { apiFetch } from './api';

export interface SqliteQueryResult<T = any> {
  ok: boolean;
  rows?: T[];
  error?: string;
}

export interface SqliteRunResult {
  ok: boolean;
  changes?: number;
  lastInsertRowid?: number | bigint;
  error?: string;
}

export const sqliteService = {
  async query<T = any>(sql: string, params: any[] = []): Promise<T[]> {
    const desktop = window.saShieldDesktop as any;
    if (desktop?.sqliteQuery) {
      const res = (await desktop.sqliteQuery(sql, params)) as SqliteQueryResult<T>;
      if (!res.ok) throw new Error(res.error || 'SQLite query error via Electron IPC');
      return (res.rows || []) as T[];
    }
    return [];
  },

  async run(sql: string, params: any[] = []): Promise<SqliteRunResult> {
    const desktop = window.saShieldDesktop as any;
    if (desktop?.sqliteRun) {
      const res = (await desktop.sqliteRun(sql, params)) as SqliteRunResult;
      if (!res.ok) throw new Error(res.error || 'SQLite run error via Electron IPC');
      return res;
    }
    return { ok: false, error: 'Direct SQLite run only available in Electron desktop mode.' };
  },

  async listInvestigations() {
    const desktop = window.saShieldDesktop as any;
    if (desktop?.isDesktop) {
      return this.query('SELECT * FROM investigations ORDER BY updated_at DESC');
    }
    const res = await apiFetch<{ investigations: any[] }>('/api/investigations');
    return res.investigations || [];
  },

  async createInvestigation(data: {
    title: string;
    classification: string;
    severity?: string;
    priority?: string;
    summary?: string;
    access_level?: string;
    confidentiality?: string;
    lead_investigator_id?: string;
  }) {
    const desktop = window.saShieldDesktop as any;
    if (desktop?.isDesktop) {
      const id = `inv-${Math.random().toString(36).slice(2, 10)}`;
      const now = new Date().toISOString();
      const caseRef = `SAS-2026-${(data.classification || 'PHISH').slice(0, 4).toUpperCase()}-${Math.floor(1000 + Math.random() * 9000)}`;
      await this.run(
        `INSERT INTO investigations (id, case_ref, title, classification, severity, priority, summary, access_level, confidentiality, lead_investigator_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          id,
          caseRef,
          data.title,
          data.classification || 'PHISHING',
          data.severity || 'HIGH',
          data.priority || 'P2',
          data.summary || '',
          data.access_level || 'STANDARD',
          data.confidentiality || 'CONFIDENTIAL',
          data.lead_investigator_id || 'usr-lead',
          now,
          now,
        ]
      );
      return { id, case_ref: caseRef };
    }
    return apiFetch('/api/investigations', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  async listNotebookEntries(investigationId: string) {
    const desktop = window.saShieldDesktop as any;
    if (desktop?.isDesktop) {
      return this.query('SELECT * FROM notebook_entries WHERE investigation_id = ? ORDER BY created_at DESC', [investigationId]);
    }
    return [];
  },

  async upsertNotebookEntry(data: {
    id?: string;
    investigation_id: string;
    entry_type: string;
    title: string;
    content: string;
    tags?: string[];
  }) {
    const id = data.id || `note-${Math.random().toString(36).slice(2, 10)}`;
    const now = new Date().toISOString();
    const desktop = window.saShieldDesktop as any;
    if (desktop?.isDesktop) {
      const existing = await this.query('SELECT id FROM notebook_entries WHERE id = ?', [id]);
      if (existing.length > 0) {
        await this.run('UPDATE notebook_entries SET title = ?, content = ?, entry_type = ?, tags_json = ?, updated_at = ? WHERE id = ?', [
          data.title,
          data.content,
          data.entry_type || 'OBSERVATION',
          JSON.stringify(data.tags || []),
          now,
          id,
        ]);
      } else {
        await this.run(
          `INSERT INTO notebook_entries (id, investigation_id, entry_type, title, content, tags_json, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 'usr-lead', ?, ?)`,
          [id, data.investigation_id, data.entry_type || 'OBSERVATION', data.title, data.content, JSON.stringify(data.tags || []), now, now]
        );
      }
      return { id };
    }
    return { id };
  },

  /**
   * Recurring backup utility that triggers a dump/backup of the SQLite database every hour (3600000 ms).
   */
  startHourlyBackupUtility(onBackupComplete?: (res: any) => void) {
    const ONE_HOUR_MS = 60 * 60 * 1000;
    const timerId = setInterval(async () => {
      try {
        const res = await apiFetch<any>('/api/admin/backup', { method: 'POST' });
        if (onBackupComplete) onBackupComplete(res);
      } catch (err) {
        console.error('Hourly SQLite recurring backup failed:', err);
      }
    }, ONE_HOUR_MS);
    return () => clearInterval(timerId);
  },
};

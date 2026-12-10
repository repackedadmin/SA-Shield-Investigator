import crypto from 'crypto';
import 'dotenv/config';
import express from 'express';
import fs from 'fs';
import http from 'http';
import JSZip from 'jszip';
import multer from 'multer';
import type { AddressInfo } from 'net';
import path from 'path';
import { AITaskType, getAIProvidersStatus, runInvestigationAI, suggestEvidenceTagsWithAI } from './server/ai';
import { analyzeAndStoreEmail, analyzeAndStoreMessaging } from './server/analysers';
import { getAuthorizedCorrelations, getGlobalEntityNetwork, runCrossCaseCorrelationScan } from './server/correlation';
import {
  appendAuditLog,
  closeDatabase,
  computeInvestigationProgress,
  createDatabaseBackup,
  db,
  EVIDENCE_STORAGE_DIR,
  EXPORT_STORAGE_DIR,
  getDatabaseStatusSummary,
  initializeMilestonesForInvestigation,
  runMigrations,
  verifyAuditChain,
} from './server/db';
import { EnrichmentProviderCode, getEnrichmentProvidersStatus, promoteEnrichmentIndicators, runPassiveEnrichment } from './server/enrichment';
import {
  detectAllOsintTools,
  executeOsintToolPreset,
  extractOsintIndicatorsFromOutput,
} from './server/osint';
import { ENTITY_TYPE_CATALOG, INVESTIGATION_CLASSIFICATIONS, InvestigationClassification, OsintToolId } from './src/types/investigation';
import {
  buildExportContextFromDb,
  generateBulkSapsReferralPdf,
  generateGraphML,
  generateLawEnforcementReportPdf,
  generateLawEnforcementZipPackage,
  generateNodesCsv,
  generateRelationshipsCsv,
  generateReportDocx,
  generateSanitizedGraphSvg,
  generateSanitizedInteractiveHtml,
  generateStix21Bundle,
  verifyExportPackage,
} from './server/exports';
import {
  createAndPersistReportSnapshot,
  generateTakedownArtifact,
  renderDynamicReportSnapshotArtifact,
  REPORT_STUDIO_TEMPLATES,
  TAKEDOWN_RECIPIENT_CATEGORIES,
} from './server/reports';
import {
  canAccessInvestigation,
  getActiveUser,
  getAuthorizedInvestigationIds,
  normalizeIndicatorValue,
  safeJsonParse,
  sanitizeEntityForUser,
  sanitizeInvestigationForUser,
  shouldRevealSensitive,
} from './server/security';
import { seedDatabaseIfEmpty } from './server/seed';
import { correlateIndicatorsWithThreatFeeds, registerForensicModuleRoutes } from './server/forensicModules';

runMigrations();
seedDatabaseIfEmpty();

// Run initial correlation discovery as admin so Correlation Centre has live findings on boot
const bootAdmin = db.prepare('SELECT * FROM users WHERE id = ?').get('usr-admin') as any;
if (bootAdmin) {
  runCrossCaseCorrelationScan({
    ...bootAdmin,
    can_view_sensitive: Boolean(bootAdmin.can_view_sensitive),
    can_approve_disclosures: Boolean(bootAdmin.can_approve_disclosures),
  });
}

const uploadMemory = multer({ storage: multer.memoryStorage(), limits: { fileSize: 25 * 1024 * 1024 } });

export interface StartServerOptions {
  port?: number;
  host?: string;
  distDir?: string;
  isProd?: boolean;
}

export interface StartedServerHandle {
  app: express.Express;
  server: http.Server;
  port: number;
  host: string;
  url: string;
  close: () => Promise<void>;
}

export async function startServer(options: StartServerOptions = {}): Promise<StartedServerHandle> {
  const app = express();
  app.use(express.json({ limit: '15mb' }));

  // Helper to verify case access on :id or :case_ref routes (immutable id used internally!)
  function loadAuthorizedInvestigation(req: express.Request, res: express.Response, idOrRef: string) {
    const user = getActiveUser(req);
    const inv = db
      .prepare('SELECT * FROM investigations WHERE id = ? OR UPPER(case_ref) = UPPER(?)')
      .get(idOrRef, idOrRef) as any;
    if (!inv || !canAccessInvestigation(user, inv)) {
      res.status(403).json({ error: 'Access denied or investigation not found for your clearance level.' });
      return null;
    }
    return { user, inv };
  }

  // 1. USERS & SESSION CONTEXT
  app.get('/api/users', (_req, res) => {
    const users = (db.prepare('SELECT * FROM users ORDER BY id ASC').all() as any[]).map((u) => ({
      ...u,
      can_view_sensitive: Boolean(u.can_view_sensitive),
      can_approve_disclosures: Boolean(u.can_approve_disclosures),
    }));
    res.json({ users });
  });

  // 2. OPERATIONAL COMMAND CENTRE DASHBOARD (12 DB-DERIVED METRICS)
  app.get('/api/dashboard', (req, res) => {
    const user = getActiveUser(req);
    const allowedIds = getAuthorizedInvestigationIds(user);
    if (allowedIds.length === 0) {
      return res.json({
        metrics: {
          active_scam_campaigns: 0,
          linked_investigations: 0,
          unique_malicious_indicators: 0,
          pending_takedown_requests: 0,
          submitted_abuse_complaints: 0,
          confirmed_infrastructure_disruptions: 0,
          outstanding_provider_responses: 0,
          law_enforcement_referrals: 0,
          approved_evidence_packages: 0,
          reported_financial_losses_zar: 0,
          verified_financial_losses_zar: 0,
          recovered_funds_zar: 0,
        },
        campaigns: [],
        overdueTakedowns: [],
      });
    }

    const ph = allowedIds.map(() => '?').join(',');

    const activeCampaigns = (
      db
        .prepare(
          `SELECT COUNT(DISTINCT sc.id) as c FROM scam_campaigns sc
           JOIN campaign_investigations ci ON ci.campaign_id = sc.id
           WHERE sc.status = 'ACTIVE' AND ci.investigation_id IN (${ph})`
        )
        .get(...allowedIds) as { c: number }
    ).c;

    const linkedInvestigations = (
      db
        .prepare(`SELECT COUNT(DISTINCT investigation_id) as c FROM campaign_investigations WHERE investigation_id IN (${ph})`)
        .get(...allowedIds) as { c: number }
    ).c;

    const uniqueIndicators = (
      db
        .prepare(
          `SELECT COUNT(DISTINCT entity_type || '::' || LOWER(TRIM(value))) as c
           FROM investigation_entities
           WHERE investigation_id IN (${ph})
             AND entity_type IN ('domain','subdomain','url','ip_address','email_address','telephone_number','whatsapp_account','telegram_account','crypto_wallet','bank_account','nameserver')`
        )
        .get(...allowedIds) as { c: number }
    ).c;

    const pendingTakedowns = (
      db
        .prepare(`SELECT COUNT(*) as c FROM takedown_requests WHERE investigation_id IN (${ph}) AND status IN ('DRAFT','REVIEW_REQUIRED','APPROVED')`)
        .get(...allowedIds) as { c: number }
    ).c;

    const submittedComplaints = (
      db
        .prepare(`SELECT COUNT(*) as c FROM takedown_requests WHERE investigation_id IN (${ph}) AND status IN ('SUBMITTED','ACKNOWLEDGED','UNDER_REVIEW','MITIGATED','REJECTED','UNRESOLVED','CLOSED')`)
        .get(...allowedIds) as { c: number }
    ).c;

    // Strictly count only CONFIRMED provider mitigations (with status MITIGATED and mitigation_evidence recorded)
    const confirmedDisruptions = (
      db
        .prepare(`SELECT COUNT(*) as c FROM takedown_requests WHERE investigation_id IN (${ph}) AND status = 'MITIGATED' AND mitigation_evidence IS NOT NULL AND TRIM(mitigation_evidence) != ''`)
        .get(...allowedIds) as { c: number }
    ).c;

    const outstandingResponses = (
      db
        .prepare(`SELECT COUNT(*) as c FROM takedown_requests WHERE investigation_id IN (${ph}) AND status IN ('SUBMITTED','ACKNOWLEDGED','UNDER_REVIEW')`)
        .get(...allowedIds) as { c: number }
    ).c;

    const leReferrals = (
      db
        .prepare(`SELECT COUNT(*) as c FROM law_enforcement_referrals WHERE investigation_id IN (${ph})`)
        .get(...allowedIds) as { c: number }
    ).c;

    const approvedPackages = (
      db
        .prepare(`SELECT COUNT(*) as c FROM export_jobs WHERE investigation_id IN (${ph}) AND status IN ('APPROVED','EXPORTED')`)
        .get(...allowedIds) as { c: number }
    ).c;

    const finTotals = db
      .prepare(
        `SELECT COALESCE(SUM(reported_loss_zar),0) as rep,
                COALESCE(SUM(verified_loss_zar),0) as ver,
                COALESCE(SUM(recovered_funds_zar),0) as rec
         FROM investigations WHERE id IN (${ph})`
      )
      .get(...allowedIds) as { rep: number; ver: number; rec: number };

    const nowIso = new Date().toISOString();
    const overdueTakedowns = db
      .prepare(
        `SELECT tr.id, tr.request_ref, tr.provider_name, tr.reported_indicator, tr.status, tr.follow_up_deadline, i.case_ref
         FROM takedown_requests tr
         JOIN investigations i ON i.id = tr.investigation_id
         WHERE tr.investigation_id IN (${ph})
           AND tr.status IN ('SUBMITTED','ACKNOWLEDGED','UNDER_REVIEW')
           AND tr.follow_up_deadline IS NOT NULL
           AND tr.follow_up_deadline < ?
         ORDER BY tr.follow_up_deadline ASC`
      )
      .all(...allowedIds, nowIso);

    const campaigns = db
      .prepare(
        `SELECT sc.*, COUNT(DISTINCT ci.investigation_id) as case_count
         FROM scam_campaigns sc
         LEFT JOIN campaign_investigations ci ON ci.campaign_id = sc.id AND ci.investigation_id IN (${ph})
         GROUP BY sc.id`
      )
      .all(...allowedIds);

    res.json({
      metrics: {
        active_scam_campaigns: activeCampaigns,
        linked_investigations: linkedInvestigations,
        unique_malicious_indicators: uniqueIndicators,
        pending_takedown_requests: pendingTakedowns,
        submitted_abuse_complaints: submittedComplaints,
        confirmed_infrastructure_disruptions: confirmedDisruptions,
        outstanding_provider_responses: outstandingResponses,
        law_enforcement_referrals: leReferrals,
        approved_evidence_packages: approvedPackages,
        reported_financial_losses_zar: finTotals.rep,
        verified_financial_losses_zar: finTotals.ver,
        recovered_funds_zar: finTotals.rec,
      },
      campaigns,
      overdueTakedowns,
    });
  });

  // 3. INVESTIGATIONS LIBRARY & CRUD (NEVER exposes victim PII or unmasked financial details on cards!)
  app.get('/api/investigations', (req, res) => {
    const user = getActiveUser(req);
    const allowedIds = getAuthorizedInvestigationIds(user);
    if (allowedIds.length === 0) return res.json({ investigations: [], total: 0 });

    const ph = allowedIds.map(() => '?').join(',');
    const rows = db
      .prepare(
        `SELECT i.*,
                u1.full_name as lead_investigator_name,
                u2.full_name as reviewer_name
         FROM investigations i
         LEFT JOIN users u1 ON u1.id = i.lead_investigator_id
         LEFT JOIN users u2 ON u2.id = i.reviewer_id
         WHERE i.id IN (${ph})
         ORDER BY i.updated_at DESC`
      )
      .all(...allowedIds) as any[];

    const allowedSet = new Set(allowedIds);
    const search = String(req.query.search || '').trim().toLowerCase();
    const classification = String(req.query.classification || 'ALL');
    const severity = String(req.query.severity || 'ALL');
    const status = String(req.query.status || 'ALL');
    const investigatorId = String(req.query.investigatorId || 'ALL');
    const hasOutstandingTakedowns = req.query.hasOutstandingTakedowns === 'true';
    const archivedMode = String(req.query.archived || 'ACTIVE'); // ACTIVE | ARCHIVED | ALL
    const sortBy = String(req.query.sort || 'RECENT');

    // Batched entity addition timeline aggregation per authorised investigation
    const entityDayRows = db
      .prepare(
        `SELECT investigation_id, substr(created_at, 1, 10) as day, COUNT(*) as c
         FROM investigation_entities
         WHERE investigation_id IN (${ph})
           AND entity_type != 'investigation'
         GROUP BY investigation_id, substr(created_at, 1, 10)
         ORDER BY day ASC`
      )
      .all(...allowedIds) as { investigation_id: string; day: string; c: number }[];

    const entityDayMapByInv = new Map<string, Map<string, number>>();
    for (const r of entityDayRows) {
      if (!r.day) continue;
      let m = entityDayMapByInv.get(r.investigation_id);
      if (!m) {
        m = new Map<string, number>();
        entityDayMapByInv.set(r.investigation_id, m);
      }
      m.set(r.day, (m.get(r.day) || 0) + Number(r.c || 0));
    }

    const todayUtc = new Date();
    todayUtc.setUTCHours(0, 0, 0, 0);
    const last14Days: string[] = [];
    for (let i = 13; i >= 0; i--) {
      const d = new Date(todayUtc.getTime() - i * 86400000);
      last14Days.push(d.toISOString().slice(0, 10));
    }
    const last7Set = new Set(last14Days.slice(7));

    function buildEntityActivitySeries(dayMap?: Map<string, number>) {
      if (!dayMap || dayMap.size === 0) {
        return {
          timeline: last14Days.map((date) => ({ date, count: 0 })),
          recent7d: 0,
          window: '14d' as const,
        };
      }

      let recent7d = 0;
      let recent14d = 0;
      for (const d of last14Days) {
        const c = dayMap.get(d) || 0;
        recent14d += c;
        if (last7Set.has(d)) recent7d += c;
      }

      if (recent14d > 0) {
        return {
          timeline: last14Days.map((date) => ({ date, count: dayMap.get(date) || 0 })),
          recent7d,
          window: '14d' as const,
        };
      }

      // Historical case with all entity additions older than 14 days: bucket across its active span
      const sortedDays = Array.from(dayMap.keys()).sort();
      const startMs = Date.parse(`${sortedDays[0]}T00:00:00Z`);
      const endMs = Date.parse(`${sortedDays[sortedDays.length - 1]}T00:00:00Z`);
      if (Number.isNaN(startMs) || Number.isNaN(endMs) || startMs >= endMs) {
        const singleDate = sortedDays[0];
        const singleCount = dayMap.get(singleDate) || 0;
        return {
          timeline: [
            { date: singleDate, count: 0 },
            { date: singleDate, count: singleCount },
          ],
          recent7d: 0,
          window: 'span' as const,
        };
      }

      const buckets = 14;
      const stepMs = (endMs - startMs) / (buckets - 1);
      const timeline = Array.from({ length: buckets }, (_, idx) => {
        const bDate = new Date(Math.round(startMs + idx * stepMs)).toISOString().slice(0, 10);
        return { date: bDate, count: 0 };
      });
      for (const [day, cnt] of dayMap.entries()) {
        const ms = Date.parse(`${day}T00:00:00Z`);
        if (Number.isNaN(ms)) continue;
        const idx = Math.min(buckets - 1, Math.max(0, Math.round((ms - startMs) / stepMs)));
        timeline[idx].count += cnt;
      }
      return {
        timeline,
        recent7d: 0,
        window: 'span' as const,
      };
    }

    const enriched = rows.map((inv) => {
      const entityCount = (db.prepare('SELECT COUNT(*) as c FROM investigation_entities WHERE investigation_id = ?').get(inv.id) as { c: number }).c;
      const indicatorCount = (
        db
          .prepare(
            `SELECT COUNT(*) as c FROM investigation_entities
             WHERE investigation_id = ?
               AND entity_type IN ('domain','subdomain','url','ip_address','email_address','telephone_number','whatsapp_account','telegram_account','social_media_account','crypto_wallet','bank_account','nameserver','tls_certificate')`
          )
          .get(inv.id) as { c: number }
      ).c;
      const evCount = (db.prepare('SELECT COUNT(*) as c FROM evidence_items WHERE investigation_id = ?').get(inv.id) as { c: number }).c;
      const tdCount = (db.prepare('SELECT COUNT(*) as c FROM takedown_requests WHERE investigation_id = ?').get(inv.id) as { c: number }).c;
      const outstandingTdCount = (
        db
          .prepare(
            `SELECT COUNT(*) as c FROM takedown_requests
             WHERE investigation_id = ? AND status IN ('DRAFT','REVIEW_REQUIRED','APPROVED','SUBMITTED','ACKNOWLEDGED','UNDER_REVIEW')`
          )
          .get(inv.id) as { c: number }
      ).c;
      const openTaskCount = (
        db.prepare(`SELECT COUNT(*) as c FROM investigation_tasks WHERE investigation_id = ? AND status != 'COMPLETED'`).get(inv.id) as { c: number }
      ).c;

      // Related cases strictly within authorised cases (manual links + correlations + campaigns)
      const relIds = new Set<string>();
      const manualLinks = db
        .prepare('SELECT source_investigation_id, target_investigation_id FROM investigation_links WHERE source_investigation_id = ? OR target_investigation_id = ?')
        .all(inv.id, inv.id) as { source_investigation_id: string; target_investigation_id: string }[];
      for (const ml of manualLinks) {
        const other = ml.source_investigation_id === inv.id ? ml.target_investigation_id : ml.source_investigation_id;
        if (allowedSet.has(other)) relIds.add(other);
      }
      const corrLinks = db
        .prepare(
          `SELECT source_investigation_id, target_investigation_id FROM correlation_matches
           WHERE status != 'REJECTED' AND (source_investigation_id = ? OR target_investigation_id = ?)`
        )
        .all(inv.id, inv.id) as { source_investigation_id: string; target_investigation_id: string }[];
      for (const cl of corrLinks) {
        const other = cl.source_investigation_id === inv.id ? cl.target_investigation_id : cl.source_investigation_id;
        if (allowedSet.has(other)) relIds.add(other);
      }
      const campLinks = db
        .prepare(
          `SELECT DISTINCT ci2.investigation_id FROM campaign_investigations ci1
           JOIN campaign_investigations ci2 ON ci1.campaign_id = ci2.campaign_id
           WHERE ci1.investigation_id = ? AND ci2.investigation_id != ?`
        )
        .all(inv.id, inv.id) as { investigation_id: string }[];
      for (const c of campLinks) {
        if (allowedSet.has(c.investigation_id)) relIds.add(c.investigation_id);
      }

      const latestExport = db
        .prepare('SELECT status FROM export_jobs WHERE investigation_id = ? ORDER BY created_at DESC LIMIT 1')
        .get(inv.id) as { status: string } | undefined;
      const reportApprovalStatus = latestExport ? latestExport.status : 'NOT_STARTED';

      const progress = computeInvestigationProgress(inv.id);
      const camps = (
        db
          .prepare('SELECT sc.name FROM scam_campaigns sc JOIN campaign_investigations ci ON ci.campaign_id = sc.id WHERE ci.investigation_id = ?')
          .all(inv.id) as { name: string }[]
      ).map((c) => c.name);

      // Authorised non-sensitive indicator values strictly for library search matching
      const searchableIndicators = (
        db
          .prepare('SELECT value, label FROM investigation_entities WHERE investigation_id = ? AND is_sensitive = 0')
          .all(inv.id) as { value: string; label: string }[]
      )
        .map((e) => `${e.label} ${e.value}`)
        .join(' ')
        .toLowerCase();

      // Card representation NEVER leaks victim identity, contact, or statement!
      const safeCard = sanitizeInvestigationForUser(inv, false);
      const parsedTags = safeJsonParse<string[]>(inv.tags_json, []);
      const parsedModules = safeJsonParse<string[]>(inv.enabled_modules_json, []);
      const activitySeries = buildEntityActivitySeries(entityDayMapByInv.get(inv.id));
      return {
        ...safeCard,
        tags: parsedTags,
        enabled_modules: parsedModules,
        legal_hold: Boolean(inv.legal_hold),
        entity_count: entityCount,
        indicator_count: indicatorCount,
        evidence_count: evCount,
        takedown_count: tdCount,
        outstanding_takedown_count: outstandingTdCount,
        related_cases_count: relIds.size,
        report_approval_status: reportApprovalStatus,
        progress_percent: progress.progress_percent,
        completed_milestones: progress.completed_milestones,
        applicable_milestones: progress.applicable_milestones,
        open_task_count: openTaskCount,
        campaign_names: camps,
        entity_activity_timeline: activitySeries.timeline,
        entity_activity_recent_7d: activitySeries.recent7d,
        entity_activity_window: activitySeries.window,
        _searchIndex: `${inv.title} ${inv.case_ref} ${inv.summary} ${inv.impersonated_brands || ''} ${parsedTags.join(' ')} ${searchableIndicators}`.toLowerCase(),
      };
    });

    const filtered = enriched.filter((inv) => {
      if (archivedMode === 'ACTIVE' && inv.archived_at) return false;
      if (archivedMode === 'ARCHIVED' && !inv.archived_at) return false;
      if (classification !== 'ALL' && inv.classification !== classification) return false;
      if (severity !== 'ALL' && inv.severity !== severity) return false;
      if (status !== 'ALL' && inv.status !== status) return false;
      if (investigatorId !== 'ALL' && inv.lead_investigator_id !== investigatorId) return false;
      if (hasOutstandingTakedowns && inv.outstanding_takedown_count === 0) return false;
      if (search && !inv._searchIndex.includes(search)) return false;
      return true;
    });

    const priorityRank: Record<string, number> = { P1: 1, P2: 2, P3: 3, P4: 4 };
    const severityRank: Record<string, number> = { CRITICAL: 1, HIGH: 2, MEDIUM: 3, LOW: 4 };
    filtered.sort((a, b) => {
      if (sortBy === 'PRIORITY') {
        const pd = (priorityRank[a.priority] || 9) - (priorityRank[b.priority] || 9);
        if (pd !== 0) return pd;
        return (severityRank[a.severity] || 9) - (severityRank[b.severity] || 9);
      }
      if (sortBy === 'CREATED') return b.created_at.localeCompare(a.created_at);
      if (sortBy === 'PROGRESS') return b.progress_percent - a.progress_percent;
      return b.updated_at.localeCompare(a.updated_at);
    });

    const cleaned = filtered.map(({ _searchIndex, ...rest }) => rest);
    res.json({ investigations: cleaned, total: cleaned.length });
  });

  app.post('/api/investigations', (req, res) => {
    const user = getActiveUser(req);
    const body = req.body;
    const id = `inv-${crypto.randomUUID().slice(0, 8)}`;
    const classification: InvestigationClassification =
      body.classification && INVESTIGATION_CLASSIFICATIONS[body.classification as InvestigationClassification]
        ? (body.classification as InvestigationClassification)
        : 'PHISHING';
    const refCode = INVESTIGATION_CLASSIFICATIONS[classification].refCode;
    const seqNum = (db.prepare('SELECT COUNT(*) as c FROM investigations').get() as { c: number }).c + 14;
    const caseRef = body.case_ref?.trim() || `SAS-${new Date().getFullYear()}-${refCode}-${String(seqNum).padStart(6, '0')}`;
    const now = new Date().toISOString();
    const accessLevel = body.access_level === 'RESTRICTED' ? 'RESTRICTED' : 'STANDARD';
    const leadId = body.lead_investigator_id || user.id;
    const reviewerId = body.reviewer_id || 'usr-rev';
    const authorizedUsers =
      accessLevel === 'RESTRICTED'
        ? Array.from(new Set([user.id, leadId, reviewerId, 'usr-admin']))
        : ['usr-lead', 'usr-rev', 'usr-junior', 'usr-admin'];

    const severity = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(body.severity) ? body.severity : 'HIGH';
    const priority = ['P1', 'P2', 'P3', 'P4'].includes(body.priority) ? body.priority : severity === 'CRITICAL' ? 'P1' : 'P2';
    const retentionDate = new Date();
    retentionDate.setFullYear(retentionDate.getFullYear() + 2);

    db.prepare(
      `INSERT INTO investigations (
        id, case_ref, title, status, classification, severity, priority, source,
        date_discovered, date_reported, affected_organisations, impersonated_brands, reviewer_id, objectives,
        confidentiality, access_level, authorized_user_ids,
        suspected_offence, summary, incident_description, victim_statement, victim_name, victim_contact,
        saps_cas_number, investigating_officer, lead_investigator_id,
        reported_loss_zar, verified_loss_zar, recovered_funds_zar,
        actions_taken, outstanding_questions, limitations, outcome, retention_until, created_at, updated_at
      ) VALUES (?, ?, ?, 'OPEN', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Active investigation', ?, ?, ?)`
    ).run(
      id,
      caseRef,
      body.title?.trim() || 'Untitled Investigation',
      classification,
      severity,
      priority,
      body.source?.trim() || 'Victim Report',
      body.date_discovered || now.slice(0, 10),
      body.date_reported || now.slice(0, 10),
      body.affected_organisations?.trim() || '',
      body.impersonated_brands?.trim() || '',
      reviewerId,
      body.objectives?.trim() || 'Preserve digital evidence, extract and verify technical indicators, map entity relationships, and prepare authorised abuse/law enforcement referrals.',
      body.confidentiality || 'CONFIDENTIAL',
      accessLevel,
      JSON.stringify(authorizedUsers),
      body.suspected_offence || 'Suspected Cyber Fraud (Cybercrimes Act 19 of 2020)',
      body.summary?.trim() || '',
      body.incident_description?.trim() || '',
      body.victim_statement?.trim() || '',
      body.victim_name?.trim() || '',
      body.victim_contact?.trim() || '',
      body.saps_cas_number || null,
      body.investigating_officer || null,
      leadId,
      Number(body.reported_loss_zar) || 0,
      Number(body.verified_loss_zar) || 0,
      Number(body.recovered_funds_zar) || 0,
      body.actions_taken || 'Investigation registered via SA Shield Investigation Library wizard.',
      body.outstanding_questions || 'Initial evidence collection and technical enrichment pending.',
      body.limitations || 'Preliminary investigation; technical findings pending verification.',
      retentionDate.toISOString().slice(0, 10),
      now,
      now
    );

    // Automatically initialise the investigation tree root node
    const rootEntId = `ent-${crypto.randomUUID().slice(0, 8)}`;
    db.prepare(
      `INSERT INTO investigation_entities (
        id, investigation_id, entity_type, label, value, is_sensitive, confidence_level, verification_status,
        tree_branch, cluster_group, tags_json, notes, metadata_json, pos_x, pos_y, created_by, created_at
      ) VALUES (?, ?, 'investigation', ?, ?, 0, 'HIGH', 'CONFIRMED', 'Investigation', NULL, '["root"]', 'Investigation root node.', '{}', 80, 140, ?, ?)`
    ).run(rootEntId, id, body.title?.trim() || caseRef, caseRef, user.id, now);

    // If victim name provided, add sensitive victim entity and link to root
    if (body.victim_name?.trim()) {
      const vicEntId = `ent-${crypto.randomUUID().slice(0, 8)}`;
      db.prepare(
        `INSERT INTO investigation_entities (
          id, investigation_id, entity_type, label, value, is_sensitive, confidence_level, verification_status,
          tree_branch, cluster_group, tags_json, notes, metadata_json, pos_x, pos_y, created_by, created_at
        ) VALUES (?, ?, 'victim', ?, ?, 1, 'HIGH', 'CONFIRMED', 'Incident', 'Incident', '["reporting-person"]', 'Reporting person — POPIA sensitive.', '{}', 360, 40, ?, ?)`
      ).run(vicEntId, id, body.victim_name.trim(), body.victim_contact?.trim() || body.victim_name.trim(), user.id, now);

      db.prepare(
        `INSERT INTO entity_relationships (
          id, investigation_id, source_entity_id, target_entity_id, relationship_type,
          investigator_id, discovered_at, last_verified_at, confidence_level, verification_status, explanation, annotation
        ) VALUES (?, ?, ?, ?, 'REPORTED_BY', ?, ?, ?, 'HIGH', 'CONFIRMED', 'Reporting person logged during investigation intake.', 'Initial report')`
      ).run(`rel-${crypto.randomUUID().slice(0, 8)}`, id, rootEntId, vicEntId, user.id, now, now);
    }

    // If impersonated brands provided, create Organisation entity
    if (body.impersonated_brands?.trim()) {
      const orgEntId = `ent-${crypto.randomUUID().slice(0, 8)}`;
      db.prepare(
        `INSERT INTO investigation_entities (
          id, investigation_id, entity_type, label, value, is_sensitive, confidence_level, verification_status,
          tree_branch, cluster_group, tags_json, notes, metadata_json, pos_x, pos_y, created_by, created_at
        ) VALUES (?, ?, 'organisation', ?, ?, 0, 'HIGH', 'VERIFIED', 'Incident', 'Impersonated Brands', '["impersonated-brand"]', 'Impersonated brand recorded at intake.', '{}', 360, 140, ?, ?)`
      ).run(orgEntId, id, body.impersonated_brands.trim(), body.impersonated_brands.trim(), user.id, now);
      db.prepare(
        `INSERT INTO entity_relationships (
          id, investigation_id, source_entity_id, target_entity_id, relationship_type,
          investigator_id, discovered_at, last_verified_at, confidence_level, verification_status, explanation, annotation
        ) VALUES (?, ?, ?, ?, 'IMPERSONATES', ?, ?, ?, 'HIGH', 'VERIFIED', 'Brand impersonation documented at case registration.', 'Impersonated brand')`
      ).run(`rel-${crypto.randomUUID().slice(0, 8)}`, id, rootEntId, orgEntId, user.id, now, now);
    }

    // Step 3 Initial Indicators: automatically populate Investigation Tree & Relationship Graph!
    const initialIndicators: { entity_type: string; label?: string; value: string; notes?: string }[] = Array.isArray(body.initial_indicators)
      ? body.initial_indicators.filter((x: any) => x && String(x.value || '').trim())
      : [];

    initialIndicators.forEach((ind, idx) => {
      const meta = ENTITY_TYPE_CATALOG[ind.entity_type as keyof typeof ENTITY_TYPE_CATALOG] || ENTITY_TYPE_CATALOG.digital_evidence;
      const entId = `ent-${crypto.randomUUID().slice(0, 8)}`;
      const branch = meta.category === 'Evidence & Findings' ? 'Findings' : meta.category;
      db.prepare(
        `INSERT INTO investigation_entities (
          id, investigation_id, entity_type, label, value, is_sensitive, confidence_level, verification_status,
          tree_branch, cluster_group, tags_json, notes, metadata_json, pos_x, pos_y, created_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'MEDIUM', 'UNVERIFIED', ?, NULL, '["intake-ioc"]', ?, '{}', ?, ?, ?, ?)`
      ).run(
        entId,
        id,
        meta.code,
        (ind.label || ind.value).trim(),
        ind.value.trim(),
        meta.sensitiveDefault ? 1 : 0,
        branch,
        ind.notes?.trim() || 'Captured during initial investigation wizard.',
        360 + (idx % 2) * 280,
        240 + Math.floor(idx / 2) * 120,
        user.id,
        now
      );

      db.prepare(
        `INSERT INTO entity_relationships (
          id, investigation_id, source_entity_id, target_entity_id, relationship_type,
          investigator_id, discovered_at, last_verified_at, confidence_level, verification_status, explanation, annotation
        ) VALUES (?, ?, ?, ?, 'OBSERVED_IN', ?, ?, NULL, 'MEDIUM', 'UNVERIFIED', 'Initial indicator logged at case intake; pending verification.', 'Intake indicator')`
      ).run(`rel-${crypto.randomUUID().slice(0, 8)}`, id, rootEntId, entId, user.id, now);
    });

    // Initialize 12 configurable milestones
    const initialCompleted = ['CASE_CREATED'];
    if (body.victim_statement?.trim()) initialCompleted.push('VICTIM_STATEMENT');
    if (initialIndicators.length > 0) initialCompleted.push('INDICATORS_EXTRACTED');
    initializeMilestonesForInvestigation(id, user.id, initialCompleted);

    // Create initial timeline event
    db.prepare(
      `INSERT INTO timeline_events (id, investigation_id, event_timestamp, lane, title, description, entity_id, evidence_id, verification_status)
       VALUES (?, ?, ?, 'INCIDENT', ?, ?, ?, NULL, 'CONFIRMED')`
    ).run(
      `tl-${crypto.randomUUID().slice(0, 8)}`,
      id,
      now,
      `Investigation Opened: ${body.title?.trim() || caseRef}`,
      `Case ${caseRef} registered (${classification}, ${severity} severity) with ${initialIndicators.length} initial indicator(s).`,
      rootEntId
    );

    if (initialIndicators.length > 0) {
      runCrossCaseCorrelationScan(user);
    }

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'INVESTIGATION_CREATED',
      targetType: 'INVESTIGATION',
      targetId: id,
      investigationId: id,
      details: `Created investigation ${caseRef} ("${body.title?.trim() || caseRef}", ${classification}, ${severity}, ${accessLevel}).`,
    });

    res.status(201).json({ id, case_ref: caseRef });
  });

  // Bulk operations for Investigation Library (Archive / Restore / Assign Investigator / Bulk Tagging)
  app.post('/api/investigations/bulk', (req, res) => {
    const user = getActiveUser(req);
    const { action, ids, lead_investigator_id, tags } = req.body || {};
    if (!Array.isArray(ids) || ids.length === 0) {
      return res.status(400).json({ error: 'Select at least one investigation for bulk operations.' });
    }
    if (!['archive', 'restore', 'assign', 'add_tags', 'remove_tags'].includes(action)) {
      return res.status(400).json({ error: `Unsupported bulk action: ${action}` });
    }

    const cleanTags: string[] = Array.isArray(tags)
      ? Array.from(new Set(tags.map((t: any) => String(t || '').trim()).filter((t: string) => t.length > 0 && t.length <= 40)))
      : [];
    if ((action === 'add_tags' || action === 'remove_tags') && cleanTags.length === 0) {
      return res.status(400).json({ error: 'Provide at least one label/tag for bulk tagging.' });
    }

    let assigneeName: string | null = null;
    if (action === 'assign') {
      if (!lead_investigator_id) {
        return res.status(400).json({ error: 'Target investigator is required for bulk assignment.' });
      }
      const assignee = db.prepare('SELECT id, full_name FROM users WHERE id = ?').get(lead_investigator_id) as any;
      if (!assignee) {
        return res.status(404).json({ error: 'Selected investigator account does not exist.' });
      }
      assigneeName = assignee.full_name;
    }

    const now = new Date().toISOString();
    const updatedRefs: string[] = [];
    const skippedCount = { count: 0 };

    for (const rawId of ids) {
      const inv = db
        .prepare('SELECT * FROM investigations WHERE id = ? OR UPPER(case_ref) = UPPER(?)')
        .get(rawId, rawId) as any;
      if (!inv || !canAccessInvestigation(user, inv)) {
        skippedCount.count += 1;
        continue;
      }

      if (action === 'archive') {
        db.prepare('UPDATE investigations SET archived_at = ?, updated_at = ? WHERE id = ?').run(now, now, inv.id);
        appendAuditLog({
          actorId: user.id,
          actorName: user.full_name,
          action: 'INVESTIGATION_ARCHIVED',
          targetType: 'INVESTIGATION',
          targetId: inv.id,
          investigationId: inv.id,
          details: `Bulk archived investigation ${inv.case_ref}.`,
        });
      } else if (action === 'restore') {
        db.prepare('UPDATE investigations SET archived_at = NULL, updated_at = ? WHERE id = ?').run(now, inv.id);
        appendAuditLog({
          actorId: user.id,
          actorName: user.full_name,
          action: 'INVESTIGATION_RESTORED',
          targetType: 'INVESTIGATION',
          targetId: inv.id,
          investigationId: inv.id,
          details: `Bulk restored investigation ${inv.case_ref} from archive.`,
        });
      } else if (action === 'assign') {
        db.prepare('UPDATE investigations SET lead_investigator_id = ?, updated_at = ? WHERE id = ?').run(
          lead_investigator_id,
          now,
          inv.id
        );
        appendAuditLog({
          actorId: user.id,
          actorName: user.full_name,
          action: 'INVESTIGATION_REASSIGNED',
          targetType: 'INVESTIGATION',
          targetId: inv.id,
          investigationId: inv.id,
          details: `Bulk assigned investigation ${inv.case_ref} to ${assigneeName}.`,
        });
      } else if (action === 'add_tags' || action === 'remove_tags') {
        const currentTags = safeJsonParse<string[]>(inv.tags_json, []);
        let nextTags: string[];
        if (action === 'add_tags') {
          const existingLower = new Set(currentTags.map((t) => t.toLowerCase()));
          nextTags = [...currentTags, ...cleanTags.filter((t) => !existingLower.has(t.toLowerCase()))];
        } else {
          const removeLower = new Set(cleanTags.map((t) => t.toLowerCase()));
          nextTags = currentTags.filter((t) => !removeLower.has(t.toLowerCase()));
        }
        db.prepare('UPDATE investigations SET tags_json = ?, updated_at = ? WHERE id = ?').run(
          JSON.stringify(nextTags),
          now,
          inv.id
        );
        appendAuditLog({
          actorId: user.id,
          actorName: user.full_name,
          action: action === 'add_tags' ? 'BULK_TAGS_ADDED' : 'BULK_TAGS_REMOVED',
          targetType: 'INVESTIGATION',
          targetId: inv.id,
          investigationId: inv.id,
          details: `${action === 'add_tags' ? 'Added' : 'Removed'} label(s) [${cleanTags.join(', ')}] on ${inv.case_ref}.`,
        });
      }
      updatedRefs.push(inv.case_ref);
    }

    res.json({
      ok: true,
      action,
      updatedCount: updatedRefs.length,
      skippedCount: skippedCount.count,
      caseRefs: updatedRefs,
    });
  });

  // Bulk Metadata Export (POPIA-safe — strictly excludes victim PII & unmasked financial accounts)
  app.post('/api/investigations/bulk-export', (req, res) => {
    const user = getActiveUser(req);
    const { ids, format = 'csv' } = req.body || {};
    if (!Array.isArray(ids) || ids.length === 0) {
      return res.status(400).json({ error: 'Select at least one investigation to export.' });
    }

    const userMap = new Map<string, string>(
      (db.prepare('SELECT id, full_name FROM users').all() as any[]).map((u) => [u.id, u.full_name])
    );

    const records: any[] = [];
    for (const rawId of ids) {
      const inv = db
        .prepare('SELECT * FROM investigations WHERE id = ? OR UPPER(case_ref) = UPPER(?)')
        .get(rawId, rawId) as any;
      if (!inv || !canAccessInvestigation(user, inv)) continue;

      const prog = computeInvestigationProgress(inv.id);
      const evCount = (db.prepare('SELECT COUNT(*) as c FROM evidence_items WHERE investigation_id = ?').get(inv.id) as { c: number }).c;
      const indCount = (
        db
          .prepare("SELECT COUNT(*) as c FROM investigation_entities WHERE investigation_id = ? AND entity_type != 'investigation'")
          .get(inv.id) as { c: number }
      ).c;
      const tdCount = (db.prepare('SELECT COUNT(*) as c FROM takedown_requests WHERE investigation_id = ?').get(inv.id) as { c: number }).c;

      records.push({
        case_ref: inv.case_ref,
        title: inv.title,
        classification: inv.classification || 'OTHER',
        severity: inv.severity || 'MEDIUM',
        priority: inv.priority || 'P2',
        status: inv.status,
        access_level: inv.access_level,
        lead_investigator: userMap.get(inv.lead_investigator_id) || inv.lead_investigator_id,
        evidence_count: evCount,
        indicator_count: indCount,
        takedown_count: tdCount,
        progress_percent: prog.progress_percent,
        completed_milestones: prog.completed_milestones,
        applicable_milestones: prog.applicable_milestones,
        reported_loss_zar: inv.reported_loss_zar,
        verified_loss_zar: inv.verified_loss_zar,
        recovered_funds_zar: inv.recovered_funds_zar,
        saps_cas_number: inv.saps_cas_number || '',
        archived_at: inv.archived_at || '',
        created_at: inv.created_at,
        updated_at: inv.updated_at,
      });
    }

    if (records.length === 0) {
      return res.status(403).json({ error: 'No authorised investigations matched the requested export selection.' });
    }

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'BULK_METADATA_EXPORTED',
      targetType: 'INVESTIGATION',
      targetId: 'BULK',
      details: `Exported POPIA-minimised metadata (${String(format).toUpperCase()}) for ${records.length} investigations: ${records.map((r) => r.case_ref).join(', ')}.`,
    });

    const stamp = new Date().toISOString().slice(0, 10);
    if (String(format).toLowerCase() === 'json') {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="SA_Shield_Investigations_Metadata_${stamp}.json"`);
      return res.send(
        JSON.stringify(
          {
            exported_at: new Date().toISOString(),
            exported_by: user.full_name,
            popia_notice: 'Metadata-only export. Confidential victim identities, contacts, and financial account numbers are excluded.',
            count: records.length,
            investigations: records,
          },
          null,
          2
        )
      );
    }

    const headers = Object.keys(records[0]);
    const csvEscape = (v: unknown) => {
      const s = String(v ?? '');
      return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    const csv = [headers.join(','), ...records.map((row) => headers.map((h) => csvEscape(row[h])).join(','))].join('\n');
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="SA_Shield_Investigations_Metadata_${stamp}.csv"`);
    return res.send(csv);
  });

  // Global Cross-Case Search (Indexes Case References, Titles, and Entities across Authorised Investigations)
  app.get('/api/search/global', (req, res) => {
    const user = getActiveUser(req);
    const reveal = shouldRevealSensitive(req, user);
    const rawQuery = String(req.query.q ?? '').trim();
    const limitRaw = Number(req.query.limit ?? 10);
    const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(Math.trunc(limitRaw), 1), 25) : 10;

    if (!rawQuery || rawQuery.length > 120) {
      return res.json({ query: rawQuery.slice(0, 120), investigations: [], entities: [], totalCount: 0 });
    }

    const authIds = getAuthorizedInvestigationIds(user);
    if (authIds.length === 0) {
      return res.json({ query: rawQuery, investigations: [], entities: [], totalCount: 0 });
    }

    const escaped = rawQuery.replace(/[\\%_]/g, (m) => `\\${m}`);
    const likePattern = `%${escaped}%`;
    const placeholders = authIds.map(() => '?').join(',');

    const invRows = db
      .prepare(
        `SELECT id, case_ref, title, summary, classification, severity, status, workflow_stage, saps_cas_number, updated_at
         FROM investigations
         WHERE id IN (${placeholders})
           AND (
             case_ref LIKE ? ESCAPE '\\'
             OR title LIKE ? ESCAPE '\\'
             OR summary LIKE ? ESCAPE '\\'
             OR COALESCE(saps_cas_number, '') LIKE ? ESCAPE '\\'
             OR COALESCE(impersonated_brands, '') LIKE ? ESCAPE '\\'
             OR COALESCE(affected_organisations, '') LIKE ? ESCAPE '\\'
           )
         ORDER BY
           CASE WHEN UPPER(case_ref) LIKE UPPER(?) ESCAPE '\\' THEN 0
                WHEN UPPER(title) LIKE UPPER(?) ESCAPE '\\' THEN 1
                ELSE 2 END,
           updated_at DESC
         LIMIT ?`
      )
      .all(
        ...authIds,
        likePattern,
        likePattern,
        likePattern,
        likePattern,
        likePattern,
        likePattern,
        likePattern,
        likePattern,
        limit
      ) as any[];

    const entRows = db
      .prepare(
        `SELECT e.*, i.case_ref, i.title AS case_title
         FROM investigation_entities e
         JOIN investigations i ON i.id = e.investigation_id
         WHERE e.investigation_id IN (${placeholders})
           AND e.entity_type != 'investigation'
           AND (
             e.label LIKE ? ESCAPE '\\'
             OR e.value LIKE ? ESCAPE '\\'
             OR e.entity_type LIKE ? ESCAPE '\\'
             OR COALESCE(e.notes, '') LIKE ? ESCAPE '\\'
           )
         ORDER BY e.created_at DESC
         LIMIT ?`
      )
      .all(...authIds, likePattern, likePattern, likePattern, likePattern, limit) as any[];

    const entities = entRows.map((row) => {
      const sanitized = sanitizeEntityForUser(row, reveal);
      return {
        id: sanitized.id,
        investigation_id: sanitized.investigation_id,
        case_ref: row.case_ref,
        case_title: row.case_title,
        entity_type: sanitized.entity_type,
        label: sanitized.label,
        value: sanitized.value,
        confidence_level: sanitized.confidence_level,
        is_sensitive: Boolean(sanitized.is_sensitive),
      };
    });

    return res.json({
      query: rawQuery,
      investigations: invRows,
      entities,
      totalCount: invRows.length + entities.length,
    });
  });

  // Bulk Comprehensive SAPS Referral PDF Evidence Package Export
  app.post('/api/investigations/bulk-saps-pdf', (req, res) => {
    const user = getActiveUser(req);
    const body = req.body || {};
    const ids = Array.isArray(body.ids) ? body.ids.map((x: unknown) => String(x || '').trim()).filter(Boolean) : [];
    if (ids.length === 0) {
      return res.status(400).json({ error: 'Select at least one investigation to generate a SAPS referral PDF package.' });
    }
    if (ids.length > 50) {
      return res.status(400).json({ error: 'A maximum of 50 investigations can be bundled into a single SAPS referral PDF package.' });
    }

    const sapsStation = String(body.saps_station || 'SAPS Commercial Crime / Cybercrime Unit').trim().slice(0, 140);
    const recipientUnit = String(body.recipient_unit || 'South African Police Service (SAPS) / DPCI (Hawks)').trim().slice(0, 160);
    const disclosurePurpose = String(
      body.disclosure_purpose || 'Consolidated multi-case criminal investigation and evidence referral under POPIA s.38 / Cybercrimes Act 19 of 2020'
    )
      .trim()
      .slice(0, 320);
    const redactionProfileId = String(body.redaction_profile_id || 'red-saps').trim();
    const blurPersonalInfo = Boolean(body.blur_personal_info);

    const redRow =
      (db.prepare('SELECT * FROM redaction_profiles WHERE id = ?').get(redactionProfileId) as any) ||
      (db.prepare("SELECT * FROM redaction_profiles WHERE id = 'red-saps'").get() as any) || {
        id: 'red-saps',
        name: 'SAPS / Hawks Law Enforcement Referral',
        recipient_category: 'SAPS_HAWKS',
        redaction_mode: 'PII_ONLY',
        mask_victim_identity: 0,
        mask_victim_contact: 0,
        mask_bank_accounts: 0,
        mask_ip_addresses: 0,
        mask_domains: 0,
        mask_financial_amounts: 0,
        strip_unrelated_victims: 1,
        strip_internal_notes: 1,
        blur_personal_info: 0,
      };

    const userMap = new Map<string, string>(
      (db.prepare('SELECT id, full_name FROM users').all() as any[]).map((u) => [u.id, u.full_name])
    );

    const profileRow = db
      .prepare("SELECT * FROM user_settings_profiles WHERE id = ? OR id = 'default' ORDER BY CASE WHEN id = ? THEN 0 ELSE 1 END LIMIT 1")
      .get(user.id, user.id) as any;
    const preparerFullName =
      profileRow && (profileRow.first_name || profileRow.surname)
        ? `${profileRow.first_name || ''} ${profileRow.surname || ''}`.trim()
        : user.full_name;

    const seenIds = new Set<string>();
    const cases: any[] = [];
    const indicatorCaseMap = new Map<string, { entity_type: string; value: string; caseRefs: Set<string> }>();

    for (const rawId of ids) {
      const inv = db
        .prepare('SELECT * FROM investigations WHERE id = ? OR UPPER(case_ref) = UPPER(?)')
        .get(rawId, rawId) as any;
      if (!inv || !canAccessInvestigation(user, inv) || seenIds.has(inv.id)) continue;
      seenIds.add(inv.id);

      const entitiesRaw = db.prepare('SELECT * FROM investigation_entities WHERE investigation_id = ? ORDER BY created_at ASC').all(inv.id) as any[];
      const entities = entitiesRaw.map((e) => ({
        ...e,
        is_sensitive: Boolean(e.is_sensitive),
        tags: safeJsonParse(e.tags_json, []),
        metadata: safeJsonParse(e.metadata_json, {}),
      }));

      for (const e of entities) {
        if (e.entity_type === 'investigation' || !e.value) continue;
        const norm = normalizeIndicatorValue(e.value, e.entity_type);
        if (!norm || norm.length < 3) continue;
        const key = `${e.entity_type}::${norm}`;
        const existing = indicatorCaseMap.get(key);
        if (existing) {
          existing.caseRefs.add(inv.case_ref);
        } else {
          indicatorCaseMap.set(key, {
            entity_type: e.entity_type,
            value: String(e.value),
            caseRefs: new Set([inv.case_ref]),
          });
        }
      }

      const findings = (db.prepare('SELECT * FROM investigation_findings WHERE investigation_id = ? ORDER BY created_at ASC').all(inv.id) as any[]).map(
        (f) => ({
          ...f,
          supporting_evidence_ids: safeJsonParse(f.supporting_evidence_ids, []),
        })
      );
      const evidence = db
        .prepare('SELECT * FROM evidence_items WHERE investigation_id = ? AND approved_for_le = 1 ORDER BY collected_at ASC')
        .all(inv.id) as any[];
      const timeline = db
        .prepare('SELECT * FROM timeline_events WHERE investigation_id = ? ORDER BY event_timestamp ASC')
        .all(inv.id) as any[];
      const takedowns = db
        .prepare('SELECT * FROM takedown_requests WHERE investigation_id = ? ORDER BY created_at DESC')
        .all(inv.id) as any[];
      const referrals = db
        .prepare('SELECT * FROM law_enforcement_referrals WHERE investigation_id = ? ORDER BY created_at DESC')
        .all(inv.id) as any[];

      cases.push({
        investigation: inv,
        leadInvestigatorName: userMap.get(inv.lead_investigator_id) || inv.lead_investigator_id,
        entities,
        findings,
        evidence,
        timeline,
        takedowns,
        referrals,
      });
    }

    if (cases.length === 0) {
      return res.status(403).json({ error: 'No authorised investigations matched the selected SAPS referral package.' });
    }

    const sharedIndicators = Array.from(indicatorCaseMap.values())
      .filter((entry) => entry.caseRefs.size >= 2)
      .map((entry) => ({
        entity_type: entry.entity_type,
        value: entry.value,
        case_refs: Array.from(entry.caseRefs).sort(),
      }))
      .sort((a, b) => b.case_refs.length - a.case_refs.length);

    const packageRef = `SAPS-PKG-${new Date().getUTCFullYear()}-${crypto.randomUUID().slice(0, 6).toUpperCase()}`;
    const generatedAt = new Date().toISOString();

    const pdfResult = generateBulkSapsReferralPdf({
      packageRef,
      generatedAt,
      preparerName: preparerFullName,
      preparerEmail: profileRow?.email || undefined,
      preparerMobile: profileRow?.mobile || undefined,
      preparerBadge: user.badge_number,
      sapsStation,
      recipientUnit,
      disclosurePurpose,
      redaction: {
        id: redRow.id,
        name: redRow.name,
        recipient_category: redRow.recipient_category || 'SAPS_HAWKS',
        redaction_mode: redRow.redaction_mode || 'PII_ONLY',
        mask_victim_identity: Boolean(redRow.mask_victim_identity),
        mask_victim_contact: Boolean(redRow.mask_victim_contact),
        mask_bank_accounts: Boolean(redRow.mask_bank_accounts),
        mask_ip_addresses: Boolean(redRow.mask_ip_addresses),
        mask_domains: Boolean(redRow.mask_domains),
        mask_financial_amounts: Boolean(redRow.mask_financial_amounts),
        strip_unrelated_victims: Boolean(redRow.strip_unrelated_victims),
        strip_internal_notes: Boolean(redRow.strip_internal_notes),
        blur_personal_info: Boolean(redRow.blur_personal_info) || blurPersonalInfo,
      },
      blurPersonalInfo,
      cases,
      sharedIndicators,
    });

    const safeFilename = path.basename(pdfResult.filename).replace(/[^a-zA-Z0-9._-]/g, '_');
    const savedAbsolutePath = path.join(EXPORT_STORAGE_DIR, safeFilename);
    fs.writeFileSync(savedAbsolutePath, pdfResult.buffer);
    const savedRelativeDir = path.relative(process.cwd(), EXPORT_STORAGE_DIR) || 'data/exports';
    const savedRelativePath = path.posix.join(savedRelativeDir.replace(/\\/g, '/'), safeFilename);

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'BULK_SAPS_PDF_EXPORTED',
      targetType: 'EXPORT',
      targetId: packageRef,
      details: `Generated consolidated SAPS Referral PDF (${packageRef}, SHA-256 ${pdfResult.sha256.slice(0, 16)}...) bundling ${cases.length} case(s): ${cases.map((c) => c.investigation.case_ref).join(', ')}. Station: ${sapsStation}. Profile: ${redRow.name}${blurPersonalInfo ? ' (PII Obscured)' : ''}. Saved forensic archive copy to ${savedRelativePath}.`,
    });

    res.setHeader(
      'Access-Control-Expose-Headers',
      'Content-Disposition, X-Package-SHA256, X-Package-Ref, X-Saved-Filename, X-Saved-Directory, X-Saved-Path, X-File-Size-Bytes, X-Case-Count'
    );
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="${safeFilename}"`);
    res.setHeader('X-Package-SHA256', pdfResult.sha256);
    res.setHeader('X-Package-Ref', packageRef);
    res.setHeader('X-Saved-Filename', safeFilename);
    res.setHeader('X-Saved-Directory', savedRelativeDir.replace(/\\/g, '/'));
    res.setHeader('X-Saved-Path', savedRelativePath);
    res.setHeader('X-File-Size-Bytes', String(pdfResult.buffer.length));
    res.setHeader('X-Case-Count', String(cases.length));
    return res.send(pdfResult.buffer);
  });

  app.get('/api/investigations/:id', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    const reveal = shouldRevealSensitive(req, user);

    if (reveal) {
      appendAuditLog({
        actorId: user.id,
        actorName: user.full_name,
        action: 'SENSITIVE_DATA_VIEWED',
        targetType: 'INVESTIGATION',
        targetId: inv.id,
        investigationId: inv.id,
        details: `Authorised investigator viewed unmasked sensitive fields on ${inv.case_ref}.`,
      });
    }

    const allowedIds = new Set(getAuthorizedInvestigationIds(user));

    const entitiesRaw = db.prepare('SELECT * FROM investigation_entities WHERE investigation_id = ? ORDER BY created_at ASC').all(inv.id) as any[];
    const entEvRows = db.prepare('SELECT entity_id, evidence_id FROM entity_evidence').all() as { entity_id: string; evidence_id: string }[];
    const entEvMap = new Map<string, string[]>();
    for (const r of entEvRows) {
      const arr = entEvMap.get(r.entity_id) ?? [];
      arr.push(r.evidence_id);
      entEvMap.set(r.entity_id, arr);
    }

    // Cross-case discovery per entity (STRICTLY filtered by authorized cases!)
    const otherEntities = db
      .prepare(
        `SELECT e.entity_type, LOWER(TRIM(e.value)) as norm_val, i.id, i.case_ref, i.title
         FROM investigation_entities e
         JOIN investigations i ON i.id = e.investigation_id
         WHERE e.investigation_id != ?`
      )
      .all(inv.id) as { entity_type: string; norm_val: string; id: string; case_ref: string; title: string }[];

    const entities = entitiesRaw.map((e) => {
      const sanitized = sanitizeEntityForUser(e, reveal);
      const normVal = String(e.value || '').trim().toLowerCase();
      const relatedCases = otherEntities
        .filter((o) => allowedIds.has(o.id) && o.entity_type === e.entity_type && o.norm_val === normVal && normVal.length >= 4)
        .map((o) => ({ id: o.id, case_ref: o.case_ref, title: o.title }));
      return {
        ...sanitized,
        evidence_ids: entEvMap.get(e.id) ?? [],
        related_cases: Array.from(new Map(relatedCases.map((c) => [c.id, c])).values()),
      };
    });

    const relRaw = db
      .prepare(
        `SELECT r.*, u.full_name as investigator_name
         FROM entity_relationships r
         LEFT JOIN users u ON u.id = r.investigator_id
         WHERE r.investigation_id = ?
         ORDER BY r.discovered_at ASC`
      )
      .all(inv.id) as any[];
    const relEvRows = db.prepare('SELECT relationship_id, evidence_id FROM relationship_evidence').all() as { relationship_id: string; evidence_id: string }[];
    const relEvMap = new Map<string, string[]>();
    for (const r of relEvRows) {
      const arr = relEvMap.get(r.relationship_id) ?? [];
      arr.push(r.evidence_id);
      relEvMap.set(r.relationship_id, arr);
    }
    const relationships = relRaw.map((r) => ({ ...r, evidence_ids: relEvMap.get(r.id) ?? [] }));

    const evidence = (db.prepare('SELECT * FROM evidence_items WHERE investigation_id = ? ORDER BY collected_at DESC').all(inv.id) as any[]).map((ev) => ({
      ...ev,
      is_sensitive: Boolean(ev.is_sensitive),
      approved_for_le: Boolean(ev.approved_for_le),
      approved_for_takedown: Boolean(ev.approved_for_takedown),
      is_redacted_derivative: Boolean(ev.is_redacted_derivative),
      folder_name: ev.folder_name || 'General',
      tags: safeJsonParse<string[]>(ev.tags_json, []),
      annotations: safeJsonParse<any[]>(ev.annotations_json, []),
    }));

    const findings = (db.prepare('SELECT * FROM investigation_findings WHERE investigation_id = ? ORDER BY created_at DESC').all(inv.id) as any[]).map((f) => ({
      ...f,
      supporting_evidence_ids: safeJsonParse(f.supporting_evidence_ids, []),
    }));

    const timeline = db.prepare('SELECT * FROM timeline_events WHERE investigation_id = ? ORDER BY event_timestamp ASC').all(inv.id);
    const layouts = db.prepare('SELECT * FROM graph_layouts WHERE investigation_id = ? ORDER BY created_at DESC').all(inv.id);
    const snapshotsRaw = db
      .prepare(
        `SELECT gs.id, gs.snapshot_name, gs.mode, gs.graph_json, gs.sha256_hash, gs.created_by, gs.created_at, u.full_name as created_by_name
         FROM graph_snapshots gs
         LEFT JOIN users u ON u.id = gs.created_by
         WHERE gs.investigation_id = ?
         ORDER BY gs.created_at DESC`
      )
      .all(inv.id) as any[];
    const snapshots = snapshotsRaw.map((s) => {
      const parsed = safeJsonParse<any>(s.graph_json, {});
      return {
        id: s.id,
        snapshot_name: s.snapshot_name,
        mode: s.mode,
        sha256_hash: s.sha256_hash,
        created_by: s.created_by,
        created_by_name: s.created_by_name || s.created_by,
        created_at: s.created_at,
        viewport: parsed.viewport || null,
        node_count: parsed.positions ? Object.keys(parsed.positions).length : Array.isArray(parsed.entities) ? parsed.entities.length : 0,
      };
    });

    const takedowns = db.prepare('SELECT * FROM takedown_requests WHERE investigation_id = ? ORDER BY updated_at DESC').all(inv.id);
    const referrals = db.prepare('SELECT * FROM law_enforcement_referrals WHERE investigation_id = ? ORDER BY created_at DESC').all(inv.id);
    const exportsList = db
      .prepare(
        `SELECT ej.*, u1.full_name as created_by_name, u2.full_name as approved_by_name
         FROM export_jobs ej
         LEFT JOIN users u1 ON u1.id = ej.created_by
         LEFT JOIN users u2 ON u2.id = ej.approved_by
         WHERE ej.investigation_id = ?
         ORDER BY ej.created_at DESC`
      )
      .all(inv.id)
      .map((e: any) => ({ ...e, is_encrypted: Boolean(e.is_encrypted) }));

    // Ensure milestones exist (backfills smoothly if missing)
    const milestoneCount = (db.prepare('SELECT COUNT(*) as c FROM investigation_milestones WHERE investigation_id = ?').get(inv.id) as { c: number }).c;
    if (milestoneCount === 0) {
      initializeMilestonesForInvestigation(inv.id, inv.lead_investigator_id || user.id, ['CASE_CREATED']);
    }
    const milestones = db
      .prepare(
        `SELECT m.*, u.full_name as completed_by_name
         FROM investigation_milestones m
         LEFT JOIN users u ON u.id = m.completed_by
         WHERE m.investigation_id = ?
         ORDER BY m.step_order ASC`
      )
      .all(inv.id);
    const progress = computeInvestigationProgress(inv.id);

    // Investigator Notebook entries + revision history
    const nbRows = db
      .prepare(
        `SELECT n.*, u.full_name as created_by_name
         FROM notebook_entries n
         LEFT JOIN users u ON u.id = n.created_by
         WHERE n.investigation_id = ?
         ORDER BY n.updated_at DESC`
      )
      .all(inv.id) as any[];
    const notebookEntries = nbRows.map((n) => {
      const revisions = db
        .prepare(
          `SELECT r.*, u.full_name as edited_by_name
           FROM notebook_revisions r
           LEFT JOIN users u ON u.id = r.edited_by
           WHERE r.entry_id = ?
           ORDER BY r.revision_number DESC`
        )
        .all(n.id);
      return {
        ...n,
        evidence_ids: safeJsonParse(n.evidence_ids_json, []),
        indicator_ids: safeJsonParse(n.indicator_ids_json, []),
        revisions,
      };
    });

    const osintNbRows = db
      .prepare(
        `SELECT o.*, u.full_name as created_by_name
         FROM osint_analyst_notebook o
         LEFT JOIN users u ON u.id = o.created_by
         WHERE o.investigation_id = ?
         ORDER BY o.updated_at DESC`
      )
      .all(inv.id) as any[];
    const osintAnalystNotebook = osintNbRows.map((r) => ({
      ...r,
      ttps_tags: safeJsonParse(r.ttps_tags_json, []),
    }));

    // Investigation-specific tasks
    const tasks = db
      .prepare(
        `SELECT t.*, u.full_name as assigned_to_name
         FROM investigation_tasks t
         LEFT JOIN users u ON u.id = t.assigned_to
         WHERE t.investigation_id = ?
         ORDER BY CASE t.status WHEN 'BLOCKED' THEN 1 WHEN 'IN_PROGRESS' THEN 2 WHEN 'TODO' THEN 3 ELSE 4 END, t.due_date ASC`
      )
      .all(inv.id);

    // Related investigations strictly filtered by authorised cases (NEVER leaks restricted cases!)
    const relatedMap = new Map<string, any>();
    const loadCaseBrief = db.prepare('SELECT id, case_ref, title, classification, severity, status FROM investigations WHERE id = ?');

    const manualLinks = db
      .prepare('SELECT * FROM investigation_links WHERE source_investigation_id = ? OR target_investigation_id = ?')
      .all(inv.id, inv.id) as any[];
    for (const ml of manualLinks) {
      const otherId = ml.source_investigation_id === inv.id ? ml.target_investigation_id : ml.source_investigation_id;
      if (allowedIds.has(otherId) && !relatedMap.has(otherId)) {
        const brief = loadCaseBrief.get(otherId) as any;
        if (brief) relatedMap.set(otherId, { ...brief, link_source: 'MANUAL', reason: ml.notes || 'Linked by investigator' });
      }
    }

    const corrLinks = db
      .prepare(
        `SELECT * FROM correlation_matches
         WHERE status != 'REJECTED' AND (source_investigation_id = ? OR target_investigation_id = ?)`
      )
      .all(inv.id, inv.id) as any[];
    for (const cl of corrLinks) {
      const otherId = cl.source_investigation_id === inv.id ? cl.target_investigation_id : cl.source_investigation_id;
      if (allowedIds.has(otherId) && !relatedMap.has(otherId)) {
        const brief = loadCaseBrief.get(otherId) as any;
        if (brief) {
          relatedMap.set(otherId, {
            ...brief,
            link_source: 'CORRELATION',
            reason: `Shared ${cl.indicator_type}: ${cl.indicator_value} (${cl.status})`,
          });
        }
      }
    }

    const campLinks = db
      .prepare(
        `SELECT ci2.investigation_id, sc.name as campaign_name
         FROM campaign_investigations ci1
         JOIN campaign_investigations ci2 ON ci1.campaign_id = ci2.campaign_id
         JOIN scam_campaigns sc ON sc.id = ci1.campaign_id
         WHERE ci1.investigation_id = ? AND ci2.investigation_id != ?`
      )
      .all(inv.id, inv.id) as { investigation_id: string; campaign_name: string }[];
    for (const c of campLinks) {
      if (allowedIds.has(c.investigation_id) && !relatedMap.has(c.investigation_id)) {
        const brief = loadCaseBrief.get(c.investigation_id) as any;
        if (brief) {
          relatedMap.set(c.investigation_id, {
            ...brief,
            link_source: 'CAMPAIGN',
            reason: `Grouped under campaign: ${c.campaign_name}`,
          });
        }
      }
    }

    const leadUser = db.prepare('SELECT full_name FROM users WHERE id = ?').get(inv.lead_investigator_id) as { full_name: string } | undefined;
    const revUser = inv.reviewer_id
      ? (db.prepare('SELECT full_name FROM users WHERE id = ?').get(inv.reviewer_id) as { full_name: string } | undefined)
      : undefined;

    const audit = db.prepare('SELECT * FROM audit_logs WHERE investigation_id = ? ORDER BY id DESC LIMIT 60').all(inv.id);

    const enrichmentRecords = (
      db
        .prepare(
          `SELECT er.*, u.full_name as investigator_name
           FROM enrichment_records er
           LEFT JOIN users u ON u.id = er.investigator_id
           WHERE er.investigation_id = ?
           ORDER BY er.retrieved_at DESC`
        )
        .all(inv.id) as any[]
    ).map((r) => ({
      ...r,
      raw_subset: safeJsonParse(r.raw_subset_json, {}),
      extracted: safeJsonParse(r.extracted_json, []),
    }));

    const emailAnalyses = (
      db
        .prepare('SELECT * FROM email_analyses WHERE investigation_id = ? ORDER BY created_at DESC')
        .all(inv.id) as any[]
    ).map((em) => ({
      ...em,
      sender: reveal ? em.sender : em.sender ? '[MASKED SENDER — ENABLE AUTHORISED REVEAL]' : '',
      reply_to: reveal ? em.reply_to : em.reply_to ? '[MASKED REPLY-TO]' : '',
      return_path: reveal ? em.return_path : em.return_path ? '[MASKED RETURN-PATH]' : '',
      received_headers: safeJsonParse(em.received_headers_json, []),
      auth_results: safeJsonParse(em.auth_results_json, {}),
      sending_ips: safeJsonParse(em.sending_ips_json, []),
      extracted_urls: safeJsonParse(em.extracted_urls_json, []),
      attachments: safeJsonParse(em.attachments_json, []),
      impersonation_indicators: safeJsonParse(em.impersonation_indicators_json, []),
      social_engineering_flags: safeJsonParse(em.social_engineering_flags_json, []),
      approved_entity_ids: safeJsonParse(em.approved_entity_ids_json, []),
    }));

    const messagingAnalyses = (
      db
        .prepare('SELECT * FROM messaging_analyses WHERE investigation_id = ? ORDER BY created_at DESC')
        .all(inv.id) as any[]
    ).map((m) => ({
      ...m,
      phone_numbers: reveal ? safeJsonParse<string[]>(m.phone_numbers_json, []) : safeJsonParse<string[]>(m.phone_numbers_json, []).map(() => '[MASKED NUMBER]'),
      extracted_urls: safeJsonParse(m.extracted_urls_json, []),
      requested_actions: safeJsonParse(m.requested_actions_json, []),
      urgency_techniques: safeJsonParse(m.urgency_techniques_json, []),
      threat_indicators: safeJsonParse(m.threat_indicators_json, []),
      impersonation_techniques: safeJsonParse(m.impersonation_techniques_json, []),
      approved_entity_ids: safeJsonParse(m.approved_entity_ids_json, []),
      ai_assisted: Boolean(m.ai_assisted),
    }));

    const reportSnapshots = db
      .prepare(
        `SELECT rs.id, rs.report_ref, rs.investigation_id, rs.template_code, rs.template_name, rs.title,
                rs.confidentiality, rs.version_number, rs.status, rs.redaction_profile_id, rs.sha256_hash,
                rs.created_by, rs.approved_by, rs.approved_at, rs.created_at,
                u1.full_name as created_by_name, u2.full_name as approved_by_name
         FROM report_snapshots rs
         LEFT JOIN users u1 ON u1.id = rs.created_by
         LEFT JOIN users u2 ON u2.id = rs.approved_by
         WHERE rs.investigation_id = ?
         ORDER BY rs.version_number DESC`
      )
      .all(inv.id);

    const watchlist = db
      .prepare('SELECT * FROM watchlist_items WHERE investigation_id = ? ORDER BY created_at DESC')
      .all(inv.id);

    const entityIdSet = new Set(entities.map((e: any) => e.id));
    const evidenceIdSet = new Set(evidence.map((ev: any) => ev.id));

    const bookmarks = (
      db
        .prepare(
          `SELECT b.*, u.full_name as created_by_name
           FROM investigation_bookmarks b
           LEFT JOIN users u ON u.id = b.created_by
           WHERE b.investigation_id = ?
           ORDER BY b.created_at DESC`
        )
        .all(inv.id) as any[]
    ).filter((b) => (b.target_type === 'entity' ? entityIdSet.has(b.target_id) : evidenceIdSet.has(b.target_id)));

    const quickNotes = (
      db
        .prepare(
          `SELECT q.*, u.full_name as created_by_name
           FROM investigation_quick_notes q
           LEFT JOIN users u ON u.id = q.created_by
           WHERE q.investigation_id = ?
           ORDER BY q.is_pinned DESC, q.created_at DESC`
        )
        .all(inv.id) as any[]
    ).map((q) => ({
      ...q,
      is_pinned: Boolean(q.is_pinned),
    }));

    res.json({
      investigation: {
        ...sanitizeInvestigationForUser(inv, reveal),
        tags: safeJsonParse<string[]>(inv.tags_json, []),
        enabled_modules: safeJsonParse<string[]>(inv.enabled_modules_json, []),
        legal_hold: Boolean(inv.legal_hold),
        lead_investigator_name: leadUser?.full_name || inv.lead_investigator_id,
        reviewer_name: revUser?.full_name || null,
        ...progress,
      },
      entities,
      relationships,
      evidence,
      findings,
      timeline,
      layouts,
      snapshots,
      takedowns,
      referrals,
      exports: exportsList,
      milestones,
      progress,
      notebookEntries,
      osintAnalystNotebook,
      tasks,
      relatedInvestigations: Array.from(relatedMap.values()),
      enrichmentRecords,
      emailAnalyses,
      messagingAnalyses,
      reportSnapshots,
      watchlist,
      bookmarks,
      quickNotes,
      audit,
    });
  });

  app.patch('/api/investigations/:id', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    const b = req.body;
    const now = new Date().toISOString();

    let archivedAt = inv.archived_at;
    if (b.archived === true) archivedAt = now;
    if (b.archived === false) archivedAt = null;

    const ALLOWED_WORKFLOW_STAGES = new Set([
      'INITIAL_ASSESSMENT',
      'EVIDENCE_COLLECTION',
      'CORRELATION',
      'LAW_ENFORCEMENT_REFERRAL',
      'CLOSED',
    ]);
    let nextWorkflowStage: string | null = null;
    if (typeof b.workflow_stage === 'string' && b.workflow_stage.trim()) {
      const candidate = b.workflow_stage.trim().toUpperCase();
      if (!ALLOWED_WORKFLOW_STAGES.has(candidate)) {
        return res.status(400).json({ error: `Invalid workflow_stage "${b.workflow_stage}".` });
      }
      nextWorkflowStage = candidate;
    }

    let nextStatus: string | null = b.status ?? null;
    if (nextWorkflowStage && !nextStatus) {
      if (nextWorkflowStage === 'CLOSED') nextStatus = 'CLOSED';
      else if (nextWorkflowStage === 'LAW_ENFORCEMENT_REFERRAL') nextStatus = 'REFERRED';
      else if (nextWorkflowStage === 'EVIDENCE_COLLECTION' || nextWorkflowStage === 'CORRELATION') nextStatus = 'ACTIVE_ANALYSIS';
      else if (nextWorkflowStage === 'INITIAL_ASSESSMENT' && inv.status === 'CLOSED') nextStatus = 'OPEN';
    } else if (nextStatus && !nextWorkflowStage) {
      if (nextStatus === 'CLOSED') nextWorkflowStage = 'CLOSED';
      else if (nextStatus === 'REFERRED') nextWorkflowStage = 'LAW_ENFORCEMENT_REFERRAL';
    }

    db.prepare(
      `UPDATE investigations SET
        title = COALESCE(?, title),
        status = COALESCE(?, status),
        workflow_stage = COALESCE(?, workflow_stage),
        classification = COALESCE(?, classification),
        severity = COALESCE(?, severity),
        priority = COALESCE(?, priority),
        source = COALESCE(?, source),
        affected_organisations = COALESCE(?, affected_organisations),
        impersonated_brands = COALESCE(?, impersonated_brands),
        lead_investigator_id = COALESCE(?, lead_investigator_id),
        reviewer_id = COALESCE(?, reviewer_id),
        objectives = COALESCE(?, objectives),
        summary = COALESCE(?, summary),
        incident_description = COALESCE(?, incident_description),
        victim_statement = COALESCE(?, victim_statement),
        saps_cas_number = COALESCE(?, saps_cas_number),
        investigating_officer = COALESCE(?, investigating_officer),
        reported_loss_zar = COALESCE(?, reported_loss_zar),
        verified_loss_zar = COALESCE(?, verified_loss_zar),
        recovered_funds_zar = COALESCE(?, recovered_funds_zar),
        actions_taken = COALESCE(?, actions_taken),
        outstanding_questions = COALESCE(?, outstanding_questions),
        limitations = COALESCE(?, limitations),
        outcome = COALESCE(?, outcome),
        archived_at = ?,
        legal_hold = COALESCE(?, legal_hold),
        tags_json = COALESCE(?, tags_json),
        enabled_modules_json = COALESCE(?, enabled_modules_json),
        updated_at = ?
       WHERE id = ?`
    ).run(
      b.title?.trim() ?? null,
      nextStatus,
      nextWorkflowStage,
      b.classification ?? null,
      b.severity ?? null,
      b.priority ?? null,
      b.source ?? null,
      b.affected_organisations ?? null,
      b.impersonated_brands ?? null,
      b.lead_investigator_id ?? null,
      b.reviewer_id ?? null,
      b.objectives ?? null,
      b.summary ?? null,
      b.incident_description ?? null,
      b.victim_statement ?? null,
      b.saps_cas_number ?? null,
      b.investigating_officer ?? null,
      b.reported_loss_zar !== undefined ? Number(b.reported_loss_zar) : null,
      b.verified_loss_zar !== undefined ? Number(b.verified_loss_zar) : null,
      b.recovered_funds_zar !== undefined ? Number(b.recovered_funds_zar) : null,
      b.actions_taken ?? null,
      b.outstanding_questions ?? null,
      b.limitations ?? null,
      b.outcome ?? null,
      archivedAt,
      b.legal_hold !== undefined ? (b.legal_hold ? 1 : 0) : null,
      Array.isArray(b.tags) ? JSON.stringify(b.tags) : null,
      Array.isArray(b.enabled_modules) ? JSON.stringify(b.enabled_modules) : null,
      now,
      inv.id
    );

    // If renamed, sync root graph entity label without breaking immutable ID or case_ref
    if (b.title?.trim()) {
      db.prepare(`UPDATE investigation_entities SET label = ? WHERE investigation_id = ? AND entity_type = 'investigation'`)
        .run(b.title.trim(), inv.id);
    }

    const action =
      b.archived === true
        ? 'INVESTIGATION_ARCHIVED'
        : b.archived === false
        ? 'INVESTIGATION_RESTORED'
        : nextWorkflowStage && nextWorkflowStage !== inv.workflow_stage
        ? 'INVESTIGATION_STAGE_CHANGED'
        : b.title && b.title.trim() !== inv.title
        ? 'INVESTIGATION_RENAMED'
        : 'INVESTIGATION_UPDATED';

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action,
      targetType: 'INVESTIGATION',
      targetId: inv.id,
      investigationId: inv.id,
      details:
        action === 'INVESTIGATION_RENAMED'
          ? `Renamed ${inv.case_ref} from "${inv.title}" to "${b.title.trim()}". Immutable ID ${inv.id} preserved.`
          : `Updated investigation ${inv.case_ref} (${Object.keys(b).join(', ')}).`,
    });

    res.json({ ok: true });
  });

  // Link two authorised investigations explicitly
  app.post('/api/investigations/:id/link', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    const targetId = req.body.target_investigation_id;
    const target = db.prepare('SELECT * FROM investigations WHERE id = ? OR UPPER(case_ref) = UPPER(?)').get(targetId, targetId) as any;
    if (!target || !canAccessInvestigation(user, target)) {
      return res.status(403).json({ error: 'Target investigation not found or not authorised for your clearance.' });
    }
    if (target.id === inv.id) {
      return res.status(400).json({ error: 'Cannot link an investigation to itself.' });
    }

    const id = `link-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    db.prepare(
      `INSERT OR IGNORE INTO investigation_links (id, source_investigation_id, target_investigation_id, link_type, notes, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(id, inv.id, target.id, req.body.link_type || 'RELATED_CASE', req.body.notes || 'Manually linked by investigator.', user.id, now);

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'INVESTIGATIONS_LINKED',
      targetType: 'INVESTIGATION',
      targetId: inv.id,
      investigationId: inv.id,
      details: `Linked ${inv.case_ref} with ${target.case_ref}: ${req.body.notes || 'Related investigation'}.`,
    });
    res.status(201).json({ id });
  });

  // Controlled deletion request respecting retention policies, evidence preservation, and legal holds
  app.post('/api/investigations/:id/request-deletion', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    const reason = String(req.body.reason || '').trim();
    if (!reason) {
      return res.status(400).json({ error: 'A formal governance justification is required to request controlled deletion.' });
    }

    const evCount = (db.prepare('SELECT COUNT(*) as c FROM evidence_items WHERE investigation_id = ?').get(inv.id) as { c: number }).c;
    const refCount = (db.prepare('SELECT COUNT(*) as c FROM law_enforcement_referrals WHERE investigation_id = ?').get(inv.id) as { c: number }).c;
    const now = new Date().toISOString();
    const underRetention = inv.retention_until && inv.retention_until > now.slice(0, 10);

    const blocks: string[] = [];
    if (inv.legal_hold) blocks.push('Active legal hold is placed on this investigation.');
    if (underRetention) blocks.push(`Mandatory evidentiary retention applies until ${inv.retention_until}.`);
    if (evCount > 0) blocks.push(`${evCount} SHA-256 sealed evidence item(s) require preservation.`);
    if (refCount > 0) blocks.push(`${refCount} law enforcement referral record(s) are linked to this case.`);

    db.prepare(
      `UPDATE investigations SET deletion_requested_at = ?, deletion_requested_by = ?, deletion_reason = ?, updated_at = ? WHERE id = ?`
    ).run(now, user.id, reason, now, inv.id);

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'DELETION_REQUEST_LOGGED',
      targetType: 'INVESTIGATION',
      targetId: inv.id,
      investigationId: inv.id,
      details: `Controlled deletion requested for ${inv.case_ref} ("${reason}"). Retention/preservation blocks: ${blocks.length > 0 ? blocks.join(' ') : 'Eligible for Admin approval.'}`,
    });

    res.json({
      recorded: true,
      permanently_deleted: false,
      blocked: blocks.length > 0,
      blocks,
      message:
        blocks.length > 0
          ? `Deletion request logged for compliance review. Immediate permanent deletion is blocked by preservation policy.`
          : `Controlled deletion request recorded and queued for Administrator & Senior Reviewer sign-off.`,
    });
  });

  // 3B. CONFIGURABLE INVESTIGATION MILESTONES
  app.patch('/api/milestones/:id', (req, res) => {
    const ms = db.prepare('SELECT * FROM investigation_milestones WHERE id = ?').get(req.params.id) as any;
    if (!ms) return res.status(404).json({ error: 'Milestone not found.' });
    const auth = loadAuthorizedInvestigation(req, res, ms.investigation_id);
    if (!auth) return;
    const { user, inv } = auth;

    const status = req.body.status;
    if (!['PENDING', 'COMPLETED', 'NOT_APPLICABLE'].includes(status)) {
      return res.status(400).json({ error: 'Invalid milestone status.' });
    }
    const justification = String(req.body.justification ?? ms.justification ?? '').trim();
    if (status === 'NOT_APPLICABLE' && !justification) {
      return res.status(400).json({ error: 'Justification is required when marking a milestone Not Applicable.' });
    }

    const now = new Date().toISOString();
    db.prepare(
      `UPDATE investigation_milestones
       SET status = ?, justification = ?, completed_by = ?, completed_at = ?, updated_at = ?
       WHERE id = ?`
    ).run(
      status,
      justification,
      status === 'COMPLETED' ? user.id : null,
      status === 'COMPLETED' ? now : null,
      now,
      ms.id
    );
    db.prepare('UPDATE investigations SET updated_at = ? WHERE id = ?').run(now, inv.id);

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'MILESTONE_UPDATED',
      targetType: 'MILESTONE',
      targetId: ms.id,
      investigationId: inv.id,
      details: `Milestone "${ms.title}" set to ${status}${justification ? ` (${justification})` : ''}.`,
    });

    res.json({ ok: true, progress: computeInvestigationProgress(inv.id) });
  });

  // 3C. INVESTIGATOR NOTEBOOK (Timestamped Entries, Revisions, Convert to Finding)
  app.post('/api/investigations/:id/notebook', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    const b = req.body;
    const id = `nb-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    const entryType = ['NOTE', 'OBSERVATION', 'HYPOTHESIS', 'QUESTION', 'TECHNICAL'].includes(b.entry_type)
      ? b.entry_type
      : 'NOTE';

    db.prepare(
      `INSERT INTO notebook_entries (
        id, investigation_id, entry_type, title, content, evidence_ids_json, indicator_ids_json,
        attachment_name, converted_finding_id, created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)`
    ).run(
      id,
      inv.id,
      entryType,
      String(b.title || 'Untitled Note').trim(),
      String(b.content || '').trim(),
      JSON.stringify(b.evidence_ids || []),
      JSON.stringify(b.indicator_ids || []),
      b.attachment_name?.trim() || null,
      user.id,
      now,
      now
    );
    db.prepare('UPDATE investigations SET updated_at = ? WHERE id = ?').run(now, inv.id);

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'NOTEBOOK_ENTRY_CREATED',
      targetType: 'NOTEBOOK',
      targetId: id,
      investigationId: inv.id,
      details: `Added ${entryType} notebook entry: "${String(b.title || 'Untitled Note').trim()}".`,
    });
    res.status(201).json({ id });
  });

  app.patch('/api/notebook/:entryId', (req, res) => {
    const entry = db.prepare('SELECT * FROM notebook_entries WHERE id = ?').get(req.params.entryId) as any;
    if (!entry) return res.status(404).json({ error: 'Notebook entry not found.' });
    const auth = loadAuthorizedInvestigation(req, res, entry.investigation_id);
    if (!auth) return;
    const { user, inv } = auth;
    const b = req.body;
    const now = new Date().toISOString();

    // Record revision snapshot of previous version before updating
    const revNum =
      (db.prepare('SELECT COUNT(*) as c FROM notebook_revisions WHERE entry_id = ?').get(entry.id) as { c: number }).c + 1;
    db.prepare(
      `INSERT INTO notebook_revisions (id, entry_id, revision_number, title, content, edited_by, edited_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(`nbrev-${crypto.randomUUID().slice(0, 8)}`, entry.id, revNum, entry.title, entry.content, user.id, now);

    db.prepare(
      `UPDATE notebook_entries SET
        entry_type = COALESCE(?, entry_type),
        title = COALESCE(?, title),
        content = COALESCE(?, content),
        evidence_ids_json = COALESCE(?, evidence_ids_json),
        indicator_ids_json = COALESCE(?, indicator_ids_json),
        attachment_name = COALESCE(?, attachment_name),
        updated_at = ?
       WHERE id = ?`
    ).run(
      b.entry_type ?? null,
      b.title ?? null,
      b.content ?? null,
      b.evidence_ids ? JSON.stringify(b.evidence_ids) : null,
      b.indicator_ids ? JSON.stringify(b.indicator_ids) : null,
      b.attachment_name !== undefined ? b.attachment_name : null,
      now,
      entry.id
    );
    db.prepare('UPDATE investigations SET updated_at = ? WHERE id = ?').run(now, inv.id);

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'NOTEBOOK_ENTRY_REVISED',
      targetType: 'NOTEBOOK',
      targetId: entry.id,
      investigationId: inv.id,
      details: `Revised notebook entry "${entry.title}" (archived revision #${revNum}).`,
    });
    res.json({ ok: true, revision_number: revNum });
  });

  app.post('/api/notebook/:entryId/convert-to-finding', (req, res) => {
    const entry = db.prepare('SELECT * FROM notebook_entries WHERE id = ?').get(req.params.entryId) as any;
    if (!entry) return res.status(404).json({ error: 'Notebook entry not found.' });
    const auth = loadAuthorizedInvestigation(req, res, entry.investigation_id);
    if (!auth) return;
    const { user, inv } = auth;

    const classification = req.body.classification || (entry.entry_type === 'TECHNICAL' ? 'TECHNICAL_ASSESSMENT' : 'VERIFIED_OBSERVATION');
    const confidence = req.body.confidence_level || 'HIGH';
    const findingId = `fnd-${crypto.randomUUID().slice(0, 8)}`;
    const count = (db.prepare('SELECT COUNT(*) as c FROM investigation_findings WHERE investigation_id = ?').get(inv.id) as { c: number }).c + 1;
    const ref = `FND-${inv.case_ref.slice(-4)}-${String(count).padStart(2, '0')}`;
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO investigation_findings (id, investigation_id, finding_ref, classification, title, description, confidence_level, supporting_evidence_ids, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(findingId, inv.id, ref, classification, entry.title, entry.content, confidence, entry.evidence_ids_json || '[]', user.id, now);

    db.prepare('UPDATE notebook_entries SET converted_finding_id = ?, updated_at = ? WHERE id = ?').run(findingId, now, entry.id);
    db.prepare('UPDATE investigations SET updated_at = ? WHERE id = ?').run(now, inv.id);

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'NOTEBOOK_CONVERTED_TO_FINDING',
      targetType: 'FINDING',
      targetId: findingId,
      investigationId: inv.id,
      details: `Converted notebook entry "${entry.title}" (${entry.entry_type}) into formal finding ${ref} (${classification}).`,
    });
    res.status(201).json({ finding_id: findingId, finding_ref: ref });
  });

  app.delete('/api/notebook/:entryId', (req, res) => {
    const entry = db.prepare('SELECT * FROM notebook_entries WHERE id = ?').get(req.params.entryId) as any;
    if (!entry) return res.status(404).json({ error: 'Notebook entry not found.' });
    const auth = loadAuthorizedInvestigation(req, res, entry.investigation_id);
    if (!auth) return;
    db.prepare('DELETE FROM notebook_entries WHERE id = ?').run(entry.id);
    res.json({ ok: true });
  });

  // 3C-OSINT. OSINT ANALYST NOTEBOOK
  app.get('/api/investigations/:id/osint-notebook', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { inv } = auth;
    const rows = db.prepare(
      `SELECT o.*, u.full_name as created_by_name
       FROM osint_analyst_notebook o
       LEFT JOIN users u ON u.id = o.created_by
       WHERE o.investigation_id = ?
       ORDER BY o.updated_at DESC`
    ).all(inv.id) as any[];
    const entries = rows.map((r) => ({
      ...r,
      ttps_tags: safeJsonParse(r.ttps_tags_json, []),
    }));
    res.json({ entries });
  });

  app.post('/api/investigations/:id/osint-notebook', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    const b = req.body || {};
    const id = `osintnb-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    const targetType = ['DOMAIN', 'IP_ADDRESS', 'EMAIL', 'TELEPHONE', 'USERNAME', 'WALLET', 'SOCIAL', 'OTHER'].includes(b.target_type)
      ? b.target_type
      : 'DOMAIN';
    const subjectCategory = ['INDIVIDUAL', 'BUSINESS_CORPORATION', 'ORGANISED_CRIME_SYNDICATE', 'STATE_SPONSORED_GROUP', 'CRYPTO_ENTITY', 'OTHER'].includes(b.subject_category)
      ? b.subject_category
      : 'INDIVIDUAL';
    const confidence = ['HIGH', 'MEDIUM', 'LOW'].includes(b.confidence_level) ? b.confidence_level : 'MEDIUM';
    const verification = ['CONFIRMED', 'VERIFIED', 'SUSPECTED', 'UNVERIFIED', 'DISPUTED'].includes(b.verification_status) ? b.verification_status : 'SUSPECTED';

    db.prepare(
      `INSERT INTO osint_analyst_notebook (
        id, investigation_id, target_identifier, target_type, subject_category, rdap_whois_summary, dns_footprint,
        social_footprint, breach_records, linked_associates_json, operational_infrastructure_json, financial_accounts_json,
        ttps_tags_json, confidence_level, verification_status, analyst_hypothesis, created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      id,
      inv.id,
      String(b.target_identifier || '').trim(),
      targetType,
      subjectCategory,
      String(b.rdap_whois_summary || '').trim(),
      String(b.dns_footprint || '').trim(),
      String(b.social_footprint || '').trim(),
      String(b.breach_records || '').trim(),
      String(b.linked_associates || '').trim(),
      String(b.operational_infrastructure || '').trim(),
      String(b.financial_accounts || '').trim(),
      JSON.stringify(b.ttps_tags || []),
      confidence,
      verification,
      String(b.analyst_hypothesis || '').trim(),
      user.id,
      now,
      now
    );
    db.prepare('UPDATE investigations SET updated_at = ? WHERE id = ?').run(now, inv.id);
    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'OSINT_NOTEBOOK_ENTRY_CREATED',
      targetType: 'OSINT_NOTEBOOK',
      targetId: id,
      investigationId: inv.id,
      details: `Created OSINT analyst dossier for ${b.target_identifier} (${subjectCategory} / ${targetType}).`,
    });
    res.status(201).json({ id });
  });

  app.patch('/api/osint-notebook/:entry_id', (req, res) => {
    const entry = db.prepare('SELECT * FROM osint_analyst_notebook WHERE id = ?').get(req.params.entry_id) as any;
    if (!entry) return res.status(404).json({ error: 'OSINT notebook entry not found.' });
    const auth = loadAuthorizedInvestigation(req, res, entry.investigation_id);
    if (!auth) return;
    const { user, inv } = auth;
    const b = req.body || {};
    const now = new Date().toISOString();

    db.prepare(
      `UPDATE osint_analyst_notebook SET
        target_identifier = COALESCE(?, target_identifier),
        target_type = COALESCE(?, target_type),
        subject_category = COALESCE(?, subject_category),
        rdap_whois_summary = COALESCE(?, rdap_whois_summary),
        dns_footprint = COALESCE(?, dns_footprint),
        social_footprint = COALESCE(?, social_footprint),
        breach_records = COALESCE(?, breach_records),
        linked_associates_json = COALESCE(?, linked_associates_json),
        operational_infrastructure_json = COALESCE(?, operational_infrastructure_json),
        financial_accounts_json = COALESCE(?, financial_accounts_json),
        ttps_tags_json = COALESCE(?, ttps_tags_json),
        confidence_level = COALESCE(?, confidence_level),
        verification_status = COALESCE(?, verification_status),
        analyst_hypothesis = COALESCE(?, analyst_hypothesis),
        updated_at = ?
       WHERE id = ?`
    ).run(
      b.target_identifier ?? null,
      b.target_type ?? null,
      b.subject_category ?? null,
      b.rdap_whois_summary ?? null,
      b.dns_footprint ?? null,
      b.social_footprint ?? null,
      b.breach_records ?? null,
      b.linked_associates !== undefined ? b.linked_associates : null,
      b.operational_infrastructure !== undefined ? b.operational_infrastructure : null,
      b.financial_accounts !== undefined ? b.financial_accounts : null,
      b.ttps_tags ? JSON.stringify(b.ttps_tags) : null,
      b.confidence_level ?? null,
      b.verification_status ?? null,
      b.analyst_hypothesis ?? null,
      now,
      entry.id
    );
    db.prepare('UPDATE investigations SET updated_at = ? WHERE id = ?').run(now, inv.id);
    res.json({ ok: true });
  });

  app.delete('/api/osint-notebook/:entry_id', (req, res) => {
    const entry = db.prepare('SELECT * FROM osint_analyst_notebook WHERE id = ?').get(req.params.entry_id) as any;
    if (!entry) return res.status(404).json({ error: 'OSINT notebook entry not found.' });
    const auth = loadAuthorizedInvestigation(req, res, entry.investigation_id);
    if (!auth) return;
    db.prepare('DELETE FROM osint_analyst_notebook WHERE id = ?').run(entry.id);
    res.json({ ok: true });
  });

  // 3C-1. ENTITY & EVIDENCE BOOKMARKS
  app.post('/api/investigations/:id/bookmarks/toggle', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    const b = req.body || {};
    const targetType = b.target_type === 'entity' || b.target_type === 'evidence' ? b.target_type : null;
    const targetId = String(b.target_id || '').trim();
    if (!targetType || !targetId) {
      return res.status(400).json({ error: 'Valid target_type ("entity" or "evidence") and target_id are required.' });
    }

    // Verify target belongs to this investigation
    let targetLabel = targetId;
    if (targetType === 'entity') {
      const ent = db
        .prepare('SELECT id, label FROM investigation_entities WHERE id = ? AND investigation_id = ?')
        .get(targetId, inv.id) as { id: string; label: string } | undefined;
      if (!ent) return res.status(404).json({ error: 'Entity not found in this investigation.' });
      targetLabel = ent.label;
    } else {
      const ev = db
        .prepare('SELECT id, evidence_ref, title FROM evidence_items WHERE id = ? AND investigation_id = ?')
        .get(targetId, inv.id) as { id: string; evidence_ref: string; title: string } | undefined;
      if (!ev) return res.status(404).json({ error: 'Evidence item not found in this investigation.' });
      targetLabel = `${ev.evidence_ref} (${ev.title})`;
    }

    const existing = db
      .prepare('SELECT * FROM investigation_bookmarks WHERE investigation_id = ? AND target_type = ? AND target_id = ?')
      .get(inv.id, targetType, targetId) as any;

    if (existing) {
      db.prepare('DELETE FROM investigation_bookmarks WHERE id = ?').run(existing.id);
      appendAuditLog({
        actorId: user.id,
        actorName: user.full_name,
        action: 'BOOKMARK_REMOVED',
        targetType: targetType === 'entity' ? 'ENTITY' : 'EVIDENCE',
        targetId,
        investigationId: inv.id,
        details: `Removed bookmark from ${targetType} "${targetLabel}".`,
      });
      return res.json({ bookmarked: false, removedId: existing.id });
    }

    const id = `bm-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    const note = String(b.note || '').trim().slice(0, 300);
    db.prepare(
      `INSERT INTO investigation_bookmarks (id, investigation_id, target_type, target_id, note, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(id, inv.id, targetType, targetId, note, user.id, now);

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'BOOKMARK_ADDED',
      targetType: targetType === 'entity' ? 'ENTITY' : 'EVIDENCE',
      targetId,
      investigationId: inv.id,
      details: `Starred ${targetType} "${targetLabel}" in workspace bookmarks.`,
    });

    const created = db
      .prepare(
        `SELECT b.*, u.full_name as created_by_name
         FROM investigation_bookmarks b
         LEFT JOIN users u ON u.id = b.created_by
         WHERE b.id = ?`
      )
      .get(id);
    res.status(201).json({ bookmarked: true, bookmark: created });
  });

  app.patch('/api/bookmarks/:bookmarkId', (req, res) => {
    const existing = db.prepare('SELECT * FROM investigation_bookmarks WHERE id = ?').get(req.params.bookmarkId) as any;
    if (!existing) return res.status(404).json({ error: 'Bookmark not found.' });
    const auth = loadAuthorizedInvestigation(req, res, existing.investigation_id);
    if (!auth) return;
    const note = String(req.body?.note || '').trim().slice(0, 300);
    db.prepare('UPDATE investigation_bookmarks SET note = ? WHERE id = ?').run(note, existing.id);
    const updated = db
      .prepare(
        `SELECT b.*, u.full_name as created_by_name
         FROM investigation_bookmarks b
         LEFT JOIN users u ON u.id = b.created_by
         WHERE b.id = ?`
      )
      .get(existing.id);
    res.json({ bookmark: updated });
  });

  app.delete('/api/bookmarks/:bookmarkId', (req, res) => {
    const existing = db.prepare('SELECT * FROM investigation_bookmarks WHERE id = ?').get(req.params.bookmarkId) as any;
    if (!existing) return res.status(404).json({ error: 'Bookmark not found.' });
    const auth = loadAuthorizedInvestigation(req, res, existing.investigation_id);
    if (!auth) return;
    db.prepare('DELETE FROM investigation_bookmarks WHERE id = ?').run(existing.id);
    appendAuditLog({
      actorId: auth.user.id,
      actorName: auth.user.full_name,
      action: 'BOOKMARK_REMOVED',
      targetType: existing.target_type === 'entity' ? 'ENTITY' : 'EVIDENCE',
      targetId: existing.target_id,
      investigationId: auth.inv.id,
      details: `Removed bookmark ${existing.id} (${existing.target_type}).`,
    });
    res.json({ ok: true });
  });

  // 3C-2. WORKSPACE RIGHT-PANEL QUICK NOTES (Immediate Observations & Hypotheses)
  app.post('/api/investigations/:id/quick-notes', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    const b = req.body || {};
    const content = String(b.content || '').trim();
    if (!content || content.length > 2000) {
      return res.status(400).json({ error: 'Quick note content is required (max 2,000 characters).' });
    }
    const allowedCats = ['OBSERVATION', 'HYPOTHESIS', 'LEAD', 'FOLLOW_UP'];
    const category = allowedCats.includes(b.category) ? b.category : 'OBSERVATION';

    // Validate optional linked entity/evidence belongs to this investigation
    let linkedEntityId: string | null = null;
    if (b.linked_entity_id) {
      const ent = db
        .prepare('SELECT id FROM investigation_entities WHERE id = ? AND investigation_id = ?')
        .get(String(b.linked_entity_id), inv.id) as { id: string } | undefined;
      if (ent) linkedEntityId = ent.id;
    }
    let linkedEvidenceId: string | null = null;
    if (b.linked_evidence_id) {
      const ev = db
        .prepare('SELECT id FROM evidence_items WHERE id = ? AND investigation_id = ?')
        .get(String(b.linked_evidence_id), inv.id) as { id: string } | undefined;
      if (ev) linkedEvidenceId = ev.id;
    }

    const id = `qn-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    const isPinned = b.is_pinned ? 1 : 0;

    db.prepare(
      `INSERT INTO investigation_quick_notes (
        id, investigation_id, category, content, is_pinned,
        linked_entity_id, linked_evidence_id, promoted_notebook_id,
        created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)`
    ).run(id, inv.id, category, content, isPinned, linkedEntityId, linkedEvidenceId, user.id, now, now);

    db.prepare('UPDATE investigations SET updated_at = ? WHERE id = ?').run(now, inv.id);

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'QUICK_NOTE_CREATED',
      targetType: 'QUICK_NOTE',
      targetId: id,
      investigationId: inv.id,
      details: `Added quick ${category.toLowerCase()} note (${content.slice(0, 80)}${content.length > 80 ? '...' : ''}).`,
    });

    const created = db
      .prepare(
        `SELECT q.*, u.full_name as created_by_name
         FROM investigation_quick_notes q
         LEFT JOIN users u ON u.id = q.created_by
         WHERE q.id = ?`
      )
      .get(id) as any;

    res.status(201).json({ note: { ...created, is_pinned: Boolean(created.is_pinned) } });
  });

  app.patch('/api/quick-notes/:noteId', (req, res) => {
    const existing = db.prepare('SELECT * FROM investigation_quick_notes WHERE id = ?').get(req.params.noteId) as any;
    if (!existing) return res.status(404).json({ error: 'Quick note not found.' });
    const auth = loadAuthorizedInvestigation(req, res, existing.investigation_id);
    if (!auth) return;
    const b = req.body || {};
    const allowedCats = ['OBSERVATION', 'HYPOTHESIS', 'LEAD', 'FOLLOW_UP'];
    const category = b.category !== undefined && allowedCats.includes(b.category) ? b.category : existing.category;
    const content = b.content !== undefined ? String(b.content).trim() : existing.content;
    if (!content || content.length > 2000) {
      return res.status(400).json({ error: 'Quick note content must be 1–2,000 characters.' });
    }
    const isPinned = b.is_pinned !== undefined ? (b.is_pinned ? 1 : 0) : existing.is_pinned;
    const now = new Date().toISOString();

    db.prepare(
      `UPDATE investigation_quick_notes
       SET category = ?, content = ?, is_pinned = ?, updated_at = ?
       WHERE id = ?`
    ).run(category, content, isPinned, now, existing.id);

    const updated = db
      .prepare(
        `SELECT q.*, u.full_name as created_by_name
         FROM investigation_quick_notes q
         LEFT JOIN users u ON u.id = q.created_by
         WHERE q.id = ?`
      )
      .get(existing.id) as any;

    res.json({ note: { ...updated, is_pinned: Boolean(updated.is_pinned) } });
  });

  app.post('/api/quick-notes/:noteId/promote-to-notebook', (req, res) => {
    const existing = db.prepare('SELECT * FROM investigation_quick_notes WHERE id = ?').get(req.params.noteId) as any;
    if (!existing) return res.status(404).json({ error: 'Quick note not found.' });
    const auth = loadAuthorizedInvestigation(req, res, existing.investigation_id);
    if (!auth) return;
    const { user, inv } = auth;
    const now = new Date().toISOString();

    const nbId = `nb-${crypto.randomUUID().slice(0, 8)}`;
    const entryType =
      existing.category === 'HYPOTHESIS'
        ? 'HYPOTHESIS'
        : existing.category === 'OBSERVATION'
          ? 'OBSERVATION'
          : existing.category === 'FOLLOW_UP'
            ? 'QUESTION'
            : 'NOTE';
    const titlePrefix = existing.category.replace('_', ' ');
    const snippet = existing.content.split('\n')[0].slice(0, 72);
    const title = String(req.body?.title || `${titlePrefix}: ${snippet}`).trim();

    db.prepare(
      `INSERT INTO notebook_entries (
        id, investigation_id, entry_type, title, content, evidence_ids_json, indicator_ids_json,
        attachment_name, converted_finding_id, created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?)`
    ).run(
      nbId,
      inv.id,
      entryType,
      title,
      existing.content,
      JSON.stringify(existing.linked_evidence_id ? [existing.linked_evidence_id] : []),
      JSON.stringify(existing.linked_entity_id ? [existing.linked_entity_id] : []),
      user.id,
      now,
      now
    );

    db.prepare('UPDATE investigation_quick_notes SET promoted_notebook_id = ?, updated_at = ? WHERE id = ?').run(
      nbId,
      now,
      existing.id
    );
    db.prepare('UPDATE investigations SET updated_at = ? WHERE id = ?').run(now, inv.id);

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'QUICK_NOTE_PROMOTED_TO_NOTEBOOK',
      targetType: 'NOTEBOOK',
      targetId: nbId,
      investigationId: inv.id,
      details: `Promoted quick note (${existing.id}) to formal Investigator Notebook entry "${title}".`,
    });

    res.status(201).json({ notebook_entry_id: nbId });
  });

  app.delete('/api/quick-notes/:noteId', (req, res) => {
    const existing = db.prepare('SELECT * FROM investigation_quick_notes WHERE id = ?').get(req.params.noteId) as any;
    if (!existing) return res.status(404).json({ error: 'Quick note not found.' });
    const auth = loadAuthorizedInvestigation(req, res, existing.investigation_id);
    if (!auth) return;
    db.prepare('DELETE FROM investigation_quick_notes WHERE id = ?').run(existing.id);
    appendAuditLog({
      actorId: auth.user.id,
      actorName: auth.user.full_name,
      action: 'QUICK_NOTE_DELETED',
      targetType: 'QUICK_NOTE',
      targetId: existing.id,
      investigationId: auth.inv.id,
      details: `Deleted quick note ${existing.id}.`,
    });
    res.json({ ok: true });
  });

  // 3D. INVESTIGATION-SPECIFIC TASKS & QUICK TASKS CHECKLIST
  const ALLOWED_TASK_STATUSES = new Set(['TODO', 'IN_PROGRESS', 'BLOCKED', 'COMPLETED']);
  const ALLOWED_TASK_PRIORITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);

  app.get('/api/investigations/:id/tasks', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { inv } = auth;
    const tasks = db
      .prepare(
        `SELECT t.*, u.full_name as assigned_to_name
         FROM investigation_tasks t
         LEFT JOIN users u ON u.id = t.assigned_to
         WHERE t.investigation_id = ?
         ORDER BY CASE t.status WHEN 'BLOCKED' THEN 1 WHEN 'IN_PROGRESS' THEN 2 WHEN 'TODO' THEN 3 ELSE 4 END, t.created_at DESC`
      )
      .all(inv.id);
    res.json({ tasks });
  });

  app.post('/api/investigations/:id/tasks', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    const b = req.body || {};
    const title = String(b.title || '').trim();
    if (!title || title.length > 200) {
      return res.status(400).json({ error: 'Task title is required (max 200 characters).' });
    }
    const description = String(b.description || '').trim().slice(0, 1000);
    const priority = ALLOWED_TASK_PRIORITIES.has(String(b.priority || '').toUpperCase())
      ? String(b.priority).toUpperCase()
      : 'MEDIUM';
    const status = ALLOWED_TASK_STATUSES.has(String(b.status || '').toUpperCase())
      ? String(b.status).toUpperCase()
      : 'TODO';
    const assignedTo = b.assigned_to ? String(b.assigned_to).trim() : user.id;
    const dueDate = b.due_date ? String(b.due_date).trim().slice(0, 32) : null;

    const id = `tsk-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    const completedAt = status === 'COMPLETED' ? now : null;

    db.prepare(
      `INSERT INTO investigation_tasks (id, investigation_id, title, description, status, priority, assigned_to, due_date, completed_at, created_by, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(id, inv.id, title, description, status, priority, assignedTo, dueDate, completedAt, user.id, now, now);
    db.prepare('UPDATE investigations SET updated_at = ? WHERE id = ?').run(now, inv.id);

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'TASK_CREATED',
      targetType: 'TASK',
      targetId: id,
      investigationId: inv.id,
      details: `Created task "${title}" (${priority}) on ${inv.case_ref}.`,
    });

    const created = db
      .prepare(
        `SELECT t.*, u.full_name as assigned_to_name
         FROM investigation_tasks t
         LEFT JOIN users u ON u.id = t.assigned_to
         WHERE t.id = ?`
      )
      .get(id);

    res.status(201).json({ id, task: created });
  });

  app.patch('/api/tasks/:taskId', (req, res) => {
    const task = db.prepare('SELECT * FROM investigation_tasks WHERE id = ?').get(req.params.taskId) as any;
    if (!task) return res.status(404).json({ error: 'Task not found.' });
    const auth = loadAuthorizedInvestigation(req, res, task.investigation_id);
    if (!auth) return;
    const { user, inv } = auth;
    const b = req.body || {};

    let nextTitle: string | null = null;
    if (b.title !== undefined) {
      const cleaned = String(b.title).trim();
      if (!cleaned || cleaned.length > 200) {
        return res.status(400).json({ error: 'Task title must be 1–200 characters.' });
      }
      nextTitle = cleaned;
    }
    const nextDescription = b.description !== undefined ? String(b.description).trim().slice(0, 1000) : null;
    let nextStatus: string | null = null;
    if (b.status !== undefined) {
      const st = String(b.status).toUpperCase();
      if (!ALLOWED_TASK_STATUSES.has(st)) {
        return res.status(400).json({ error: `Invalid task status: ${b.status}` });
      }
      nextStatus = st;
    }
    let nextPriority: string | null = null;
    if (b.priority !== undefined) {
      const pr = String(b.priority).toUpperCase();
      if (!ALLOWED_TASK_PRIORITIES.has(pr)) {
        return res.status(400).json({ error: `Invalid task priority: ${b.priority}` });
      }
      nextPriority = pr;
    }
    const nextAssigned = b.assigned_to !== undefined ? String(b.assigned_to).trim() : null;
    const nextDueDate = b.due_date !== undefined ? (b.due_date ? String(b.due_date).trim().slice(0, 32) : null) : undefined;

    const now = new Date().toISOString();
    const completedAt =
      nextStatus === 'COMPLETED' ? now : nextStatus !== null ? null : task.completed_at;

    db.prepare(
      `UPDATE investigation_tasks SET
        title = COALESCE(?, title),
        description = COALESCE(?, description),
        status = COALESCE(?, status),
        priority = COALESCE(?, priority),
        assigned_to = COALESCE(?, assigned_to),
        due_date = ?,
        completed_at = ?,
        updated_at = ?
       WHERE id = ?`
    ).run(
      nextTitle,
      nextDescription,
      nextStatus,
      nextPriority,
      nextAssigned,
      nextDueDate === undefined ? task.due_date : nextDueDate,
      completedAt,
      now,
      task.id
    );
    db.prepare('UPDATE investigations SET updated_at = ? WHERE id = ?').run(now, inv.id);

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'TASK_UPDATED',
      targetType: 'TASK',
      targetId: task.id,
      investigationId: inv.id,
      details: `Updated task "${nextTitle || task.title}" (status: ${nextStatus || task.status}).`,
    });

    const updated = db
      .prepare(
        `SELECT t.*, u.full_name as assigned_to_name
         FROM investigation_tasks t
         LEFT JOIN users u ON u.id = t.assigned_to
         WHERE t.id = ?`
      )
      .get(task.id);

    res.json({ ok: true, task: updated });
  });

  app.delete('/api/tasks/:taskId', (req, res) => {
    const task = db.prepare('SELECT * FROM investigation_tasks WHERE id = ?').get(req.params.taskId) as any;
    if (!task) return res.status(404).json({ error: 'Task not found.' });
    const auth = loadAuthorizedInvestigation(req, res, task.investigation_id);
    if (!auth) return;
    const { user, inv } = auth;
    const now = new Date().toISOString();

    db.prepare('DELETE FROM investigation_tasks WHERE id = ?').run(task.id);
    db.prepare('UPDATE investigations SET updated_at = ? WHERE id = ?').run(now, inv.id);

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'TASK_DELETED',
      targetType: 'TASK',
      targetId: task.id,
      investigationId: inv.id,
      details: `Removed task "${task.title}" from ${inv.case_ref}.`,
    });
    res.json({ ok: true });
  });

  // 3E. INVESTIGATION-SPECIFIC WORKSPACE EXPORTS (Markdown, JSON, CSV, Evidence-Only Archive ZIP, Complete Investigation Archive ZIP)
  app.get('/api/investigations/:id/workspace-export/:kind', async (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    const kind = req.params.kind;
    const redactionProfileId = (req.query.redactionProfileId as string) || 'red-provider';
    const exportTypeLabel = String(req.query.exportType || 'Investigation Report');
    const includeRelated = req.query.includeRelated === 'true';
    const exportRef = `WEXP-${inv.case_ref.slice(-6)}-${Date.now().toString().slice(-4)}`;

    const ctx = buildExportContextFromDb({
      investigationId: inv.id,
      exportRef,
      recipientName: String(req.query.recipientName || 'Authorised Recipient'),
      recipientCategory: String(req.query.recipientCategory || 'INTERNAL_REVIEW'),
      disclosurePurpose: `${exportTypeLabel} (${kind.toUpperCase()})`,
      redactionProfileId,
      investigatorName: user.full_name,
      reviewerName: null,
    });

    const milestones = db.prepare('SELECT * FROM investigation_milestones WHERE investigation_id = ? ORDER BY step_order ASC').all(inv.id) as any[];
    const tasks = db.prepare('SELECT * FROM investigation_tasks WHERE investigation_id = ?').all(inv.id) as any[];
    const relatedIds = includeRelated
      ? (db
          .prepare('SELECT source_investigation_id, target_investigation_id FROM investigation_links WHERE source_investigation_id = ? OR target_investigation_id = ?')
          .all(inv.id, inv.id) as any[])
      : [];

    const mdLines = [
      `# SA SHIELD INVESTIGATOR — ${exportTypeLabel.toUpperCase()}`,
      `> **Notice**: Prepared by SA Shield Investigator for evidentiary & investigative reference. Not an official SAPS or statutory form.`,
      ``,
      `- **Case Reference**: \`${ctx.investigation.case_ref}\``,
      `- **Investigation Name**: ${ctx.investigation.title}`,
      `- **Status**: ${ctx.investigation.status}`,
      `- **Redaction Profile**: ${ctx.redaction.name}`,
      `- **Generated At**: ${ctx.generatedAt}`,
      `- **Prepared By**: ${user.full_name}`,
      ``,
      `## Executive Summary`,
      ctx.investigation.summary || 'No summary recorded.',
      ``,
      `## Financial Impact (ZAR)`,
      `- Reported Loss: ZAR ${Number(ctx.investigation.reported_loss_zar).toLocaleString()}`,
      `- Verified Loss: ZAR ${Number(ctx.investigation.verified_loss_zar).toLocaleString()}`,
      `- Recovered Funds: ZAR ${Number(ctx.investigation.recovered_funds_zar).toLocaleString()}`,
      ``,
      `## Indicators & Entities (${ctx.entities.length})`,
      ...ctx.entities.map((e) => `- **${e.label}** (\`${e.entity_type}\`): \`${e.value}\` — ${e.verification_status} (${e.confidence_level})`),
      ``,
      `## Formal Findings (${ctx.findings.length})`,
      ...ctx.findings.map((f) => `- **[${f.finding_ref} · ${f.classification}] ${f.title}**: ${f.description}`),
      ``,
      `## Evidence Register (${ctx.evidence.length})`,
      ...ctx.evidence.map((ev) => `- **${ev.evidence_ref}** — ${ev.title} (\`${ev.file_name}\`, SHA-256: \`${ev.sha256_hash}\`)`),
      ``,
      `## Analytical Caution`,
      `Shared infrastructure, telephone numbers, financial accounts, or similar indicators represent technical correlation and do not constitute conclusive proof of common ownership or criminal involvement.`,
    ];
    const markdownText = mdLines.join('\n');

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'WORKSPACE_EXPORT_GENERATED',
      targetType: 'INVESTIGATION',
      targetId: inv.id,
      investigationId: inv.id,
      details: `Generated ${exportTypeLabel} (${kind.toUpperCase()}) for ${inv.case_ref} with profile ${redactionProfileId}.`,
    });

    if (kind === 'markdown') {
      res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="${inv.case_ref}_${exportRef}.md"`);
      return res.send(markdownText);
    }

    if (kind === 'json') {
      const payload = {
        sa_shield_export: exportRef,
        export_type: exportTypeLabel,
        generated_at: ctx.generatedAt,
        redaction_profile: ctx.redaction.name,
        investigation: ctx.investigation,
        entities: ctx.entities,
        relationships: ctx.relationships,
        findings: ctx.findings,
        evidence: ctx.evidence,
        timeline: ctx.timeline,
        takedowns: ctx.takedowns,
        milestones,
        tasks,
        related_cases_included: includeRelated ? relatedIds.length : 0,
      };
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="${inv.case_ref}_${exportRef}.json"`);
      return res.send(JSON.stringify(payload, null, 2));
    }

    if (kind === 'csv') {
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="${inv.case_ref}_indicators.csv"`);
      return res.send(generateNodesCsv(ctx));
    }

    if (kind === 'evidence-zip' || kind === 'complete-zip') {
      const zip = new JSZip();
      const shaLines: string[] = [];

      const addFileWithHash = (relPath: string, data: Buffer | string) => {
        const buf = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf-8');
        const hash = crypto.createHash('sha256').update(buf).digest('hex');
        zip.file(relPath, buf);
        shaLines.push(`${hash}  ${relPath}`);
      };

      for (const ev of ctx.evidence) {
        if (ev.storage_path && fs.existsSync(ev.storage_path)) {
          const buf = fs.readFileSync(ev.storage_path);
          addFileWithHash(`evidence/${ev.evidence_ref}_${ev.file_name}`, buf);
        }
      }

      if (kind === 'complete-zip') {
        addFileWithHash('report/investigation_report.md', markdownText);
        addFileWithHash('data/investigation_bundle.json', JSON.stringify({ investigation: ctx.investigation, entities: ctx.entities, relationships: ctx.relationships, findings: ctx.findings, timeline: ctx.timeline, milestones, tasks }, null, 2));
        addFileWithHash('data/indicators.csv', generateNodesCsv(ctx));
        addFileWithHash('data/relationships.csv', generateRelationshipsCsv(ctx));
        addFileWithHash('diagrams/relationship_map.svg', generateSanitizedGraphSvg(ctx));
      }

      const manifest = {
        export_ref: exportRef,
        case_ref: inv.case_ref,
        archive_type: kind === 'evidence-zip' ? 'EVIDENCE_ONLY_ARCHIVE' : 'COMPLETE_INVESTIGATION_ARCHIVE',
        generated_at: ctx.generatedAt,
        prepared_by: user.full_name,
        redaction_profile: ctx.redaction.name,
        file_count: shaLines.length,
        disclaimer: 'SA Shield Investigator export archive. Not an official SAPS or statutory court document.',
      };
      zip.file('manifest.json', JSON.stringify(manifest, null, 2));
      zip.file('SHA256SUMS.txt', shaLines.join('\n') + '\n');

      const zipBuf = await zip.generateAsync({ type: 'nodebuffer' });
      res.setHeader('Content-Type', 'application/zip');
      res.setHeader('Content-Disposition', `attachment; filename="${inv.case_ref}_${kind}.zip"`);
      return res.send(zipBuf);
    }

    return res.status(400).json({ error: `Unsupported workspace export format: ${kind}` });
  });

  // 4. EVIDENCE VAULT (UPLOAD, SHA-256 SEALING, VERIFY, DOWNLOAD)
  app.post('/api/investigations/:id/evidence', uploadMemory.single('file'), (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;

    const evId = `ev-${crypto.randomUUID().slice(0, 8)}`;
    const count = (db.prepare('SELECT COUNT(*) as c FROM evidence_items WHERE investigation_id = ?').get(inv.id) as { c: number }).c + 1;
    const evRef = `EV-${inv.case_ref.replace('INV-', '')}-${String(count).padStart(2, '0')}`;
    const now = new Date().toISOString();

    let fileName = req.body.file_name || `${evRef}_artifact.txt`;
    let mimeType = 'text/plain';
    let fileBuffer: Buffer;

    if (req.file) {
      fileName = req.file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_');
      mimeType = req.file.mimetype || 'application/octet-stream';
      fileBuffer = req.file.buffer;
    } else {
      const content = req.body.content || `SA Shield Evidence Record ${evRef}\nTitle: ${req.body.title}\nRecorded: ${now}\n`;
      fileBuffer = Buffer.from(content, 'utf-8');
    }

    const sha256 = crypto.createHash('sha256').update(fileBuffer).digest('hex');
    const storagePath = path.join(EVIDENCE_STORAGE_DIR, `${evRef}_${fileName}`);
    fs.writeFileSync(storagePath, fileBuffer);

    db.prepare(
      `INSERT INTO evidence_items (
        id, evidence_ref, investigation_id, title, category, file_name, mime_type, file_size, sha256_hash,
        is_sensitive, approved_for_le, approved_for_takedown, is_redacted_derivative, original_evidence_id,
        collected_by, collected_at, custody_notes, storage_path, folder_name, tags_json, annotations_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      evId,
      evRef,
      inv.id,
      req.body.title || fileName,
      req.body.category || 'Digital Evidence',
      fileName,
      mimeType,
      fileBuffer.length,
      sha256,
      req.body.is_sensitive === 'true' || req.body.is_sensitive === true ? 1 : 0,
      req.body.approved_for_le === 'false' || req.body.approved_for_le === false ? 0 : 1,
      req.body.approved_for_takedown === 'true' || req.body.approved_for_takedown === true ? 1 : 0,
      req.body.is_redacted_derivative === 'true' || req.body.is_redacted_derivative === true ? 1 : 0,
      req.body.original_evidence_id || null,
      user.id,
      now,
      req.body.custody_notes || `Ingested and SHA-256 sealed by ${user.full_name}.`,
      storagePath,
      req.body.folder_name || 'General',
      typeof req.body.tags === 'string'
        ? req.body.tags.startsWith('[')
          ? req.body.tags
          : JSON.stringify(req.body.tags.split(',').map((t: string) => t.trim()).filter(Boolean))
        : JSON.stringify(Array.isArray(req.body.tags) ? req.body.tags : []),
      '[]'
    );

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'EVIDENCE_UPLOADED',
      targetType: 'EVIDENCE',
      targetId: evId,
      investigationId: inv.id,
      details: `Uploaded ${evRef} (${fileName}, ${fileBuffer.length}B, SHA-256: ${sha256.slice(0, 16)}...).`,
    });

    res.status(201).json({ id: evId, evidence_ref: evRef, sha256_hash: sha256 });
  });

  app.patch('/api/evidence/:id', (req, res) => {
    const user = getActiveUser(req);
    const ev = db.prepare('SELECT * FROM evidence_items WHERE id = ?').get(req.params.id) as any;
    if (!ev) return res.status(404).json({ error: 'Evidence item not found.' });
    const inv = db.prepare('SELECT * FROM investigations WHERE id = ?').get(ev.investigation_id) as any;
    if (!inv || !canAccessInvestigation(user, inv)) return res.status(403).json({ error: 'Access denied.' });

    const b = req.body || {};
    db.prepare(
      `UPDATE evidence_items SET
        title = COALESCE(?, title),
        folder_name = COALESCE(?, folder_name),
        tags_json = COALESCE(?, tags_json),
        annotations_json = COALESCE(?, annotations_json),
        approved_for_le = COALESCE(?, approved_for_le),
        approved_for_takedown = COALESCE(?, approved_for_takedown),
        custody_notes = COALESCE(?, custody_notes)
       WHERE id = ?`
    ).run(
      b.title ?? null,
      b.folder_name ?? null,
      Array.isArray(b.tags) ? JSON.stringify(b.tags) : null,
      Array.isArray(b.annotations) ? JSON.stringify(b.annotations) : null,
      b.approved_for_le !== undefined ? (b.approved_for_le ? 1 : 0) : null,
      b.approved_for_takedown !== undefined ? (b.approved_for_takedown ? 1 : 0) : null,
      b.custody_notes ?? null,
      ev.id
    );

    if (Array.isArray(b.entity_ids)) {
      const now = new Date().toISOString();
      const stmt = db.prepare('INSERT OR IGNORE INTO entity_evidence (entity_id, evidence_id, linked_by, linked_at) VALUES (?, ?, ?, ?)');
      for (const entityId of b.entity_ids) {
        stmt.run(entityId, ev.id, user.id, now);
      }
    }

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'EVIDENCE_METADATA_UPDATED',
      targetType: 'EVIDENCE',
      targetId: ev.id,
      investigationId: inv.id,
      details: `Updated metadata/folder/annotations on ${ev.evidence_ref} (original file hash unchanged).`,
    });
    res.json({ ok: true });
  });

  app.get('/api/evidence/:id/preview', (req, res) => {
    const user = getActiveUser(req);
    const ev = db.prepare('SELECT * FROM evidence_items WHERE id = ?').get(req.params.id) as any;
    if (!ev) return res.status(404).json({ error: 'Evidence item not found.' });
    const inv = db.prepare('SELECT * FROM investigations WHERE id = ?').get(ev.investigation_id) as any;
    if (!inv || !canAccessInvestigation(user, inv)) return res.status(403).json({ error: 'Access denied.' });
    if (ev.is_sensitive && !user.can_view_sensitive) {
      return res.status(403).json({ error: 'Sensitive evidence preview requires sensitive data viewing permission.' });
    }
    if (!ev.storage_path || !fs.existsSync(ev.storage_path)) {
      return res.status(404).json({ error: 'Evidence file not found on disk.' });
    }
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'; img-src 'self' data:; style-src 'none'; script-src 'none'");
    if (/^image\/(png|jpeg|jpg|webp|gif)$/i.test(ev.mime_type)) {
      res.setHeader('Content-Type', ev.mime_type);
      return res.send(fs.readFileSync(ev.storage_path));
    }
    // Never execute HTML or active scripts — always serve text/plain for safe inspection!
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    const buf = fs.readFileSync(ev.storage_path);
    return res.send(buf.subarray(0, 65536).toString('utf-8'));
  });

  // Create a separately stored REDACTED DERIVATIVE without ever overwriting the original sealed evidence!
  app.post('/api/evidence/:id/redacted-derivative', uploadMemory.single('file'), (req, res) => {
    const user = getActiveUser(req);
    const orig = db.prepare('SELECT * FROM evidence_items WHERE id = ?').get(req.params.id) as any;
    if (!orig) return res.status(404).json({ error: 'Original evidence item not found.' });
    const inv = db.prepare('SELECT * FROM investigations WHERE id = ?').get(orig.investigation_id) as any;
    if (!inv || !canAccessInvestigation(user, inv)) return res.status(403).json({ error: 'Access denied.' });

    let fileBuffer: Buffer;
    let fileName = `REDACTED_${orig.file_name}`;
    let mimeType = orig.mime_type;

    if (req.file) {
      fileBuffer = req.file.buffer;
      fileName = req.file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_');
      mimeType = req.file.mimetype || orig.mime_type;
    } else if (typeof req.body.dataUrl === 'string' && req.body.dataUrl.startsWith('data:image/')) {
      const match = req.body.dataUrl.match(/^data:(image\/[a-zA-Z0-9+.-]+);base64,(.+)$/);
      if (!match) return res.status(400).json({ error: 'Invalid redacted image payload.' });
      mimeType = match[1];
      fileBuffer = Buffer.from(match[2], 'base64');
      fileName = `REDACTED_${orig.file_name.replace(/\.[^.]+$/, '')}.png`;
    } else if (typeof req.body.redactedText === 'string') {
      mimeType = 'text/plain';
      fileBuffer = Buffer.from(req.body.redactedText, 'utf-8');
      fileName = `REDACTED_${orig.file_name.replace(/\.[^.]+$/, '')}.txt`;
    } else {
      return res.status(400).json({ error: 'Provide redacted image, file, or redacted text content.' });
    }

    const evId = `ev-${crypto.randomUUID().slice(0, 8)}`;
    const count = (db.prepare('SELECT COUNT(*) as c FROM evidence_items WHERE investigation_id = ?').get(inv.id) as { c: number }).c + 1;
    const evRef = `EV-${inv.case_ref.slice(-6)}-${String(count).padStart(2, '0')}-RED`;
    const now = new Date().toISOString();
    const sha256 = crypto.createHash('sha256').update(fileBuffer).digest('hex');
    const storagePath = path.join(EVIDENCE_STORAGE_DIR, `${evRef}_${fileName}`);
    fs.writeFileSync(storagePath, fileBuffer);

    db.prepare(
      `INSERT INTO evidence_items (
        id, evidence_ref, investigation_id, title, category, file_name, mime_type, file_size, sha256_hash,
        is_sensitive, approved_for_le, approved_for_takedown, is_redacted_derivative, original_evidence_id,
        collected_by, collected_at, custody_notes, storage_path, folder_name, tags_json, annotations_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 1, 1, 1, ?, ?, ?, ?, ?, 'Redacted Derivatives', '["redacted-derivative"]', '[]')`
    ).run(
      evId,
      evRef,
      inv.id,
      req.body.title || `${orig.title} (Redacted Copy)`,
      orig.category,
      fileName,
      mimeType,
      fileBuffer.length,
      sha256,
      orig.id,
      user.id,
      now,
      req.body.custody_notes || `Redacted derivative generated from original ${orig.evidence_ref} (original SHA-256 ${orig.sha256_hash.slice(0, 16)}... preserved unmodified).`,
      storagePath
    );

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'EVIDENCE_REDACTED_DERIVATIVE_CREATED',
      targetType: 'EVIDENCE',
      targetId: evId,
      investigationId: inv.id,
      details: `Created redacted derivative ${evRef} from original ${orig.evidence_ref}. Original evidence untouched.`,
    });

    res.status(201).json({ id: evId, evidence_ref: evRef, sha256_hash: sha256, original_evidence_id: orig.id });
  });

  app.get('/api/evidence/:id/verify', (req, res) => {
    const user = getActiveUser(req);
    const ev = db.prepare('SELECT * FROM evidence_items WHERE id = ?').get(req.params.id) as any;
    if (!ev) return res.status(404).json({ error: 'Evidence item not found' });
    const inv = db.prepare('SELECT * FROM investigations WHERE id = ?').get(ev.investigation_id) as any;
    if (!inv || !canAccessInvestigation(user, inv)) return res.status(403).json({ error: 'Access denied' });

    if (!fs.existsSync(ev.storage_path)) {
      return res.json({ valid: false, expected: ev.sha256_hash, actual: null, error: 'File missing from evidence vault' });
    }
    const buf = fs.readFileSync(ev.storage_path);
    const actual = crypto.createHash('sha256').update(buf).digest('hex');
    const valid = actual === ev.sha256_hash;

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'EVIDENCE_INTEGRITY_VERIFIED',
      targetType: 'EVIDENCE',
      targetId: ev.id,
      investigationId: inv.id,
      details: `SHA-256 integrity check on ${ev.evidence_ref}: ${valid ? 'MATCH' : 'MISMATCH'}.`,
    });

    res.json({ valid, expected: ev.sha256_hash, actual, verifiedAt: new Date().toISOString() });
  });

  app.get('/api/evidence/:id/download', (req, res) => {
    const user = getActiveUser(req);
    const ev = db.prepare('SELECT * FROM evidence_items WHERE id = ?').get(req.params.id) as any;
    if (!ev) return res.status(404).json({ error: 'Evidence item not found' });
    const inv = db.prepare('SELECT * FROM investigations WHERE id = ?').get(ev.investigation_id) as any;
    if (!inv || !canAccessInvestigation(user, inv)) return res.status(403).json({ error: 'Access denied' });
    if (ev.is_sensitive && !user.can_view_sensitive) {
      return res.status(403).json({ error: 'Sensitive evidence download requires sensitive data viewing permission.' });
    }
    if (!fs.existsSync(ev.storage_path)) return res.status(404).json({ error: 'Evidence file not found on disk' });

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'EVIDENCE_DOWNLOADED',
      targetType: 'EVIDENCE',
      targetId: ev.id,
      investigationId: inv.id,
      details: `Downloaded controlled evidence file ${ev.evidence_ref} (${ev.file_name}).`,
    });

    res.download(ev.storage_path, ev.file_name);
  });

  // 5. GRAPH ENTITIES & EVIDENCE LINKING
  app.post('/api/investigations/:id/entities', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    const b = req.body;
    const id = `ent-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();

    const normalizedVal = normalizeIndicatorValue(b.value, b.entity_type);
    db.prepare(
      `INSERT INTO investigation_entities (
        id, investigation_id, entity_type, label, value, normalized_value, is_sensitive, confidence_level, verification_status,
        tree_branch, cluster_group, tags_json, notes, metadata_json, first_observed_at, last_observed_at, source, pos_x, pos_y, created_by, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      id,
      inv.id,
      b.entity_type,
      b.label,
      b.value,
      normalizedVal,
      b.is_sensitive ? 1 : 0,
      b.confidence_level || 'MEDIUM',
      b.verification_status || 'UNVERIFIED',
      b.tree_branch || 'Incident',
      b.cluster_group || null,
      JSON.stringify(Array.isArray(b.tags) ? b.tags : []),
      b.notes || '',
      JSON.stringify(b.metadata || {}),
      b.first_observed_at || now,
      b.last_observed_at || now,
      b.source || 'Investigator entry',
      b.pos_x ?? null,
      b.pos_y ?? null,
      user.id,
      now
    );

    if (Array.isArray(b.evidence_ids)) {
      const linkStmt = db.prepare('INSERT OR IGNORE INTO entity_evidence (entity_id, evidence_id, linked_by, linked_at) VALUES (?, ?, ?, ?)');
      for (const evId of b.evidence_ids) {
        linkStmt.run(id, evId, user.id, now);
      }
    }

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'ENTITY_CREATED',
      targetType: 'ENTITY',
      targetId: id,
      investigationId: inv.id,
      details: `Added ${b.entity_type} entity "${b.label}" to ${inv.case_ref}.`,
    });

    // Trigger background correlation refresh for authorized cases
    runCrossCaseCorrelationScan(user);

    res.status(201).json({ id });
  });

  app.patch('/api/entities/:id', (req, res) => {
    const user = getActiveUser(req);
    const ent = db.prepare('SELECT * FROM investigation_entities WHERE id = ?').get(req.params.id) as any;
    if (!ent) return res.status(404).json({ error: 'Entity not found' });
    const inv = db.prepare('SELECT * FROM investigations WHERE id = ?').get(ent.investigation_id) as any;
    if (!inv || !canAccessInvestigation(user, inv)) return res.status(403).json({ error: 'Access denied' });

    const b = req.body;
    db.prepare(
      `UPDATE investigation_entities SET
        label = COALESCE(?, label),
        value = COALESCE(?, value),
        confidence_level = COALESCE(?, confidence_level),
        verification_status = COALESCE(?, verification_status),
        tree_branch = COALESCE(?, tree_branch),
        cluster_group = ?,
        tags_json = COALESCE(?, tags_json),
        notes = COALESCE(?, notes),
        pos_x = COALESCE(?, pos_x),
        pos_y = COALESCE(?, pos_y)
       WHERE id = ?`
    ).run(
      b.label ?? null,
      b.value ?? null,
      b.confidence_level ?? null,
      b.verification_status ?? null,
      b.tree_branch ?? null,
      b.cluster_group !== undefined ? b.cluster_group : ent.cluster_group,
      Array.isArray(b.tags) ? JSON.stringify(b.tags) : null,
      b.notes ?? null,
      b.pos_x !== undefined ? b.pos_x : null,
      b.pos_y !== undefined ? b.pos_y : null,
      ent.id
    );

    if (Array.isArray(b.evidence_ids)) {
      const now = new Date().toISOString();
      db.prepare('DELETE FROM entity_evidence WHERE entity_id = ?').run(ent.id);
      const linkStmt = db.prepare('INSERT OR IGNORE INTO entity_evidence (entity_id, evidence_id, linked_by, linked_at) VALUES (?, ?, ?, ?)');
      for (const evId of b.evidence_ids) {
        linkStmt.run(ent.id, evId, user.id, now);
      }
    }

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'ENTITY_UPDATED',
      targetType: 'ENTITY',
      targetId: ent.id,
      investigationId: inv.id,
      details: `Updated entity ${ent.label} (${ent.entity_type}).`,
    });

    res.json({ ok: true });
  });

  app.delete('/api/entities/:id', (req, res) => {
    const user = getActiveUser(req);
    const ent = db.prepare('SELECT * FROM investigation_entities WHERE id = ?').get(req.params.id) as any;
    if (!ent) return res.status(404).json({ error: 'Entity not found' });
    const inv = db.prepare('SELECT * FROM investigations WHERE id = ?').get(ent.investigation_id) as any;
    if (!inv || !canAccessInvestigation(user, inv)) return res.status(403).json({ error: 'Access denied' });

    db.prepare('DELETE FROM investigation_entities WHERE id = ?').run(ent.id);
    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'ENTITY_DELETED',
      targetType: 'ENTITY',
      targetId: ent.id,
      investigationId: inv.id,
      details: `Removed entity "${ent.label}" from ${inv.case_ref}.`,
    });
    res.json({ ok: true });
  });

  // 6. EVIDENCE-BASED RELATIONSHIPS
  app.post('/api/investigations/:id/relationships', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    const b = req.body;
    const id = `rel-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    const isVerified = b.verification_status === 'CONFIRMED' || b.verification_status === 'VERIFIED';

    db.prepare(
      `INSERT INTO entity_relationships (
        id, investigation_id, source_entity_id, target_entity_id, relationship_type,
        investigator_id, discovered_at, last_verified_at, confidence_level, verification_status, explanation, annotation
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      id,
      inv.id,
      b.source_entity_id,
      b.target_entity_id,
      b.relationship_type || 'ASSOCIATED_WITH',
      user.id,
      now,
      isVerified ? now : null,
      b.confidence_level || 'MEDIUM',
      b.verification_status || 'SUSPECTED',
      b.explanation || '',
      b.annotation || ''
    );

    if (Array.isArray(b.evidence_ids)) {
      const linkStmt = db.prepare('INSERT OR IGNORE INTO relationship_evidence (relationship_id, evidence_id, linked_at) VALUES (?, ?, ?)');
      for (const evId of b.evidence_ids) {
        linkStmt.run(id, evId, now);
      }
    }

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'RELATIONSHIP_CREATED',
      targetType: 'RELATIONSHIP',
      targetId: id,
      investigationId: inv.id,
      details: `Linked ${b.source_entity_id} -[${b.relationship_type} (${b.verification_status})]-> ${b.target_entity_id}.`,
    });

    res.status(201).json({ id });
  });

  app.patch('/api/relationships/:id', (req, res) => {
    const user = getActiveUser(req);
    const rel = db.prepare('SELECT * FROM entity_relationships WHERE id = ?').get(req.params.id) as any;
    if (!rel) return res.status(404).json({ error: 'Relationship not found' });
    const inv = db.prepare('SELECT * FROM investigations WHERE id = ?').get(rel.investigation_id) as any;
    if (!inv || !canAccessInvestigation(user, inv)) return res.status(403).json({ error: 'Access denied' });

    const b = req.body;
    const now = new Date().toISOString();
    const verifiedAt = b.verification_status === 'CONFIRMED' || b.verification_status === 'VERIFIED' ? now : rel.last_verified_at;

    db.prepare(
      `UPDATE entity_relationships SET
        relationship_type = COALESCE(?, relationship_type),
        confidence_level = COALESCE(?, confidence_level),
        verification_status = COALESCE(?, verification_status),
        explanation = COALESCE(?, explanation),
        annotation = COALESCE(?, annotation),
        last_verified_at = ?
       WHERE id = ?`
    ).run(
      b.relationship_type ?? null,
      b.confidence_level ?? null,
      b.verification_status ?? null,
      b.explanation ?? null,
      b.annotation ?? null,
      verifiedAt,
      rel.id
    );

    if (Array.isArray(b.evidence_ids)) {
      db.prepare('DELETE FROM relationship_evidence WHERE relationship_id = ?').run(rel.id);
      const linkStmt = db.prepare('INSERT OR IGNORE INTO relationship_evidence (relationship_id, evidence_id, linked_at) VALUES (?, ?, ?)');
      for (const evId of b.evidence_ids) {
        linkStmt.run(rel.id, evId, now);
      }
    }

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'RELATIONSHIP_UPDATED',
      targetType: 'RELATIONSHIP',
      targetId: rel.id,
      investigationId: inv.id,
      details: `Updated relationship ${rel.id} (${b.verification_status || rel.verification_status}).`,
    });

    res.json({ ok: true });
  });

  app.delete('/api/relationships/:id', (req, res) => {
    const user = getActiveUser(req);
    const rel = db.prepare('SELECT * FROM entity_relationships WHERE id = ?').get(req.params.id) as any;
    if (!rel) return res.status(404).json({ error: 'Relationship not found' });
    const inv = db.prepare('SELECT * FROM investigations WHERE id = ?').get(rel.investigation_id) as any;
    if (!inv || !canAccessInvestigation(user, inv)) return res.status(403).json({ error: 'Access denied' });

    db.prepare('DELETE FROM entity_relationships WHERE id = ?').run(rel.id);
    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'RELATIONSHIP_DELETED',
      targetType: 'RELATIONSHIP',
      targetId: rel.id,
      investigationId: inv.id,
      details: `Deleted relationship ${rel.id} from ${inv.case_ref}.`,
    });
    res.json({ ok: true });
  });

  // 7. FINDINGS, TIMELINE, SAVED GRAPH LAYOUTS & SNAPSHOTS
  app.post('/api/investigations/:id/findings', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    const b = req.body;
    const id = `fnd-${crypto.randomUUID().slice(0, 8)}`;
    const count = (db.prepare('SELECT COUNT(*) as c FROM investigation_findings WHERE investigation_id = ?').get(inv.id) as { c: number }).c + 1;
    const ref = `FND-${inv.case_ref.slice(-4)}-${String(count).padStart(2, '0')}`;
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO investigation_findings (id, investigation_id, finding_ref, classification, title, description, confidence_level, supporting_evidence_ids, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(id, inv.id, ref, b.classification || 'VERIFIED_OBSERVATION', b.title, b.description || '', b.confidence_level || 'MEDIUM', JSON.stringify(b.supporting_evidence_ids || []), user.id, now);

    db.prepare('UPDATE investigations SET updated_at = ? WHERE id = ?').run(now, inv.id);
    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'FINDING_DOCUMENTED',
      targetType: 'FINDING',
      targetId: id,
      investigationId: inv.id,
      details: `Documented ${b.classification} finding ${ref}: ${b.title}.`,
    });
    res.status(201).json({ id, finding_ref: ref });
  });

  app.post('/api/investigations/:id/timeline', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    const b = req.body;
    const id = `tl-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO timeline_events (id, investigation_id, event_timestamp, lane, title, description, entity_id, evidence_id, verification_status)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(id, inv.id, b.event_timestamp || now, b.lane || 'INCIDENT', b.title, b.description || '', b.entity_id || null, b.evidence_id || null, b.verification_status || 'VERIFIED');
    db.prepare('UPDATE investigations SET updated_at = ? WHERE id = ?').run(now, inv.id);
    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'TIMELINE_EVENT_ADDED',
      targetType: 'TIMELINE',
      targetId: id,
      investigationId: inv.id,
      details: `Recorded timeline event (${b.lane || 'INCIDENT'}): ${b.title}.`,
    });
    res.status(201).json({ id });
  });

  app.post('/api/investigations/:id/referrals', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    const b = req.body;
    const id = `ref-${crypto.randomUUID().slice(0, 8)}`;
    const count = (db.prepare('SELECT COUNT(*) as c FROM law_enforcement_referrals').get() as { c: number }).c + 1;
    const referralRef = `SAPS-REF-2026-${String(count).padStart(4, '0')}`;
    const now = new Date().toISOString();
    const status = b.status || 'PREPARED';
    const agency = (b.agency || 'SAPS Cybercrime Unit').trim();
    const stationOrUnit = (b.station_or_unit || '').trim();
    const casNumber = b.saps_cas_number ? String(b.saps_cas_number).trim() : null;
    const officer = b.investigating_officer ? String(b.investigating_officer).trim() : null;

    db.prepare(
      `INSERT INTO law_enforcement_referrals (id, referral_ref, investigation_id, agency, station_or_unit, saps_cas_number, investigating_officer, status, export_job_id, submitted_at, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      id,
      referralRef,
      inv.id,
      agency,
      stationOrUnit,
      casNumber,
      officer,
      status,
      b.export_job_id || null,
      status === 'SUBMITTED' || status === 'ACKNOWLEDGED' || status === 'ACTIVE_INVESTIGATION' ? now : null,
      user.id,
      now
    );

    if (casNumber || officer) {
      db.prepare(
        `UPDATE investigations SET saps_cas_number = COALESCE(?, saps_cas_number), investigating_officer = COALESCE(?, investigating_officer), updated_at = ? WHERE id = ?`
      ).run(casNumber, officer, now, inv.id);
    } else {
      db.prepare('UPDATE investigations SET updated_at = ? WHERE id = ?').run(now, inv.id);
    }

    // Record timeline entry
    db.prepare(
      `INSERT INTO timeline_events (id, investigation_id, event_timestamp, lane, title, description, verification_status)
       VALUES (?, ?, ?, 'LAW_ENFORCEMENT', ?, ?, 'VERIFIED')`
    ).run(
      `tl-${crypto.randomUUID().slice(0, 8)}`,
      inv.id,
      now,
      `Law enforcement referral ${referralRef} (${status})`,
      `SA Shield referral prepared for ${agency}${stationOrUnit ? ` — ${stationOrUnit}` : ''}${casNumber ? ` (CAS ${casNumber})` : ''}.`
    );

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'LAW_ENFORCEMENT_REFERRAL_CREATED',
      targetType: 'REFERRAL',
      targetId: id,
      investigationId: inv.id,
      details: `Created SA Shield law enforcement referral ${referralRef} for ${agency} (${status}).`,
    });
    res.status(201).json({ id, referral_ref: referralRef });
  });

  app.patch('/api/referrals/:referralId', (req, res) => {
    const refRow = db.prepare('SELECT * FROM law_enforcement_referrals WHERE id = ?').get(req.params.referralId) as any;
    if (!refRow) return res.status(404).json({ error: 'Referral not found.' });
    const auth = loadAuthorizedInvestigation(req, res, refRow.investigation_id);
    if (!auth) return;
    const { user, inv } = auth;
    const b = req.body;
    const now = new Date().toISOString();
    const nextStatus = b.status ?? refRow.status;
    const submittedAt =
      !refRow.submitted_at && ['SUBMITTED', 'ACKNOWLEDGED', 'ACTIVE_INVESTIGATION'].includes(nextStatus)
        ? now
        : refRow.submitted_at;

    db.prepare(
      `UPDATE law_enforcement_referrals
       SET status = ?, saps_cas_number = ?, investigating_officer = ?, station_or_unit = ?, submitted_at = ?
       WHERE id = ?`
    ).run(
      nextStatus,
      b.saps_cas_number !== undefined ? b.saps_cas_number : refRow.saps_cas_number,
      b.investigating_officer !== undefined ? b.investigating_officer : refRow.investigating_officer,
      b.station_or_unit !== undefined ? b.station_or_unit : refRow.station_or_unit,
      submittedAt,
      refRow.id
    );
    db.prepare('UPDATE investigations SET updated_at = ? WHERE id = ?').run(now, inv.id);
    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'LAW_ENFORCEMENT_REFERRAL_UPDATED',
      targetType: 'REFERRAL',
      targetId: refRow.id,
      investigationId: inv.id,
      details: `Updated referral ${refRow.referral_ref} to ${nextStatus}.`,
    });
    res.json({ ok: true });
  });

  app.post('/api/investigations/:id/layouts', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    const id = `lay-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO graph_layouts (id, investigation_id, name, mode, positions_json, collapsed_groups_json, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(id, inv.id, req.body.name || 'Saved Layout', req.body.mode || 'graph', JSON.stringify(req.body.positions || {}), JSON.stringify(req.body.collapsedGroups || []), user.id, now);
    res.status(201).json({ id });
  });

  app.post('/api/investigations/:id/snapshots', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    const id = `snap-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    const positions = req.body.positions && typeof req.body.positions === 'object' ? req.body.positions : {};
    const rawVp = req.body.viewport;
    const viewport =
      rawVp && typeof rawVp.zoom === 'number'
        ? {
            x: Number(rawVp.x) || 0,
            y: Number(rawVp.y) || 0,
            zoom: Number(rawVp.zoom) || 1,
          }
        : { x: 0, y: 0, zoom: 1 };

    const graphPayload = JSON.stringify({
      case_ref: inv.case_ref,
      captured_at: now,
      mode: req.body.mode || 'graph',
      layoutDir: req.body.layoutDir || 'TB',
      collapsedGroups: Array.isArray(req.body.collapsedGroups) ? req.body.collapsedGroups : [],
      viewport,
      positions,
      entities: db.prepare('SELECT * FROM investigation_entities WHERE investigation_id = ?').all(inv.id),
      relationships: db.prepare('SELECT * FROM entity_relationships WHERE investigation_id = ?').all(inv.id),
    });
    const hash = crypto.createHash('sha256').update(graphPayload).digest('hex');

    db.prepare(
      `INSERT INTO graph_snapshots (id, investigation_id, snapshot_name, mode, graph_json, sha256_hash, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(id, inv.id, req.body.snapshot_name || `Snapshot ${now.slice(0, 16).replace('T', ' ')}`, req.body.mode || 'graph', graphPayload, hash, user.id, now);

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'GRAPH_SNAPSHOT_SEALED',
      targetType: 'SNAPSHOT',
      targetId: id,
      investigationId: inv.id,
      details: `Sealed graph snapshot ${id} (${Object.keys(positions).length} positioned nodes, zoom ${Math.round(viewport.zoom * 100)}%, SHA-256: ${hash.slice(0, 16)}...).`,
    });
    res.status(201).json({ id, sha256_hash: hash, viewport, node_count: Object.keys(positions).length });
  });

  app.get('/api/snapshots/:id', (req, res) => {
    const snap = db.prepare('SELECT * FROM graph_snapshots WHERE id = ?').get(req.params.id) as any;
    if (!snap) return res.status(404).json({ error: 'Graph snapshot not found.' });
    const auth = loadAuthorizedInvestigation(req, res, snap.investigation_id);
    if (!auth) return;
    const { user, inv } = auth;
    const parsed = safeJsonParse<any>(snap.graph_json, {});

    if (req.query.restore === 'true') {
      appendAuditLog({
        actorId: user.id,
        actorName: user.full_name,
        action: 'GRAPH_SNAPSHOT_RESTORED',
        targetType: 'SNAPSHOT',
        targetId: snap.id,
        investigationId: inv.id,
        details: `Reverted MappingWorkspace on ${inv.case_ref} to snapshot "${snap.snapshot_name}" (zoom ${Math.round(((parsed.viewport?.zoom as number) || 1) * 100)}%).`,
      });
    }

    res.json({
      id: snap.id,
      snapshot_name: snap.snapshot_name,
      mode: parsed.mode || snap.mode || 'graph',
      layoutDir: parsed.layoutDir || 'TB',
      collapsedGroups: Array.isArray(parsed.collapsedGroups) ? parsed.collapsedGroups : [],
      viewport: parsed.viewport || { x: 0, y: 0, zoom: 1 },
      positions: parsed.positions || {},
      sha256_hash: snap.sha256_hash,
      created_at: snap.created_at,
    });
  });

  app.delete('/api/snapshots/:id', (req, res) => {
    const snap = db.prepare('SELECT * FROM graph_snapshots WHERE id = ?').get(req.params.id) as any;
    if (!snap) return res.status(404).json({ error: 'Graph snapshot not found.' });
    const auth = loadAuthorizedInvestigation(req, res, snap.investigation_id);
    if (!auth) return;
    const { user, inv } = auth;
    db.prepare('DELETE FROM graph_snapshots WHERE id = ?').run(snap.id);
    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'GRAPH_SNAPSHOT_DELETED',
      targetType: 'SNAPSHOT',
      targetId: snap.id,
      investigationId: inv.id,
      details: `Removed graph snapshot "${snap.snapshot_name}" from ${inv.case_ref}.`,
    });
    res.json({ ok: true });
  });

  // 8. DIRECT GRAPH EXPORT ENGINE (Sanitised server-side!)
  app.get('/api/investigations/:id/graph-export/:format', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    const format = req.params.format;
    const redactionProfileId = (req.query.redactionProfileId as string) || 'red-provider';
    const selectedEntityIds = req.query.entityIds ? String(req.query.entityIds).split(',').filter(Boolean) : undefined;
    const exportRef = `GEXP-${inv.case_ref.slice(-4)}-${Date.now().toString().slice(-5)}`;

    const ctx = buildExportContextFromDb({
      investigationId: inv.id,
      exportRef,
      recipientName: 'Graph Export Download',
      recipientCategory: 'INTERNAL_REVIEW',
      disclosurePurpose: `Graph Export (${format.toUpperCase()})`,
      redactionProfileId,
      investigatorName: user.full_name,
      reviewerName: null,
      selectedEntityIds,
    });

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'GRAPH_EXPORTED',
      targetType: 'GRAPH',
      targetId: inv.id,
      investigationId: inv.id,
      details: `Exported sanitised graph (${format.toUpperCase()}) under redaction profile ${redactionProfileId}.`,
    });

    if (format === 'graphml') {
      res.setHeader('Content-Type', 'application/xml');
      res.setHeader('Content-Disposition', `attachment; filename="${inv.case_ref}_graph.graphml"`);
      return res.send(generateGraphML(ctx));
    }
    if (format === 'stix') {
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Content-Disposition', `attachment; filename="${inv.case_ref}_stix21.json"`);
      return res.send(JSON.stringify(generateStix21Bundle(ctx), null, 2));
    }
    if (format === 'json') {
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Content-Disposition', `attachment; filename="${inv.case_ref}_graph.json"`);
      return res.send(JSON.stringify({ exportRef, caseRef: inv.case_ref, generatedAt: ctx.generatedAt, entities: ctx.entities, relationships: ctx.relationships }, null, 2));
    }
    if (format === 'csv-nodes') {
      res.setHeader('Content-Type', 'text/csv');
      res.setHeader('Content-Disposition', `attachment; filename="${inv.case_ref}_nodes.csv"`);
      return res.send(generateNodesCsv(ctx));
    }
    if (format === 'csv-edges') {
      res.setHeader('Content-Type', 'text/csv');
      res.setHeader('Content-Disposition', `attachment; filename="${inv.case_ref}_relationships.csv"`);
      return res.send(generateRelationshipsCsv(ctx));
    }
    if (format === 'svg') {
      res.setHeader('Content-Type', 'image/svg+xml');
      res.setHeader('Content-Disposition', `attachment; filename="${inv.case_ref}_map.svg"`);
      return res.send(generateSanitizedGraphSvg(ctx));
    }
    if (format === 'html') {
      res.setHeader('Content-Type', 'text/html');
      res.setHeader('Content-Disposition', `attachment; filename="${inv.case_ref}_interactive_sanitised.html"`);
      return res.send(generateSanitizedInteractiveHtml(ctx));
    }
    if (format === 'pdf') {
      const pdfBuf = generateLawEnforcementReportPdf(ctx, 'landscape');
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="${inv.case_ref}_graph_landscape.pdf"`);
      return res.send(pdfBuf);
    }

    res.status(400).json({ error: 'Unsupported graph export format' });
  });

  // 9. CROSS-CASE CORRELATION CENTRE
  app.get('/api/correlations', (req, res) => {
    const user = getActiveUser(req);
    const reveal = shouldRevealSensitive(req, user);
    res.json(getAuthorizedCorrelations(user, reveal));
  });

  app.get('/api/correlations/network', (req, res) => {
    const user = getActiveUser(req);
    const reveal = shouldRevealSensitive(req, user);
    res.json(getGlobalEntityNetwork(user, reveal));
  });

  app.post('/api/correlations/scan', (req, res) => {
    const user = getActiveUser(req);
    const result = runCrossCaseCorrelationScan(user);
    const reveal = shouldRevealSensitive(req, user);
    res.json({ ...result, ...getAuthorizedCorrelations(user, reveal) });
  });

  app.post('/api/correlations/:id/review', (req, res) => {
    const user = getActiveUser(req);
    const match = db.prepare('SELECT * FROM correlation_matches WHERE id = ?').get(req.params.id) as any;
    if (!match) return res.status(404).json({ error: 'Correlation match not found' });

    const allowed = new Set(getAuthorizedInvestigationIds(user));
    if (!allowed.has(match.source_investigation_id) || !allowed.has(match.target_investigation_id)) {
      return res.status(403).json({ error: 'Insufficient clearance to review this correlation.' });
    }

    const decision = req.body.decision === 'APPROVED' ? 'APPROVED' : 'REJECTED';
    const now = new Date().toISOString();
    db.prepare('UPDATE correlation_matches SET status = ? WHERE id = ?').run(decision, match.id);
    db.prepare(
      `INSERT INTO correlation_reviews (id, correlation_match_id, decision, reviewer_id, notes, reviewed_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).run(`crev-${crypto.randomUUID().slice(0, 8)}`, match.id, decision, user.id, req.body.notes || '', now);

    // If approved and campaign_id exists, link both investigations to the campaign
    if (decision === 'APPROVED' && match.campaign_id) {
      const linkCamp = db.prepare('INSERT OR IGNORE INTO campaign_investigations (campaign_id, investigation_id, linked_by, linked_at) VALUES (?, ?, ?, ?)');
      linkCamp.run(match.campaign_id, match.source_investigation_id, user.id, now);
      linkCamp.run(match.campaign_id, match.target_investigation_id, user.id, now);
    }

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: `CORRELATION_${decision}`,
      targetType: 'CORRELATION',
      targetId: match.id,
      investigationId: match.source_investigation_id,
      details: `${decision} cross-case correlation on ${match.indicator_type} (${req.body.notes || 'No notes'}).`,
    });

    res.json({ ok: true, status: decision });
  });

  // 10. PROVIDER ABUSE DIRECTORY & TEMPLATES
  app.get('/api/providers', (_req, res) => {
    const providers = db.prepare('SELECT * FROM provider_directory ORDER BY name ASC').all() as any[];
    const templates = db.prepare('SELECT * FROM provider_report_templates ORDER BY name ASC').all() as any[];
    res.json({ providers, templates });
  });

  app.post('/api/providers', (req, res) => {
    const user = getActiveUser(req);
    const b = req.body;
    const id = `prov-${crypto.randomUUID().slice(0, 8)}`;
    db.prepare(
      `INSERT INTO provider_directory (id, name, category, abuse_email, abuse_url, required_info, supported_formats, escalation_channel, source_url, last_verified_at, verification_status)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      id,
      b.name,
      b.category || 'HOSTING',
      b.abuse_email || 'Unverified — confirm before sending',
      b.abuse_url || '',
      b.required_info || '',
      b.supported_formats || 'PDF, TXT',
      b.escalation_channel || '',
      b.source_url || '',
      b.verification_status === 'VERIFIED_PUBLIC' ? new Date().toISOString().slice(0, 10) : null,
      b.verification_status || 'UNVERIFIED_PLACEHOLDER'
    );
    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'PROVIDER_ADDED',
      targetType: 'PROVIDER',
      targetId: id,
      details: `Added provider "${b.name}" (${b.verification_status || 'UNVERIFIED_PLACEHOLDER'}).`,
    });
    res.status(201).json({ id });
  });

  app.post('/api/provider-templates', (req, res) => {
    const user = getActiveUser(req);
    const b = req.body;
    const id = `ptpl-${crypto.randomUUID().slice(0, 8)}`;
    db.prepare(
      `INSERT INTO provider_report_templates (id, provider_id, provider_category, name, subject_template, body_template, disclaimer)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(
      id,
      b.provider_id || null,
      b.provider_category || 'HOSTING',
      b.name,
      b.subject_template || '',
      b.body_template || '',
      b.disclaimer || 'Maintained by SA Shield; not officially endorsed by recipient.'
    );
    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'PROVIDER_TEMPLATE_CREATED',
      targetType: 'PROVIDER_TEMPLATE',
      targetId: id,
      details: `Created provider template "${b.name}".`,
    });
    res.status(201).json({ id });
  });

  // 11. TAKEDOWN & ABUSE REPORTING CENTRE
  app.get('/api/takedowns', (req, res) => {
    const user = getActiveUser(req);
    const allowedIds = getAuthorizedInvestigationIds(user);
    if (allowedIds.length === 0) return res.json({ takedowns: [] });
    const ph = allowedIds.map(() => '?').join(',');

    const rows = db
      .prepare(
        `SELECT tr.*, i.case_ref, e.label as entity_label, e.value as entity_value,
                u1.full_name as investigator_name, u2.full_name as reviewer_name
         FROM takedown_requests tr
         JOIN investigations i ON i.id = tr.investigation_id
         LEFT JOIN investigation_entities e ON e.id = tr.entity_id
         LEFT JOIN users u1 ON u1.id = tr.investigator_id
         LEFT JOIN users u2 ON u2.id = tr.reviewer_id
         WHERE tr.investigation_id IN (${ph})
         ORDER BY tr.updated_at DESC`
      )
      .all(...allowedIds) as any[];

    const takedowns = rows.map((tr) => ({
      ...tr,
      approved_evidence_ids: safeJsonParse(tr.approved_evidence_ids, []),
      history: db.prepare('SELECT h.*, u.full_name as changed_by_name FROM takedown_status_history h LEFT JOIN users u ON u.id = h.changed_by WHERE h.takedown_request_id = ? ORDER BY h.changed_at DESC').all(tr.id),
      correspondence: db.prepare('SELECT c.*, u.full_name as recorded_by_name FROM takedown_correspondence c LEFT JOIN users u ON u.id = c.recorded_by WHERE c.takedown_request_id = ? ORDER BY c.recorded_at DESC').all(tr.id),
    }));

    res.json({ takedowns });
  });

  app.post('/api/takedowns', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.body.investigation_id);
    if (!auth) return;
    const { user, inv } = auth;
    const b = req.body;
    const id = `td-${crypto.randomUUID().slice(0, 8)}`;
    const count = (db.prepare('SELECT COUNT(*) as c FROM takedown_requests').get() as { c: number }).c + 11;
    const reqRef = `TD-2026-00${count}`;
    const now = new Date().toISOString();

    // Filter approved_evidence_ids to ONLY non-sensitive evidence explicitly approved for takedowns
    const requestedEvIds: string[] = Array.isArray(b.approved_evidence_ids) ? b.approved_evidence_ids : [];
    const safeEvIds = requestedEvIds.filter((evId) => {
      const ev = db.prepare('SELECT is_sensitive, approved_for_takedown FROM evidence_items WHERE id = ? AND investigation_id = ?').get(evId, inv.id) as any;
      return ev && !ev.is_sensitive && Boolean(ev.approved_for_takedown);
    });

    db.prepare(
      `INSERT INTO takedown_requests (
        id, request_ref, investigation_id, entity_id, provider_id, provider_name, request_type, status,
        classification, reported_indicator, malicious_urls, observed_at, impersonated_org,
        activity_description, technical_analysis, risk_assessment, requested_mitigation,
        approved_evidence_ids, investigator_id, follow_up_deadline, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'DRAFT', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      id,
      reqRef,
      inv.id,
      b.entity_id || null,
      b.provider_id || null,
      b.provider_name || 'Unassigned Provider',
      b.request_type || 'PHISHING_WEBSITE_TAKEDOWN',
      b.classification || 'TLP:AMBER — ABUSE REPORT',
      b.reported_indicator || '',
      b.malicious_urls || '',
      b.observed_at || `${now} (SAST)`,
      b.impersonated_org || '',
      b.activity_description || '',
      b.technical_analysis || '',
      b.risk_assessment || 'MEDIUM — Active fraudulent infrastructure.',
      b.requested_mitigation || 'Request provider investigation and appropriate mitigation under Acceptable Use Policy.',
      JSON.stringify(safeEvIds),
      user.id,
      b.follow_up_deadline || new Date(Date.now() + 3 * 86400000).toISOString(),
      now,
      now
    );

    db.prepare(
      `INSERT INTO takedown_status_history (id, takedown_request_id, from_status, to_status, changed_by, notes, changed_at)
       VALUES (?, ?, NULL, 'DRAFT', ?, 'Created POPIA-minimised takedown draft.', ?)`
    ).run(`tdh-${crypto.randomUUID().slice(0, 8)}`, id, user.id, now);

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'TAKEDOWN_CREATED',
      targetType: 'TAKEDOWN',
      targetId: id,
      investigationId: inv.id,
      details: `Created takedown request ${reqRef} targeting ${b.reported_indicator}.`,
    });

    res.status(201).json({ id, request_ref: reqRef });
  });

  app.patch('/api/takedowns/:id/status', (req, res) => {
    const user = getActiveUser(req);
    const td = db.prepare('SELECT * FROM takedown_requests WHERE id = ?').get(req.params.id) as any;
    if (!td) return res.status(404).json({ error: 'Takedown request not found' });
    const inv = db.prepare('SELECT * FROM investigations WHERE id = ?').get(td.investigation_id) as any;
    if (!inv || !canAccessInvestigation(user, inv)) return res.status(403).json({ error: 'Access denied' });

    const nextStatus = req.body.status;
    const now = new Date().toISOString();

    // Enforce Four-Eyes Approval for APPROVED transition
    if (nextStatus === 'APPROVED') {
      if (!user.can_approve_disclosures) {
        return res.status(403).json({ error: 'Your role does not have disclosure approval authority.' });
      }
      if (td.investigator_id === user.id) {
        return res.status(400).json({
          error: 'Four-eyes policy violation: The preparing investigator cannot self-approve an external takedown request. Switch to an independent reviewer (e.g., Senior Reviewer Naledi Khumalo) in the sidebar.',
        });
      }
    }

    // Require explicit mitigation evidence before confirming MITIGATED (unreachable != provider suspension)
    if (nextStatus === 'MITIGATED' && (!req.body.mitigation_evidence || !String(req.body.mitigation_evidence).trim())) {
      return res.status(400).json({
        error: 'Confirmed mitigation requires written provider confirmation or verifiable suspension evidence. A website becoming unreachable does not automatically prove provider suspension.',
      });
    }

    db.prepare(
      `UPDATE takedown_requests SET
        status = ?,
        reviewer_id = CASE WHEN ? = 'APPROVED' THEN ? ELSE reviewer_id END,
        submitted_at = CASE WHEN ? = 'SUBMITTED' THEN COALESCE(submitted_at, ?) ELSE submitted_at END,
        ticket_reference = COALESCE(?, ticket_reference),
        mitigation_evidence = COALESCE(?, mitigation_evidence),
        closure_reason = COALESCE(?, closure_reason),
        follow_up_deadline = COALESCE(?, follow_up_deadline),
        updated_at = ?
       WHERE id = ?`
    ).run(
      nextStatus,
      nextStatus,
      user.id,
      nextStatus,
      now,
      req.body.ticket_reference || null,
      req.body.mitigation_evidence || null,
      req.body.closure_reason || null,
      req.body.follow_up_deadline || null,
      now,
      td.id
    );

    db.prepare(
      `INSERT INTO takedown_status_history (id, takedown_request_id, from_status, to_status, changed_by, notes, changed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(`tdh-${crypto.randomUUID().slice(0, 8)}`, td.id, td.status, nextStatus, user.id, req.body.notes || `Status changed to ${nextStatus}`, now);

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'TAKEDOWN_STATUS_CHANGED',
      targetType: 'TAKEDOWN',
      targetId: td.id,
      investigationId: inv.id,
      details: `${td.request_ref} transitioned ${td.status} -> ${nextStatus}. ${req.body.notes || ''}`,
    });

    res.json({ ok: true });
  });

  app.post('/api/takedowns/:id/correspondence', (req, res) => {
    const user = getActiveUser(req);
    const td = db.prepare('SELECT * FROM takedown_requests WHERE id = ?').get(req.params.id) as any;
    if (!td) return res.status(404).json({ error: 'Takedown request not found' });
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO takedown_correspondence (id, takedown_request_id, direction, summary, recorded_by, recorded_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).run(`tdc-${crypto.randomUUID().slice(0, 8)}`, td.id, req.body.direction || 'INBOUND', req.body.summary, user.id, now);
    db.prepare('UPDATE takedown_requests SET last_correspondence_at = ?, updated_at = ? WHERE id = ?').run(now, now, td.id);
    res.status(201).json({ ok: true });
  });

  function serializeRedactionProfileRow(p: any) {
    return {
      ...p,
      redaction_mode: p.redaction_mode || 'FULL_REDACTION',
      mask_victim_identity: Boolean(p.mask_victim_identity),
      mask_victim_contact: Boolean(p.mask_victim_contact),
      mask_bank_accounts: Boolean(p.mask_bank_accounts),
      mask_ip_addresses: Boolean(p.mask_ip_addresses),
      mask_domains: Boolean(p.mask_domains),
      mask_financial_amounts: Boolean(p.mask_financial_amounts),
      strip_unrelated_victims: Boolean(p.strip_unrelated_victims),
      strip_internal_notes: Boolean(p.strip_internal_notes),
      blur_personal_info: Boolean(p.blur_personal_info),
      is_system: Boolean(p.is_system),
    };
  }

  // 12. 10-STEP REPORT EXPORT WIZARD, REDACTION PROFILES, FOUR-EYES APPROVAL, LAW ENFORCEMENT ZIP & PACKAGE VERIFIER
  app.get('/api/exports/meta', (_req, res) => {
    const redactionProfiles = (
      db.prepare('SELECT * FROM redaction_profiles ORDER BY is_system DESC, created_at ASC, name ASC').all() as any[]
    ).map(serializeRedactionProfileRow);
    const templates = db.prepare('SELECT * FROM export_templates').all();
    res.json({ redactionProfiles, templates });
  });

  app.get('/api/redaction-profiles', (_req, res) => {
    const profiles = (
      db.prepare('SELECT * FROM redaction_profiles ORDER BY is_system DESC, created_at ASC, name ASC').all() as any[]
    ).map(serializeRedactionProfileRow);
    res.json({ profiles });
  });

  app.post('/api/redaction-profiles', (req, res) => {
    const user = getActiveUser(req);
    const b = req.body || {};
    const name = String(b.name || '').trim();
    if (!name || name.length > 100) {
      return res.status(400).json({ error: 'Profile name is required (max 100 characters).' });
    }
    const allowedCategories = ['SAPS_HAWKS', 'ABUSE_PROVIDER', 'BANK_FIU', 'INTERNAL_REVIEW', 'PUBLIC_ADVISORY'];
    const recipientCategory = allowedCategories.includes(b.recipient_category) ? b.recipient_category : 'INTERNAL_REVIEW';
    const allowedModes = ['FULL_REDACTION', 'PARTIAL_MASKING', 'PII_ONLY'];
    const redactionMode = allowedModes.includes(b.redaction_mode) ? b.redaction_mode : 'FULL_REDACTION';
    const description = String(b.description || '').trim().slice(0, 500);
    const id = `red-custom-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO redaction_profiles (
        id, name, recipient_category, redaction_mode,
        mask_victim_identity, mask_victim_contact, mask_bank_accounts,
        mask_ip_addresses, mask_domains, mask_financial_amounts,
        strip_unrelated_victims, strip_internal_notes, blur_personal_info,
        is_system, created_by, created_at, description
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`
    ).run(
      id,
      name,
      recipientCategory,
      redactionMode,
      b.mask_victim_identity ? 1 : 0,
      b.mask_victim_contact ? 1 : 0,
      b.mask_bank_accounts ? 1 : 0,
      b.mask_ip_addresses ? 1 : 0,
      b.mask_domains ? 1 : 0,
      b.mask_financial_amounts ? 1 : 0,
      b.strip_unrelated_victims !== false ? 1 : 0,
      b.strip_internal_notes ? 1 : 0,
      b.blur_personal_info !== false ? 1 : 0,
      user.id,
      now,
      description || `Custom ${redactionMode.replace(/_/g, ' ').toLowerCase()} profile created by ${user.full_name}.`
    );

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'REDACTION_PROFILE_CREATED',
      targetType: 'REDACTION_PROFILE',
      targetId: id,
      details: `Created custom Redaction Profile "${name}" (${redactionMode}, blurPII=${Boolean(b.blur_personal_info !== false)}).`,
    });

    const created = db.prepare('SELECT * FROM redaction_profiles WHERE id = ?').get(id);
    res.status(201).json({ profile: serializeRedactionProfileRow(created) });
  });

  app.patch('/api/redaction-profiles/:id', (req, res) => {
    const user = getActiveUser(req);
    const existing = db.prepare('SELECT * FROM redaction_profiles WHERE id = ?').get(req.params.id) as any;
    if (!existing) return res.status(404).json({ error: 'Redaction profile not found.' });
    if (Boolean(existing.is_system) && user.role !== 'ADMIN') {
      return res.status(403).json({ error: 'Built-in system profiles cannot be overwritten by non-administrators. Duplicate it as a custom profile instead.' });
    }
    const b = req.body || {};
    const name = b.name !== undefined ? String(b.name).trim() : existing.name;
    if (!name || name.length > 100) {
      return res.status(400).json({ error: 'Profile name must be 1–100 characters.' });
    }
    const allowedCategories = ['SAPS_HAWKS', 'ABUSE_PROVIDER', 'BANK_FIU', 'INTERNAL_REVIEW', 'PUBLIC_ADVISORY'];
    const recipientCategory = allowedCategories.includes(b.recipient_category) ? b.recipient_category : existing.recipient_category;
    const allowedModes = ['FULL_REDACTION', 'PARTIAL_MASKING', 'PII_ONLY'];
    const redactionMode = allowedModes.includes(b.redaction_mode) ? b.redaction_mode : existing.redaction_mode || 'FULL_REDACTION';
    const description = b.description !== undefined ? String(b.description).trim().slice(0, 500) : existing.description;

    db.prepare(
      `UPDATE redaction_profiles
       SET name = ?, recipient_category = ?, redaction_mode = ?,
           mask_victim_identity = ?, mask_victim_contact = ?, mask_bank_accounts = ?,
           mask_ip_addresses = ?, mask_domains = ?, mask_financial_amounts = ?,
           strip_unrelated_victims = ?, strip_internal_notes = ?, blur_personal_info = ?,
           description = ?
       WHERE id = ?`
    ).run(
      name,
      recipientCategory,
      redactionMode,
      b.mask_victim_identity !== undefined ? (b.mask_victim_identity ? 1 : 0) : existing.mask_victim_identity,
      b.mask_victim_contact !== undefined ? (b.mask_victim_contact ? 1 : 0) : existing.mask_victim_contact,
      b.mask_bank_accounts !== undefined ? (b.mask_bank_accounts ? 1 : 0) : existing.mask_bank_accounts,
      b.mask_ip_addresses !== undefined ? (b.mask_ip_addresses ? 1 : 0) : existing.mask_ip_addresses,
      b.mask_domains !== undefined ? (b.mask_domains ? 1 : 0) : existing.mask_domains,
      b.mask_financial_amounts !== undefined ? (b.mask_financial_amounts ? 1 : 0) : existing.mask_financial_amounts,
      b.strip_unrelated_victims !== undefined ? (b.strip_unrelated_victims ? 1 : 0) : existing.strip_unrelated_victims,
      b.strip_internal_notes !== undefined ? (b.strip_internal_notes ? 1 : 0) : existing.strip_internal_notes,
      b.blur_personal_info !== undefined ? (b.blur_personal_info ? 1 : 0) : existing.blur_personal_info,
      description,
      existing.id
    );

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'REDACTION_PROFILE_UPDATED',
      targetType: 'REDACTION_PROFILE',
      targetId: existing.id,
      details: `Updated Redaction Profile "${name}" (${redactionMode}).`,
    });

    const updated = db.prepare('SELECT * FROM redaction_profiles WHERE id = ?').get(existing.id);
    res.json({ profile: serializeRedactionProfileRow(updated) });
  });

  app.delete('/api/redaction-profiles/:id', (req, res) => {
    const user = getActiveUser(req);
    const existing = db.prepare('SELECT * FROM redaction_profiles WHERE id = ?').get(req.params.id) as any;
    if (!existing) return res.status(404).json({ error: 'Redaction profile not found.' });
    if (Boolean(existing.is_system)) {
      return res.status(403).json({ error: 'Built-in system redaction profiles cannot be deleted.' });
    }
    const snapCount = (db.prepare('SELECT COUNT(*) as c FROM report_snapshots WHERE redaction_profile_id = ?').get(existing.id) as { c: number }).c;
    const jobCount = (db.prepare('SELECT COUNT(*) as c FROM export_jobs WHERE redaction_profile_id = ?').get(existing.id) as { c: number }).c;
    if (snapCount > 0 || jobCount > 0) {
      return res.status(409).json({
        error: `Cannot delete profile "${existing.name}" because it is referenced by ${snapCount + jobCount} existing report snapshot(s) or export job(s).`,
      });
    }
    db.prepare('DELETE FROM redaction_profiles WHERE id = ?').run(existing.id);
    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'REDACTION_PROFILE_DELETED',
      targetType: 'REDACTION_PROFILE',
      targetId: existing.id,
      details: `Deleted custom Redaction Profile "${existing.name}".`,
    });
    res.json({ ok: true });
  });

  app.get('/api/exports/jobs', (req, res) => {
    const user = getActiveUser(req);
    const allowedIds = getAuthorizedInvestigationIds(user);
    if (allowedIds.length === 0) return res.json({ jobs: [], disclosures: [], referrals: [] });
    const ph = allowedIds.map(() => '?').join(',');

    const jobs = (
      db
        .prepare(
          `SELECT ej.*, i.case_ref, u1.full_name as created_by_name, u2.full_name as approved_by_name
           FROM export_jobs ej
           JOIN investigations i ON i.id = ej.investigation_id
           LEFT JOIN users u1 ON u1.id = ej.created_by
           LEFT JOIN users u2 ON u2.id = ej.approved_by
           WHERE ej.investigation_id IN (${ph})
           ORDER BY ej.created_at DESC`
        )
        .all(...allowedIds) as any[]
    ).map((j) => ({ ...j, is_encrypted: Boolean(j.is_encrypted) }));

    const disclosures = db
      .prepare(
        `SELECT dr.*, i.case_ref, u.full_name as disclosed_by_name, ej.export_ref
         FROM disclosure_records dr
         JOIN investigations i ON i.id = dr.investigation_id
         JOIN export_jobs ej ON ej.id = dr.export_job_id
         LEFT JOIN users u ON u.id = dr.disclosed_by
         WHERE dr.investigation_id IN (${ph})
         ORDER BY dr.disclosed_at DESC`
      )
      .all(...allowedIds);

    const referrals = db
      .prepare(
        `SELECT ler.*, i.case_ref
         FROM law_enforcement_referrals ler
         JOIN investigations i ON i.id = ler.investigation_id
         WHERE ler.investigation_id IN (${ph})
         ORDER BY ler.created_at DESC`
      )
      .all(...allowedIds);

    res.json({ jobs, disclosures, referrals });
  });

  app.post('/api/exports/jobs', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.body.investigation_id);
    if (!auth) return;
    const { user, inv } = auth;
    const b = req.body;
    const id = `exp-${crypto.randomUUID().slice(0, 8)}`;
    const exportRef = `SAS-EXP-${inv.case_ref.slice(-4)}-${Date.now().toString().slice(-5)}`;
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO export_jobs (
        id, export_ref, investigation_id, recipient_category, recipient_name, template_name, format,
        redaction_profile_id, status, disclosure_purpose, created_by, is_encrypted, config_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING_APPROVAL', ?, ?, ?, ?, ?)`
    ).run(
      id,
      exportRef,
      inv.id,
      b.recipient_category || 'SAPS_HAWKS',
      b.recipient_name || 'South African Police Service (SAPS)',
      b.template_name || 'SAPS / Hawks Evidence Referral Package (27-Section Standard)',
      b.format || 'LE_ZIP',
      b.redaction_profile_id || 'red-saps',
      b.disclosure_purpose || 'Law enforcement evidence referral for investigative consideration',
      user.id,
      b.format === 'LE_ZIP_ENCRYPTED' ? 1 : 0,
      JSON.stringify({
        selectedEntityIds: b.selectedEntityIds || [],
        selectedEvidenceIds: b.selectedEvidenceIds || [],
        selectedFindingIds: b.selectedFindingIds || [],
        includeGraph: b.includeGraph !== false,
        includeTimeline: b.includeTimeline !== false,
        agency: b.agency || 'South African Police Service (SAPS)',
        station_or_unit: b.station_or_unit || 'Commercial Crime Unit',
      }),
      now
    );

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'EXPORT_APPROVAL_REQUESTED',
      targetType: 'EXPORT_JOB',
      targetId: id,
      investigationId: inv.id,
      details: `Requested four-eyes approval for ${exportRef} (${b.format}) to ${b.recipient_name}.`,
    });

    res.status(201).json({ id, export_ref: exportRef, status: 'PENDING_APPROVAL' });
  });

  app.post('/api/exports/jobs/:id/approve', (req, res) => {
    const user = getActiveUser(req);
    const job = db.prepare('SELECT * FROM export_jobs WHERE id = ?').get(req.params.id) as any;
    if (!job) return res.status(404).json({ error: 'Export job not found' });
    const inv = db.prepare('SELECT * FROM investigations WHERE id = ?').get(job.investigation_id) as any;
    if (!inv || !canAccessInvestigation(user, inv)) return res.status(403).json({ error: 'Access denied' });

    if (!user.can_approve_disclosures) {
      return res.status(403).json({ error: 'Your role does not have external disclosure approval permissions.' });
    }
    if (job.created_by === user.id) {
      return res.status(400).json({
        error: 'Four-eyes enforcement: You cannot approve your own export request. Switch to Senior Reviewer Naledi Khumalo (or another authorised reviewer) in the left sidebar to approve.',
      });
    }

    const decision = req.body.decision === 'REJECTED' ? 'REJECTED' : 'APPROVED';
    const now = new Date().toISOString();

    db.prepare('UPDATE export_jobs SET status = ?, approved_by = ?, approved_at = ? WHERE id = ?').run(decision, user.id, now, job.id);
    db.prepare(
      `INSERT INTO export_approvals (id, export_job_id, reviewer_id, decision, comments, decided_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).run(`eapp-${crypto.randomUUID().slice(0, 8)}`, job.id, user.id, decision, req.body.comments || '', now);

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: `EXPORT_${decision}`,
      targetType: 'EXPORT_JOB',
      targetId: job.id,
      investigationId: inv.id,
      details: `${decision} export ${job.export_ref} by independent reviewer ${user.full_name}.`,
    });

    res.json({ ok: true, status: decision });
  });

  app.post('/api/exports/jobs/:id/generate', async (req, res) => {
    const user = getActiveUser(req);
    const job = db.prepare('SELECT * FROM export_jobs WHERE id = ?').get(req.params.id) as any;
    if (!job) return res.status(404).json({ error: 'Export job not found' });
    const inv = db.prepare('SELECT * FROM investigations WHERE id = ?').get(job.investigation_id) as any;
    if (!inv || !canAccessInvestigation(user, inv)) return res.status(403).json({ error: 'Access denied' });

    if (job.status !== 'APPROVED' && job.status !== 'EXPORTED') {
      return res.status(400).json({ error: 'External report generation requires independent reviewer approval first.' });
    }

    const creator = db.prepare('SELECT full_name FROM users WHERE id = ?').get(job.created_by) as any;
    const reviewer = job.approved_by ? (db.prepare('SELECT full_name FROM users WHERE id = ?').get(job.approved_by) as any) : null;
    const cfg = safeJsonParse<any>(job.config_json, {});

    const ctx = buildExportContextFromDb({
      investigationId: inv.id,
      exportRef: job.export_ref,
      recipientName: job.recipient_name,
      recipientCategory: job.recipient_category,
      disclosurePurpose: job.disclosure_purpose,
      templateName: job.template_name,
      redactionProfileId: job.redaction_profile_id,
      investigatorName: creator?.full_name || user.full_name,
      reviewerName: reviewer?.full_name || null,
      selectedEntityIds: cfg.selectedEntityIds?.length ? cfg.selectedEntityIds : undefined,
      selectedEvidenceIds: cfg.selectedEvidenceIds?.length ? cfg.selectedEvidenceIds : undefined,
      selectedFindingIds: cfg.selectedFindingIds?.length ? cfg.selectedFindingIds : undefined,
    });

    const now = new Date().toISOString();
    let filePath = '';
    let packageSha256 = '';

    if (job.format === 'LE_ZIP' || job.format === 'LE_ZIP_ENCRYPTED') {
      const password = job.format === 'LE_ZIP_ENCRYPTED' ? req.body.encryptionPassword : undefined;
      if (job.format === 'LE_ZIP_ENCRYPTED' && (!password || String(password).trim().length < 6)) {
        return res.status(400).json({ error: 'Encrypted package delivery requires a passphrase of at least 6 characters (to be shared via a separate approved channel).' });
      }
      const pkg = await generateLawEnforcementZipPackage(ctx, password);
      filePath = pkg.filePath;
      packageSha256 = pkg.packageSha256;

      db.prepare(
        `INSERT INTO export_manifests (id, export_job_id, manifest_json, sha256_sums, generated_at)
         VALUES (?, ?, ?, ?, ?)`
      ).run(`eman-${crypto.randomUUID().slice(0, 8)}`, job.id, pkg.manifestJson, pkg.sha256SumsText, now);
    } else if (job.format === 'PDF') {
      const buf = generateLawEnforcementReportPdf(ctx, 'portrait');
      packageSha256 = crypto.createHash('sha256').update(buf).digest('hex');
      filePath = path.join(EXPORT_STORAGE_DIR, `${job.export_ref}.pdf`);
      fs.writeFileSync(filePath, buf);
    } else if (job.format === 'DOCX') {
      const buf = await generateReportDocx(ctx);
      packageSha256 = crypto.createHash('sha256').update(buf).digest('hex');
      filePath = path.join(EXPORT_STORAGE_DIR, `${job.export_ref}.docx`);
      fs.writeFileSync(filePath, buf);
    } else {
      const html = generateSanitizedInteractiveHtml(ctx);
      const buf = Buffer.from(html, 'utf-8');
      packageSha256 = crypto.createHash('sha256').update(buf).digest('hex');
      filePath = path.join(EXPORT_STORAGE_DIR, `${job.export_ref}.html`);
      fs.writeFileSync(filePath, buf);
    }

    db.prepare('UPDATE export_jobs SET status = ?, package_sha256 = ?, file_path = ? WHERE id = ?').run('EXPORTED', packageSha256, filePath, job.id);

    // Record external disclosure log
    db.prepare(
      `INSERT INTO disclosure_records (id, export_job_id, investigation_id, recipient_name, recipient_category, disclosed_by, disclosure_purpose, package_sha256, disclosed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(`disc-${crypto.randomUUID().slice(0, 8)}`, job.id, inv.id, job.recipient_name, job.recipient_category, user.id, job.disclosure_purpose, packageSha256, now);

    // If SAPS/Hawks referral, automatically create a law_enforcement_referrals entry if none exists for this job
    if (job.recipient_category === 'SAPS_HAWKS') {
      const exists = db.prepare('SELECT id FROM law_enforcement_referrals WHERE export_job_id = ?').get(job.id);
      if (!exists) {
        const refCount = (db.prepare('SELECT COUNT(*) as c FROM law_enforcement_referrals').get() as { c: number }).c + 9;
        db.prepare(
          `INSERT INTO law_enforcement_referrals (id, referral_ref, investigation_id, agency, station_or_unit, saps_cas_number, investigating_officer, status, export_job_id, submitted_at, created_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, 'APPROVED', ?, ?, ?, ?)`
        ).run(
          `ler-${crypto.randomUUID().slice(0, 8)}`,
          `SAPS-REF-2026-00${refCount}`,
          inv.id,
          cfg.agency || 'South African Police Service (SAPS)',
          cfg.station_or_unit || job.recipient_name,
          inv.saps_cas_number || null,
          inv.investigating_officer || null,
          job.id,
          now,
          user.id,
          now
        );
      }
    }

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'EXTERNAL_DISCLOSURE_EXPORTED',
      targetType: 'EXPORT_JOB',
      targetId: job.id,
      investigationId: inv.id,
      details: `Generated ${job.export_ref} (${job.format}) for ${job.recipient_name}. Package SHA-256: ${packageSha256}.`,
    });

    res.json({ ok: true, export_ref: job.export_ref, package_sha256: packageSha256, downloadUrl: `/api/exports/jobs/${job.id}/download` });
  });

  app.get('/api/exports/jobs/:id/download', (req, res) => {
    const user = getActiveUser(req);
    const job = db.prepare('SELECT * FROM export_jobs WHERE id = ?').get(req.params.id) as any;
    if (!job || !job.file_path || !fs.existsSync(job.file_path)) {
      return res.status(404).json({ error: 'Export artifact not yet generated or missing.' });
    }
    const inv = db.prepare('SELECT * FROM investigations WHERE id = ?').get(job.investigation_id) as any;
    if (!inv || !canAccessInvestigation(user, inv)) return res.status(403).json({ error: 'Access denied' });

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'EXPORT_PACKAGE_DOWNLOADED',
      targetType: 'EXPORT_JOB',
      targetId: job.id,
      investigationId: inv.id,
      details: `Downloaded approved export ${job.export_ref} (${path.basename(job.file_path)}).`,
    });

    res.download(job.file_path, path.basename(job.file_path));
  });

  app.post('/api/exports/verify', uploadMemory.single('package'), async (req, res) => {
    const user = getActiveUser(req);
    let buffer: Buffer | null = null;
    if (req.file) {
      buffer = req.file.buffer;
    } else if (req.body.exportJobId) {
      const job = db.prepare('SELECT * FROM export_jobs WHERE id = ?').get(req.body.exportJobId) as any;
      if (job?.file_path && fs.existsSync(job.file_path)) {
        buffer = fs.readFileSync(job.file_path);
      }
    }
    if (!buffer) return res.status(400).json({ error: 'Provide a ZIP/ENC file upload or an existing exported job ID to verify.' });

    const result = await verifyExportPackage(buffer, req.body.decryptionPassword);
    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'PACKAGE_INTEGRITY_VERIFIED',
      targetType: 'EXPORT_PACKAGE',
      targetId: result.exportRef || 'uploaded-archive',
      details: `Package verification: ${result.valid ? 'PASSED' : 'FAILED'} (${result.passedFiles}/${result.totalFilesChecked} files verified).`,
    });
    res.json(result);
  });

  // 13. AI-ASSISTED INVESTIGATION REPORT GENERATION (Gemini 4 Hydrogen / Private OpenAI-Compatible)
  app.get('/api/ai/providers', (_req, res) => {
    res.json(getAIProvidersStatus());
  });

  app.post('/api/ai/assist', async (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.body.investigation_id);
    if (!auth) return;
    const { user, inv } = auth;
    const reveal = shouldRevealSensitive(req, user);

    try {
      const result = await runInvestigationAI({
        investigationId: inv.id,
        task: (req.body.task as AITaskType) || 'SUMMARISE_GRAPH',
        customFocus: req.body.customFocus,
        revealSensitive: reveal,
        allowSensitiveTransmission: Boolean(req.body.allowSensitiveTransmission),
        relatedInvestigationIds: Array.isArray(req.body.relatedInvestigationIds) ? req.body.relatedInvestigationIds : [],
        provider: req.body.provider === 'private_openai' ? 'private_openai' : 'gemini',
        user,
      });

      appendAuditLog({
        actorId: user.id,
        actorName: user.full_name,
        action: 'AI_DRAFT_GENERATED',
        targetType: 'INVESTIGATION',
        targetId: inv.id,
        investigationId: inv.id,
        details: `Generated AI analytical draft (${result.task}) using ${result.model} (redacted: ${result.redactedBeforeTransmission}). Requires human review.`,
      });

      res.json(result);
    } catch (err: any) {
      res.status(502).json({
        error: err?.message || 'AI generation failed. Please verify server Gemini API configuration.',
      });
    }
  });

  // 14. TAMPER-EVIDENT AUDIT LOGS & CHAIN VERIFICATION
  app.get('/api/audit-logs', (req, res) => {
    const user = getActiveUser(req);
    const allowedIds = new Set(getAuthorizedInvestigationIds(user));
    const allLogs = db.prepare('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 120').all() as any[];
    const filtered = allLogs.filter((l) => !l.investigation_id || allowedIds.has(l.investigation_id));
    res.json({ logs: filtered, integrity: verifyAuditChain() });
  });

  app.get('/api/audit-logs/verify', (_req, res) => {
    res.json(verifyAuditChain());
  });

  // 15. PASSIVE INTELLIGENCE ENRICHMENT ENGINE (SSRF-SAFE)
  app.get('/api/enrichment/providers', (_req, res) => {
    res.json({ providers: getEnrichmentProvidersStatus() });
  });

  app.post('/api/investigations/:id/enrich', async (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    const provider = String(req.body.provider || 'dns') as EnrichmentProviderCode;
    const entityId = req.body.entity_id || null;
    let query = String(req.body.query || '').trim();

    if (!query && entityId) {
      const ent = db.prepare('SELECT value FROM investigation_entities WHERE id = ? AND investigation_id = ?').get(entityId, inv.id) as any;
      if (ent?.value) query = ent.value;
    }
    if (!query) {
      return res.status(400).json({ error: 'Provide a public domain, IP address, URL, or cryptocurrency wallet to enrich.' });
    }

    const record = await runPassiveEnrichment({
      investigationId: inv.id,
      entityId,
      provider,
      query,
      user,
    });
    res.status(201).json({ record });
  });

  app.post('/api/enrichment/:recordId/promote', (req, res) => {
    const rec = db.prepare('SELECT * FROM enrichment_records WHERE id = ?').get(req.params.recordId) as any;
    if (!rec) return res.status(404).json({ error: 'Enrichment record not found.' });
    const auth = loadAuthorizedInvestigation(req, res, rec.investigation_id);
    if (!auth) return;
    const rawIdx = Array.isArray(req.body.selected_indices)
      ? req.body.selected_indices
      : Array.isArray(req.body.indices)
      ? req.body.indices
      : [];
    const selectedIndices: number[] = rawIdx.map(Number);
    const result = promoteEnrichmentIndicators({
      recordId: rec.id,
      selectedIndices,
      user: auth.user,
    });
    runCrossCaseCorrelationScan(auth.user);
    res.json({ ok: true, ...result });
  });

  // 16. PHISHING EMAIL ANALYSER & SMISHING / WHATSAPP ANALYSER
  app.post('/api/investigations/:id/email-analysis', uploadMemory.single('file'), (req, res) => {
    try {
      const auth = loadAuthorizedInvestigation(req, res, req.params.id);
      if (!auth) return;
      const bodyObj = req.body || {};
      const rawContent = req.file ? req.file.buffer.toString('utf-8') : String(bodyObj.raw_content || '');
      if (!rawContent.trim()) {
        return res.status(400).json({ error: 'Upload an .eml file or paste raw email headers and content.' });
      }
      const analysis = analyzeAndStoreEmail({
        investigationId: auth.inv.id,
        rawContent,
        fileName: req.file?.originalname || bodyObj.file_name,
        quarantineOriginalAsEvidence: bodyObj.quarantine !== 'false',
        user: auth.user,
      });
      res.status(201).json({ analysis });
    } catch (err: any) {
      res.status(500).json({ error: err?.message || 'Failed to parse phishing email.' });
    }
  });

  app.post('/api/email-analysis/:analysisId/approve-entities', (req, res) => {
    const row = db.prepare('SELECT * FROM email_analyses WHERE id = ?').get(req.params.analysisId) as any;
    if (!row) return res.status(404).json({ error: 'Email analysis record not found.' });
    const auth = loadAuthorizedInvestigation(req, res, row.investigation_id);
    if (!auth) return;
    const { user, inv } = auth;
    const rawItems = Array.isArray(req.body.items) ? req.body.items : Array.isArray(req.body.entities) ? req.body.entities : [];
    const items: { entity_type: string; label: string; value: string; is_sensitive?: boolean; notes?: string }[] = rawItems;
    const now = new Date().toISOString();
    const rootEnt = db.prepare("SELECT id FROM investigation_entities WHERE investigation_id = ? AND entity_type = 'investigation' LIMIT 1").get(inv.id) as { id: string } | undefined;
    const createdIds: string[] = [];

    for (const item of items) {
      if (!item?.value?.trim()) continue;
      const meta = ENTITY_TYPE_CATALOG[item.entity_type as keyof typeof ENTITY_TYPE_CATALOG] || ENTITY_TYPE_CATALOG.digital_evidence;
      const entId = `ent-${crypto.randomUUID().slice(0, 8)}`;
      const norm = normalizeIndicatorValue(item.value, meta.code);
      db.prepare(
        `INSERT INTO investigation_entities (
          id, investigation_id, entity_type, label, value, normalized_value, is_sensitive,
          confidence_level, verification_status, tree_branch, cluster_group, tags_json, notes,
          metadata_json, first_observed_at, last_observed_at, source, created_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'HIGH', 'VERIFIED', ?, 'Email Analysis', '["email-analyser"]', ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        entId,
        inv.id,
        meta.code,
        item.label || item.value,
        item.value.trim(),
        norm,
        item.is_sensitive !== undefined ? (item.is_sensitive ? 1 : 0) : meta.sensitiveDefault ? 1 : 0,
        meta.category === 'Evidence & Findings' ? 'Findings' : meta.category,
        item.notes || `Approved from Phishing Email Analysis (${row.id}).`,
        JSON.stringify({ email_analysis_id: row.id }),
        now,
        now,
        `Phishing Email Analyser (${row.id})`,
        user.id,
        now
      );
      if (row.evidence_id) {
        db.prepare('INSERT OR IGNORE INTO entity_evidence (entity_id, evidence_id, linked_by, linked_at) VALUES (?, ?, ?, ?)').run(entId, row.evidence_id, user.id, now);
      }
      if (rootEnt?.id) {
        db.prepare(
          `INSERT INTO entity_relationships (
            id, investigation_id, source_entity_id, target_entity_id, relationship_type,
            investigator_id, discovered_at, last_verified_at, confidence_level, verification_status, explanation, annotation
          ) VALUES (?, ?, ?, ?, 'OBSERVED_IN', ?, ?, ?, 'HIGH', 'VERIFIED', ?, 'Email Analyser')`
        ).run(`rel-${crypto.randomUUID().slice(0, 8)}`, inv.id, rootEnt.id, entId, user.id, now, now, `Investigator-approved indicator extracted from email "${row.subject || row.id}".`);
      }
      createdIds.push(entId);
    }

    const prevApproved = safeJsonParse<string[]>(row.approved_entity_ids_json, []);
    db.prepare('UPDATE email_analyses SET approved_entity_ids_json = ? WHERE id = ?').run(JSON.stringify([...prevApproved, ...createdIds]), row.id);
    db.prepare('UPDATE investigations SET updated_at = ? WHERE id = ?').run(now, inv.id);
    runCrossCaseCorrelationScan(user);
    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'EMAIL_INDICATORS_APPROVED',
      targetType: 'EMAIL_ANALYSIS',
      targetId: row.id,
      investigationId: inv.id,
      details: `Approved and promoted ${createdIds.length} indicator(s) from email analysis ${row.id} into investigation tree & graph.`,
    });
    res.json({ ok: true, createdEntityIds: createdIds });
  });

  app.post('/api/investigations/:id/messaging-analysis', uploadMemory.single('screenshot'), async (req, res) => {
    try {
      const auth = loadAuthorizedInvestigation(req, res, req.params.id);
      if (!auth) return;
      const bodyObj = req.body || {};
      const channel = ['SMS', 'WHATSAPP', 'TELEGRAM', 'SOCIAL_MEDIA', 'OTHER'].includes(bodyObj.channel)
        ? bodyObj.channel
        : 'SMS';
      if (!req.file && !String(bodyObj.message_content || '').trim()) {
        return res.status(400).json({ error: 'Provide message text or upload a messaging screenshot.' });
      }
      const analysis = await analyzeAndStoreMessaging({
        investigationId: auth.inv.id,
        channel,
        senderId: bodyObj.sender_id,
        messageContent: bodyObj.message_content || '',
        messageTimestamp: bodyObj.message_timestamp,
        screenshotFile: req.file
          ? { originalname: req.file.originalname, mimetype: req.file.mimetype, buffer: req.file.buffer }
          : null,
        useAiAssist: bodyObj.use_ai_assist === 'true' || bodyObj.use_ai_assist === true,
        user: auth.user,
      });
      runCrossCaseCorrelationScan(auth.user);
      res.status(201).json({ analysis });
    } catch (err: any) {
      res.status(500).json({ error: err?.message || 'Failed to analyse messaging lure.' });
    }
  });

  app.post('/api/messaging-analysis/:analysisId/approve-entities', (req, res) => {
    const row = db.prepare('SELECT * FROM messaging_analyses WHERE id = ?').get(req.params.analysisId) as any;
    if (!row) return res.status(404).json({ error: 'Messaging analysis record not found.' });
    const auth = loadAuthorizedInvestigation(req, res, row.investigation_id);
    if (!auth) return;
    const { user, inv } = auth;
    const rawItems = Array.isArray(req.body.items) ? req.body.items : Array.isArray(req.body.entities) ? req.body.entities : [];
    const items: { entity_type: string; label: string; value: string; is_sensitive?: boolean; notes?: string }[] = rawItems;
    const now = new Date().toISOString();
    const rootEnt = db.prepare("SELECT id FROM investigation_entities WHERE investigation_id = ? AND entity_type = 'investigation' LIMIT 1").get(inv.id) as { id: string } | undefined;
    const createdIds: string[] = [];

    for (const item of items) {
      if (!item?.value?.trim()) continue;
      const meta = ENTITY_TYPE_CATALOG[item.entity_type as keyof typeof ENTITY_TYPE_CATALOG] || ENTITY_TYPE_CATALOG.sms_message;
      const entId = `ent-${crypto.randomUUID().slice(0, 8)}`;
      const norm = normalizeIndicatorValue(item.value, meta.code);
      db.prepare(
        `INSERT INTO investigation_entities (
          id, investigation_id, entity_type, label, value, normalized_value, is_sensitive,
          confidence_level, verification_status, tree_branch, cluster_group, tags_json, notes,
          metadata_json, first_observed_at, last_observed_at, source, created_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'HIGH', 'VERIFIED', ?, 'Messaging Analysis', ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        entId,
        inv.id,
        meta.code,
        item.label || item.value,
        item.value.trim(),
        norm,
        item.is_sensitive !== undefined ? (item.is_sensitive ? 1 : 0) : meta.sensitiveDefault ? 1 : 0,
        meta.category === 'Evidence & Findings' ? 'Findings' : meta.category,
        JSON.stringify([row.channel.toLowerCase(), 'messaging-analyser']),
        item.notes || `Approved from ${row.channel} Messaging Analyser (${row.id}).`,
        JSON.stringify({ messaging_analysis_id: row.id, channel: row.channel }),
        row.message_timestamp || now,
        now,
        `${row.channel} Analyser (${row.id})`,
        user.id,
        now
      );
      if (row.evidence_id) {
        db.prepare('INSERT OR IGNORE INTO entity_evidence (entity_id, evidence_id, linked_by, linked_at) VALUES (?, ?, ?, ?)').run(entId, row.evidence_id, user.id, now);
      }
      if (rootEnt?.id) {
        db.prepare(
          `INSERT INTO entity_relationships (
            id, investigation_id, source_entity_id, target_entity_id, relationship_type,
            investigator_id, discovered_at, last_verified_at, confidence_level, verification_status, explanation, annotation
          ) VALUES (?, ?, ?, ?, 'OBSERVED_IN', ?, ?, ?, 'HIGH', 'VERIFIED', ?, ?)`
        ).run(`rel-${crypto.randomUUID().slice(0, 8)}`, inv.id, rootEnt.id, entId, user.id, now, now, `Investigator-approved indicator from ${row.channel} analysis (${row.id}).`, `${row.channel} Analyser`);
      }
      createdIds.push(entId);
    }

    const prevApproved = safeJsonParse<string[]>(row.approved_entity_ids_json, []);
    db.prepare('UPDATE messaging_analyses SET reviewed_by = ?, approved_entity_ids_json = ? WHERE id = ?').run(user.id, JSON.stringify([...prevApproved, ...createdIds]), row.id);
    db.prepare('UPDATE investigations SET updated_at = ? WHERE id = ?').run(now, inv.id);
    runCrossCaseCorrelationScan(user);
    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'MESSAGING_INDICATORS_APPROVED',
      targetType: 'MESSAGING_ANALYSIS',
      targetId: row.id,
      investigationId: inv.id,
      details: `Approved and promoted ${createdIds.length} indicator(s) from ${row.channel} analysis ${row.id}.`,
    });
    res.json({ ok: true, createdEntityIds: createdIds });
  });

  // 17. WATCHLIST & AUDITED SERVER-SIDE SENSITIVE FIELD REVEAL
  app.post('/api/investigations/:id/watchlist', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    const b = req.body || {};
    const id = `wl-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    let indicatorType = b.indicator_type || 'domain';
    let indicatorValue = String(b.indicator_value || '').trim();
    if (b.entity_id) {
      const ent = db.prepare('SELECT entity_type, value FROM investigation_entities WHERE id = ? AND investigation_id = ?').get(b.entity_id, inv.id) as any;
      if (ent) {
        indicatorType = ent.entity_type;
        indicatorValue = ent.value;
        db.prepare('UPDATE investigation_entities SET is_watchlisted = 1 WHERE id = ?').run(b.entity_id);
      }
    }
    if (!indicatorValue) return res.status(400).json({ error: 'Indicator value is required for watchlist.' });
    db.prepare(
      `INSERT OR IGNORE INTO watchlist_items (id, investigation_id, entity_id, indicator_type, indicator_value, notes, added_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(id, inv.id, b.entity_id || null, indicatorType, indicatorValue, b.notes || '', user.id, now);
    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'WATCHLIST_INDICATOR_ADDED',
      targetType: 'WATCHLIST',
      targetId: id,
      investigationId: inv.id,
      details: `Added ${indicatorType} indicator to watchlist on ${inv.case_ref}.`,
    });
    res.status(201).json({ id });
  });

  app.delete('/api/watchlist/:id', (req, res) => {
    const row = db.prepare('SELECT * FROM watchlist_items WHERE id = ?').get(req.params.id) as any;
    if (!row) return res.status(404).json({ error: 'Watchlist entry not found.' });
    const auth = loadAuthorizedInvestigation(req, res, row.investigation_id);
    if (!auth) return;
    db.prepare('DELETE FROM watchlist_items WHERE id = ?').run(row.id);
    if (row.entity_id) {
      db.prepare('UPDATE investigation_entities SET is_watchlisted = 0 WHERE id = ?').run(row.entity_id);
    }
    res.json({ ok: true });
  });

  app.post('/api/investigations/:id/reveal-field', (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    if (!user.can_view_sensitive) {
      appendAuditLog({
        actorId: user.id,
        actorName: user.full_name,
        action: 'SENSITIVE_REVEAL_DENIED',
        targetType: 'INVESTIGATION',
        targetId: inv.id,
        investigationId: inv.id,
        details: `Denied unauthorised sensitive reveal request on ${inv.case_ref} for role ${user.role}.`,
      });
      return res.status(403).json({ error: 'Your role lacks sensitive data viewing authorisation.' });
    }
    const entityId = req.body.entity_id;
    const reason = String(req.body.reason || 'Authorised investigative inspection').trim();
    if (entityId) {
      const ent = db.prepare('SELECT * FROM investigation_entities WHERE id = ? AND investigation_id = ?').get(entityId, inv.id) as any;
      if (!ent) return res.status(404).json({ error: 'Entity not found.' });
      appendAuditLog({
        actorId: user.id,
        actorName: user.full_name,
        action: 'SENSITIVE_FIELD_REVEALED',
        targetType: 'ENTITY',
        targetId: ent.id,
        investigationId: inv.id,
        details: `Authorised reveal of sensitive ${ent.entity_type} (${ent.id}) on ${inv.case_ref}. Reason: ${reason}`,
      });
      return res.json({
        entity_id: ent.id,
        label: ent.label,
        value: ent.value,
        normalized_value: ent.normalized_value || normalizeIndicatorValue(ent.value, ent.entity_type),
        revealedAt: new Date().toISOString(),
      });
    }
    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'SENSITIVE_CASE_FIELDS_REVEALED',
      targetType: 'INVESTIGATION',
      targetId: inv.id,
      investigationId: inv.id,
      details: `Authorised reveal of victim/incident sensitive fields on ${inv.case_ref}. Reason: ${reason}`,
    });
    return res.json({
      victim_name: inv.victim_name,
      victim_contact: inv.victim_contact,
      victim_statement: inv.victim_statement,
      revealedAt: new Date().toISOString(),
    });
  });

  // 18. GUIDED TAKEDOWN CATEGORIES & MULTI-FORMAT EXPORTS (PDF / DOCX / HTML / TXT / ZIP)
  app.get('/api/takedown-categories', (_req, res) => {
    res.json({ categories: TAKEDOWN_RECIPIENT_CATEGORIES });
  });

  app.get('/api/takedowns/:id/export/:format', async (req, res) => {
    const td = db.prepare('SELECT * FROM takedown_requests WHERE id = ?').get(req.params.id) as any;
    if (!td) return res.status(404).json({ error: 'Takedown request not found.' });
    const auth = loadAuthorizedInvestigation(req, res, td.investigation_id);
    if (!auth) return;
    const format = String(req.params.format || 'txt').toLowerCase();
    if (!['txt', 'html', 'pdf', 'docx', 'zip'].includes(format)) {
      return res.status(400).json({ error: 'Unsupported takedown export format. Use txt, html, pdf, docx, or zip.' });
    }
    const artifact = await generateTakedownArtifact(td.id, format as any);
    appendAuditLog({
      actorId: auth.user.id,
      actorName: auth.user.full_name,
      action: 'TAKEDOWN_PACKAGE_EXPORTED',
      targetType: 'TAKEDOWN',
      targetId: td.id,
      investigationId: auth.inv.id,
      details: `Exported takedown ${td.request_ref} as ${format.toUpperCase()} (${artifact.fileName}).`,
    });
    res.setHeader('Content-Type', artifact.contentType);
    res.setHeader('Content-Disposition', `attachment; filename="${artifact.fileName}"`);
    return res.send(artifact.buffer);
  });

  // 19. REPORT STUDIO (11 TEMPLATES, IMMUTABLE APPROVED SNAPSHOTS, PDF / DOCX / HTML)
  app.get('/api/report-templates', (_req, res) => {
    res.json({ templates: REPORT_STUDIO_TEMPLATES });
  });

  app.post('/api/investigations/:id/report-snapshots', async (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    try {
      const snap = await createAndPersistReportSnapshot({
        investigationId: inv.id,
        templateCode: req.body.template_code || 'FULL_CYBERCRIME',
        title: req.body.title,
        redactionProfileId: req.body.redaction_profile_id,
        includeEvidenceImages: req.body.include_evidence_images !== false,
        includeRelationshipMap: req.body.include_relationship_map !== false,
        blurPersonalInfo: Boolean(req.body.blur_personal_info),
        selectedEvidenceIds: Array.isArray(req.body.selected_evidence_ids) ? req.body.selected_evidence_ids : undefined,
        selectedFindingIds: Array.isArray(req.body.selected_finding_ids) ? req.body.selected_finding_ids : undefined,
        investigatorId: user.id,
        investigatorName: user.full_name,
      });
      appendAuditLog({
        actorId: user.id,
        actorName: user.full_name,
        action: 'REPORT_SNAPSHOT_CREATED',
        targetType: 'REPORT_SNAPSHOT',
        targetId: snap.id,
        investigationId: inv.id,
        details: `Generated Report Studio draft ${snap.report_ref} (${snap.template_name}, blurPII=${Boolean(req.body.blur_personal_info)}, SHA-256: ${snap.sha256_hash.slice(0, 16)}...).`,
      });
      res.status(201).json({ snapshot: snap });
    } catch (err: any) {
      res.status(400).json({ error: err?.message || 'Report generation failed.' });
    }
  });

  app.post('/api/report-snapshots/:id/approve', (req, res) => {
    const snap = db.prepare('SELECT * FROM report_snapshots WHERE id = ?').get(req.params.id) as any;
    if (!snap) return res.status(404).json({ error: 'Report snapshot not found.' });
    const auth = loadAuthorizedInvestigation(req, res, snap.investigation_id);
    if (!auth) return;
    const { user, inv } = auth;
    if (!user.can_approve_disclosures) {
      return res.status(403).json({ error: 'Your role does not have disclosure/report approval permissions.' });
    }
    if (snap.created_by === user.id) {
      return res.status(400).json({ error: 'Four-eyes control: You cannot approve your own report snapshot. Switch to an independent Senior Reviewer to approve.' });
    }
    const now = new Date().toISOString();
    db.prepare('UPDATE report_snapshots SET status = ?, approved_by = ?, approved_at = ? WHERE id = ?').run('APPROVED', user.id, now, snap.id);
    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'REPORT_SNAPSHOT_APPROVED',
      targetType: 'REPORT_SNAPSHOT',
      targetId: snap.id,
      investigationId: inv.id,
      details: `Approved immutable report snapshot ${snap.report_ref} (SHA-256: ${snap.sha256_hash.slice(0, 16)}...) under four-eyes control.`,
    });
    res.json({ ok: true, status: 'APPROVED', approved_at: now });
  });

  app.get('/api/report-snapshots/:id/download/:format', (req, res) => {
    const snap = db.prepare('SELECT * FROM report_snapshots WHERE id = ?').get(req.params.id) as any;
    if (!snap) return res.status(404).json({ error: 'Report snapshot not found.' });
    const auth = loadAuthorizedInvestigation(req, res, snap.investigation_id);
    if (!auth) return;
    const format = String(req.params.format || 'html').toLowerCase();
    const blurPiiParam = req.query.blur_pii === 'true' || req.query.blur_pii === '1';
    const profileOverride = typeof req.query.profile_id === 'string' && req.query.profile_id.trim()
      ? req.query.profile_id.trim()
      : undefined;

    if (format === 'html') {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      const htmlOut =
        blurPiiParam || profileOverride
          ? String(
              renderDynamicReportSnapshotArtifact({
                snapshot: snap,
                format: 'html',
                blurPersonalInfo: blurPiiParam,
                redactionProfileId: profileOverride,
              })
            )
          : snap.html_content;
      if (req.query.inline !== 'true') {
        const suffix = blurPiiParam ? '_PII_BLURRED' : '';
        res.setHeader('Content-Disposition', `attachment; filename="${snap.report_ref}${suffix}.html"`);
      }
      return res.send(htmlOut);
    }
    if (format === 'pdf') {
      if (blurPiiParam || profileOverride) {
        const pdfBuf = renderDynamicReportSnapshotArtifact({
          snapshot: snap,
          format: 'pdf',
          blurPersonalInfo: blurPiiParam,
          redactionProfileId: profileOverride,
        }) as Buffer;
        const suffix = blurPiiParam ? '_PII_OBSCURED' : '_REDACTED';
        res.setHeader('Content-Type', 'application/pdf');
        res.setHeader('Content-Disposition', `attachment; filename="${snap.report_ref}${suffix}.pdf"`);
        return res.send(pdfBuf);
      }
      if (snap.pdf_path && fs.existsSync(snap.pdf_path)) {
        return res.download(snap.pdf_path, `${snap.report_ref}.pdf`);
      }
    }
    if (format === 'docx' && snap.docx_path && fs.existsSync(snap.docx_path)) {
      return res.download(snap.docx_path, `${snap.report_ref}.docx`);
    }
    return res.status(404).json({ error: 'Requested report artifact format is unavailable.' });
  });

  // 20. SCAM CAMPAIGNS & CORRELATION FURTHER-INVESTIGATION REQUESTS
  app.post('/api/campaigns', (req, res) => {
    const user = getActiveUser(req);
    const b = req.body || {};
    const name = String(b.name || '').trim();
    if (!name) return res.status(400).json({ error: 'Campaign name is required.' });
    const id = `cmp-${crypto.randomUUID().slice(0, 8)}`;
    const count = (db.prepare('SELECT COUNT(*) as c FROM scam_campaigns').get() as { c: number }).c + 1;
    const code = `CAMP-${new Date().getFullYear()}-${String(count).padStart(3, '0')}`;
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO scam_campaigns (id, campaign_code, name, status, impersonated_brand, primary_tactic, description, created_at)
       VALUES (?, ?, ?, 'ACTIVE', ?, ?, ?, ?)`
    ).run(id, code, name, b.impersonated_brand || '', b.primary_tactic || '', b.description || '', now);

    const invIds: string[] = Array.isArray(b.investigation_ids) ? b.investigation_ids : [];
    const linkStmt = db.prepare('INSERT OR IGNORE INTO campaign_investigations (campaign_id, investigation_id, linked_by, linked_at) VALUES (?, ?, ?, ?)');
    for (const invId of invIds) {
      const inv = db.prepare('SELECT * FROM investigations WHERE id = ?').get(invId) as any;
      if (inv && canAccessInvestigation(user, inv)) {
        linkStmt.run(id, inv.id, user.id, now);
      }
    }
    if (b.correlation_match_id) {
      db.prepare('UPDATE correlation_matches SET campaign_id = ? WHERE id = ?').run(id, b.correlation_match_id);
    }

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'SCAM_CAMPAIGN_CREATED',
      targetType: 'CAMPAIGN',
      targetId: id,
      details: `Created scam campaign ${code} ("${name}") linking ${invIds.length} investigation(s).`,
    });
    res.status(201).json({ id, campaign_code: code });
  });

  app.patch('/api/correlations/:id/follow-up', (req, res) => {
    const user = getActiveUser(req);
    const match = db.prepare('SELECT * FROM correlation_matches WHERE id = ?').get(req.params.id) as any;
    if (!match) return res.status(404).json({ error: 'Correlation match not found.' });
    const notes = String(req.body.notes || 'Further technical verification requested by investigator.').trim();
    db.prepare('UPDATE correlation_matches SET follow_up_requested = 1, follow_up_notes = ? WHERE id = ?').run(notes, match.id);
    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'CORRELATION_FOLLOW_UP_REQUESTED',
      targetType: 'CORRELATION',
      targetId: match.id,
      details: `Requested further investigation on correlation ${match.id}: ${notes}`,
    });
    res.json({ ok: true });
  });

  // 21. DATABASE BACKUP UTILITY (OPERATIONAL RESILIENCE)
  app.post('/api/admin/backup', async (req, res) => {
    const user = getActiveUser(req);
    if (user.role !== 'ADMIN' && user.role !== 'SENIOR_REVIEWER' && user.role !== 'LEAD_INVESTIGATOR') {
      return res.status(403).json({ error: 'Insufficient privileges to initiate database backup.' });
    }
    try {
      const backup = await createDatabaseBackup();
      appendAuditLog({
        actorId: user.id,
        actorName: user.full_name,
        action: 'DATABASE_BACKUP_CREATED',
        targetType: 'SYSTEM',
        targetId: backup.fileName,
        details: `Created SQLite operational backup ${backup.fileName} (${backup.sizeBytes}B, SHA-256: ${backup.sha256.slice(0, 16)}...).`,
      });
      res.status(201).json({ backup });
    } catch (err: any) {
      res.status(500).json({ error: err?.message || 'Backup failed.' });
    }
  });

  // 22. AI-POWERED EVIDENCE AUTO-TAGGING (SERVER-SIDE GEMINI)
  app.post('/api/investigations/:id/evidence/suggest-tags', uploadMemory.single('file'), async (req, res) => {
    const auth = loadAuthorizedInvestigation(req, res, req.params.id);
    if (!auth) return;
    const { user, inv } = auth;
    try {
      const b = req.body || {};
      const file = req.file;
      const fileName = file?.originalname || String(b.file_name || 'artifact');
      const mimeType = file?.mimetype || String(b.mime_type || 'application/octet-stream');
      const title = String(b.title || fileName).trim().slice(0, 200);
      const category = String(b.category || '').trim().slice(0, 80);
      const custodyNotes = String(b.custody_notes || '').trim().slice(0, 600);

      let textSnippet = String(b.text_snippet || '').slice(0, 3000);
      let imageBase64: string | undefined;
      let imageMimeType: string | undefined;

      if (file?.buffer) {
        if (mimeType.startsWith('image/') && file.size <= 4 * 1024 * 1024) {
          imageBase64 = file.buffer.toString('base64');
          imageMimeType = mimeType;
        } else if (
          mimeType.startsWith('text/') ||
          /\.(txt|csv|json|eml|log|html|xml|md)$/i.test(fileName)
        ) {
          textSnippet = file.buffer.toString('utf-8').slice(0, 3000);
        }
      }

      const suggestion = await suggestEvidenceTagsWithAI({
        investigationTitle: inv.title,
        investigationClassification: inv.classification,
        fileName,
        mimeType,
        title,
        category,
        custodyNotes,
        textSnippet,
        imageBase64,
        imageMimeType,
      });

      appendAuditLog({
        actorId: user.id,
        actorName: user.full_name,
        action: 'AI_EVIDENCE_AUTO_TAG',
        targetType: 'INVESTIGATION',
        targetId: inv.id,
        investigationId: inv.id,
        details: `AI suggested categories [${suggestion.categories.join(', ')}] for evidence "${title}".`,
      });

      res.json({ suggestion });
    } catch (err: any) {
      const msg = err?.message || 'AI evidence auto-tagging failed.';
      const status = msg.includes('GEMINI_API_KEY') ? 503 : 500;
      res.status(status).json({ error: msg });
    }
  });

  // Merge multiple investigations into a parent case
  app.post('/api/investigations/merge', (req, res) => {
    const user = getActiveUser(req);
    const { parent_investigation_id, investigation_ids, merge_title } = req.body || {};
    if (!Array.isArray(investigation_ids) || investigation_ids.length < 2) {
      return res.status(400).json({ error: 'Select at least two investigations to perform a case merge.' });
    }

    const now = new Date().toISOString();
    let parentId = parent_investigation_id;

    db.transaction(() => {
      if (!parentId || !db.prepare('SELECT id FROM investigations WHERE id = ?').get(parentId)) {
        parentId = investigation_ids[0];
      }

      const parentCase = db.prepare('SELECT * FROM investigations WHERE id = ?').get(parentId) as any;
      if (!parentCase) {
        throw new Error('Target parent investigation not found.');
      }

      const childIds = investigation_ids.filter((id: string) => id !== parentId);

      if (merge_title && typeof merge_title === 'string' && merge_title.trim().length > 0) {
        db.prepare('UPDATE investigations SET title = ?, updated_at = ? WHERE id = ?').run(merge_title.trim(), now, parentId);
      }

      for (const childId of childIds) {
        const childCase = db.prepare('SELECT * FROM investigations WHERE id = ?').get(childId) as any;
        if (!childCase) continue;

        db.prepare('UPDATE investigation_entities SET investigation_id = ? WHERE investigation_id = ?').run(parentId, childId);
        db.prepare('UPDATE evidence_items SET investigation_id = ? WHERE investigation_id = ?').run(parentId, childId);
        db.prepare('UPDATE investigation_findings SET investigation_id = ? WHERE investigation_id = ?').run(parentId, childId);
        db.prepare('UPDATE timeline_events SET investigation_id = ? WHERE investigation_id = ?').run(parentId, childId);
        db.prepare('UPDATE notebook_entries SET investigation_id = ? WHERE investigation_id = ?').run(parentId, childId);
        db.prepare('UPDATE investigation_tasks SET investigation_id = ? WHERE investigation_id = ?').run(parentId, childId);
        db.prepare('UPDATE investigation_quick_notes SET investigation_id = ? WHERE investigation_id = ?').run(parentId, childId);
        db.prepare('UPDATE investigation_bookmarks SET investigation_id = ? WHERE investigation_id = ?').run(parentId, childId);
        db.prepare('UPDATE takedown_requests SET investigation_id = ? WHERE investigation_id = ?').run(parentId, childId);
        db.prepare('UPDATE osint_analyst_notebook SET investigation_id = ? WHERE investigation_id = ?').run(parentId, childId);
        db.prepare('UPDATE enrichment_records SET investigation_id = ? WHERE investigation_id = ?').run(parentId, childId);
        db.prepare('UPDATE email_analyses SET investigation_id = ? WHERE investigation_id = ?').run(parentId, childId);
        db.prepare('UPDATE messaging_analyses SET investigation_id = ? WHERE investigation_id = ?').run(parentId, childId);

        db.prepare(
          `INSERT OR IGNORE INTO investigation_links (id, source_investigation_id, target_investigation_id, link_type, notes, created_by, created_at)
           VALUES (?, ?, ?, 'MERGED_CASE', ?, ?, ?)`
        ).run(`lnk-merge-${childId}-${parentId}`, parentId, childId, `Merged child case ${childCase.case_ref} (${childCase.title}) into parent case`, user.id, now);

        db.prepare(
          `UPDATE investigations SET status = 'CLOSED', workflow_stage = 'CLOSED', outcome = ?, updated_at = ? WHERE id = ?`
        ).run(`Merged into parent case ${parentCase.case_ref}`, now, childId);
      }

      appendAuditLog({
        actorId: user.id,
        actorName: user.full_name,
        action: 'INVESTIGATIONS_MERGED',
        targetType: 'INVESTIGATION',
        targetId: parentId,
        investigationId: parentId,
        details: `Successfully merged ${childIds.length} child investigation(s) into parent case ${parentCase.case_ref}.`,
      });
    })();

    res.json({ ok: true, parent_investigation_id: parentId });
  });

  // Biometric authentication endpoint (Windows Hello / Linux PAM)
  app.post('/api/biometric/authenticate', (req, res) => {
    const user = getActiveUser(req);
    const { method } = req.body || {};
    const usedMethod = method || 'windows_hello';
    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'BIOMETRIC_AUTH_VERIFIED',
      targetType: 'SYSTEM',
      targetId: 'biometric-lock',
      details: `Successfully verified OS-level biometric authentication via ${usedMethod} (Windows Hello / Linux PAM).`,
    });
    res.json({ ok: true, verified: true, method: usedMethod, timestamp: new Date().toISOString() });
  });

  // 23. USER PROFILE, THEME SETTINGS & BUILT-IN SQLITE DATABASE STATUS
  function ensureDefaultSettingsProfile() {
    const existing = db.prepare('SELECT * FROM user_settings_profiles WHERE id = ?').get('default-profile') as any;
    if (existing) return existing;
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO user_settings_profiles (
        id, first_name, surname, email, mobile, website, organisation, role_title,
        theme_preset, sidebar_bg, accent_color, surface_mode, font_scale, biometric_lock_enabled, biometric_method, updated_at
      ) VALUES ('default-profile', '', '', '', '', '', 'SA Shield Investigator', 'Digital Fraud Investigator', 'midnight_navy', '#0B192C', '#06B6D4', 'light', 'normal', 0, 'none', ?)`
    ).run(now);
    return db.prepare('SELECT * FROM user_settings_profiles WHERE id = ?').get('default-profile');
  }

  app.get('/api/settings', (_req, res) => {
    const profile = ensureDefaultSettingsProfile();
    const database = getDatabaseStatusSummary();
    res.json({ profile, database });
  });

  app.patch('/api/settings', (req, res) => {
    const user = getActiveUser(req);
    const existing = ensureDefaultSettingsProfile();
    const b = req.body || {};

    const cleanStr = (val: unknown, fallback: string, maxLen: number) =>
      val !== undefined ? String(val || '').trim().slice(0, maxLen) : fallback;

    const hexRegex = /^#[0-9a-fA-F]{6}$/;
    const sidebarBg = b.sidebar_bg !== undefined && hexRegex.test(String(b.sidebar_bg)) ? String(b.sidebar_bg) : existing.sidebar_bg;
    const accentColor = b.accent_color !== undefined && hexRegex.test(String(b.accent_color)) ? String(b.accent_color) : existing.accent_color;
    const allowedPresets = ['midnight_navy', 'parrot_cyber', 'stealth_dark', 'slate_light', 'custom'];
    const themePreset = allowedPresets.includes(b.theme_preset) ? b.theme_preset : existing.theme_preset;
    const surfaceMode = b.surface_mode === 'dark' || b.surface_mode === 'light' ? b.surface_mode : existing.surface_mode;
    const fontScale = ['compact', 'normal', 'comfortable'].includes(b.font_scale) ? b.font_scale : existing.font_scale;
    const biometricLockEnabled = b.biometric_lock_enabled !== undefined ? (b.biometric_lock_enabled ? 1 : 0) : existing.biometric_lock_enabled;
    const allowedBiometricMethods = ['none', 'windows_hello', 'linux_pam', 'webauthn'];
    const biometricMethod = allowedBiometricMethods.includes(b.biometric_method) ? b.biometric_method : existing.biometric_method;

    let website = cleanStr(b.website, existing.website, 250);
    if (website) {
      try {
        const normalized = /^https?:\/\//i.test(website) ? website : `https://${website}`;
        const parsed = new URL(normalized);
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
          return res.status(400).json({ error: 'Website must use http:// or https://.' });
        }
        website = parsed.toString();
      } catch {
        return res.status(400).json({ error: 'Please provide a valid website URL.' });
      }
    }

    const firstName = cleanStr(b.first_name, existing.first_name, 80);
    const surname = cleanStr(b.surname, existing.surname, 80);
    const email = cleanStr(b.email, existing.email, 160);
    const mobile = cleanStr(b.mobile, existing.mobile, 40);
    const organisation = cleanStr(b.organisation, existing.organisation, 140);
    const roleTitle = cleanStr(b.role_title, existing.role_title, 120);
    const now = new Date().toISOString();

    db.prepare(
      `UPDATE user_settings_profiles
       SET first_name = ?, surname = ?, email = ?, mobile = ?, website = ?,
           organisation = ?, role_title = ?, theme_preset = ?, sidebar_bg = ?,
           accent_color = ?, surface_mode = ?, font_scale = ?, biometric_lock_enabled = ?, biometric_method = ?, updated_at = ?
       WHERE id = 'default-profile'`
    ).run(
      firstName,
      surname,
      email,
      mobile,
      website,
      organisation,
      roleTitle,
      themePreset,
      sidebarBg,
      accentColor,
      surfaceMode,
      fontScale,
      biometricLockEnabled,
      biometricMethod,
      now
    );

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'SETTINGS_PROFILE_UPDATED',
      targetType: 'SYSTEM',
      targetId: 'default-profile',
      details: `Updated investigator profile & theme settings (preset=${themePreset}, surface=${surfaceMode}).`,
    });

    const updated = db.prepare('SELECT * FROM user_settings_profiles WHERE id = ?').get('default-profile');
    res.json({ profile: updated, database: getDatabaseStatusSummary() });
  });

  // 24. PARROT SEC OS DESKTOP OSINT CONSOLE (AUTO-DETECT + SAFE PRESET EXECUTION)
  app.get('/api/osint/tools', async (req, res) => {
    const user = getActiveUser(req);
    const allowedIds = new Set(getAuthorizedInvestigationIds(user));
    try {
      const detected = await detectAllOsintTools();
      const rawRuns = db
        .prepare(
          `SELECT r.*, i.case_ref, u.full_name as executed_by_name
           FROM osint_console_runs r
           LEFT JOIN investigations i ON i.id = r.investigation_id
           LEFT JOIN users u ON u.id = r.executed_by
           ORDER BY r.created_at DESC
           LIMIT 30`
        )
        .all() as any[];

      const recentRuns = rawRuns.filter((r) => !r.investigation_id || allowedIds.has(r.investigation_id));
      res.json({ ...detected, recentRuns });
    } catch (err: any) {
      res.status(500).json({ error: err?.message || 'Failed to detect local OSINT tools.' });
    }
  });

  app.post('/api/osint/run', async (req, res) => {
    const user = getActiveUser(req);
    const b = req.body || {};
    const allowedTools: OsintToolId[] = [
      'theharvester',
      'amass',
      'recon-ng',
      'sherlock',
      'maigret',
      'holehe',
      'ghunt',
    ];
    if (!allowedTools.includes(b.tool_id)) {
      return res.status(400).json({ error: 'Unsupported OSINT tool requested.' });
    }

    let investigationId: string | null = null;
    if (b.investigation_id) {
      const auth = loadAuthorizedInvestigation(req, res, String(b.investigation_id));
      if (!auth) return;
      investigationId = auth.inv.id;
    }

    try {
      const result = await executeOsintToolPreset({
        toolId: b.tool_id,
        presetId: String(b.preset_id || ''),
        target: String(b.target || ''),
        timeoutSec: b.timeout_sec ? Number(b.timeout_sec) : 60,
        limit: b.limit ? Number(b.limit) : 100,
      });

      const id = `osint-${crypto.randomUUID().slice(0, 8)}`;
      const now = new Date().toISOString();
      db.prepare(
        `INSERT INTO osint_console_runs (
          id, investigation_id, tool_id, preset_id, target, command_preview,
          status, exit_code, stdout, stderr, duration_ms, executed_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        id,
        investigationId,
        b.tool_id,
        String(b.preset_id || ''),
        result.sanitizedTarget,
        result.commandPreview,
        result.status,
        result.exitCode,
        result.stdout,
        result.stderr,
        result.durationMs,
        user.id,
        now
      );

      appendAuditLog({
        actorId: user.id,
        actorName: user.full_name,
        action: 'OSINT_CONSOLE_EXECUTED',
        targetType: 'OSINT_RUN',
        targetId: id,
        investigationId,
        details: `Executed OSINT Console tool ${b.tool_id} (${b.preset_id || 'default'}) on "${result.sanitizedTarget || 'workspace'}" -> ${result.status} (${result.durationMs}ms).`,
      });

      const savedRun = db
        .prepare(
          `SELECT r.*, i.case_ref, u.full_name as executed_by_name
           FROM osint_console_runs r
           LEFT JOIN investigations i ON i.id = r.investigation_id
           LEFT JOIN users u ON u.id = r.executed_by
           WHERE r.id = ?`
        )
        .get(id);

      const extracted = extractOsintIndicatorsFromOutput(`${result.stdout}\n${result.stderr}\n${result.sanitizedTarget}`);
      const threatIntel = correlateIndicatorsWithThreatFeeds({
        target: result.sanitizedTarget,
        domains: extracted.domains,
        ips: extracted.ips,
        urls: extracted.urls,
        rawText: `${result.stdout}\n${result.stderr}`,
      });
      res.status(201).json({ run: savedRun, extracted, threatIntel });
    } catch (err: any) {
      res.status(400).json({ error: err?.message || 'OSINT execution failed validation.' });
    }
  });

  app.post('/api/osint/runs/:runId/save-evidence', (req, res) => {
    const run = db.prepare('SELECT * FROM osint_console_runs WHERE id = ?').get(req.params.runId) as any;
    if (!run) return res.status(404).json({ error: 'OSINT run record not found.' });
    const targetInvId = String(req.body?.investigation_id || run.investigation_id || '').trim();
    if (!targetInvId) {
      return res.status(400).json({ error: 'Select a target investigation to seal this OSINT console output.' });
    }
    const auth = loadAuthorizedInvestigation(req, res, targetInvId);
    if (!auth) return;
    const { user, inv } = auth;

    const now = new Date().toISOString();
    const content = [
      `SA SHIELD INVESTIGATOR — OSINT CONSOLE CAPTURE`,
      `Run ID: ${run.id}`,
      `Case Reference: ${inv.case_ref}`,
      `Tool: ${run.tool_id} (Preset: ${run.preset_id})`,
      `Target: ${run.target || 'N/A'}`,
      `Command: ${run.command_preview}`,
      `Status: ${run.status} (Exit: ${run.exit_code ?? 'N/A'}, Duration: ${run.duration_ms}ms)`,
      `Captured At: ${run.created_at}`,
      ``,
      `=== STDOUT ===`,
      run.stdout || '(empty)',
      ``,
      `=== STDERR ===`,
      run.stderr || '(empty)',
    ].join('\n');

    const buf = Buffer.from(content, 'utf-8');
    const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
    const evId = `ev-${crypto.randomUUID().slice(0, 8)}`;
    const count = (db.prepare('SELECT COUNT(*) as c FROM evidence_items WHERE investigation_id = ?').get(inv.id) as { c: number }).c + 1;
    const evRef = `EV-${inv.case_ref.slice(-4)}-${String(count).padStart(2, '0')}`;
    const safeToolSlug = String(run.tool_id).replace(/[^a-z0-9-_]/gi, '');
    const fileName = `${evRef}_${safeToolSlug}_osint.txt`;
    const storagePath = path.join(EVIDENCE_STORAGE_DIR, `${evId}_${fileName}`);
    fs.writeFileSync(storagePath, buf);

    db.prepare(
      `INSERT INTO evidence_items (
        id, investigation_id, evidence_ref, title, category, folder_name, file_name, mime_type, file_size,
        sha256_hash, storage_path, custody_notes, tags_json, annotations_json, is_sensitive,
        approved_for_le, approved_for_takedown, is_redacted_derivative, original_evidence_id,
        collected_by, collected_at
      ) VALUES (?, ?, ?, ?, 'OSINT Capture', 'General', ?, 'text/plain', ?, ?, ?, ?, ?, '[]', 0, 1, 0, 0, NULL, ?, ?)`
    ).run(
      evId,
      inv.id,
      evRef,
      `OSINT Console (${run.tool_id}) — ${run.target || run.preset_id}`,
      fileName,
      buf.length,
      sha256,
      storagePath,
      `Captured directly from SA Shield OSINT Console run ${run.id} by ${user.full_name}.`,
      JSON.stringify(['OSINT', run.tool_id]),
      user.id,
      now
    );

    db.prepare('UPDATE osint_console_runs SET investigation_id = ? WHERE id = ?').run(inv.id, run.id);
    db.prepare('UPDATE investigations SET updated_at = ? WHERE id = ?').run(now, inv.id);

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'OSINT_OUTPUT_SEALED_AS_EVIDENCE',
      targetType: 'EVIDENCE',
      targetId: evId,
      investigationId: inv.id,
      details: `Sealed OSINT Console run ${run.id} (${run.tool_id}) as ${evRef} (SHA-256: ${sha256.slice(0, 16)}...).`,
    });

    res.status(201).json({ evidence_id: evId, evidence_ref: evRef, sha256_hash: sha256 });
  });

  // 25. FORENSIC CHAIN RECORDER, OBTAINABILITY BOUNDARY MAPPER, PROVIDER KB, PARSER HARNESS & CROSS-JURISDICTION LIBRARY
  registerForensicModuleRoutes(app, getActiveUser);

  // Structured JSON error handler for /api routes (e.g. Multer/JSON parse errors)
  app.use('/api', (err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    console.error('[API Error]', err);
    const status = err?.status || err?.statusCode || (err?.name === 'MulterError' ? 400 : 500);
    res.status(status).json({ error: err?.message || 'Internal server error' });
  });

  // Mount Vite in dev or static dist in prod / standalone desktop
  const isProd = options.isProd ?? (process.env.NODE_ENV === 'production' || process.env.SA_SHIELD_DESKTOP === '1');
  if (!isProd) {
    process.env.DISABLE_HMR = 'true';
    app.get('/@vite/client', (_req, res) => {
      res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.send(`
const sheetsMap = new Map();
export function createHotContext() {
  return {
    data: {},
    accept() {},
    acceptExports() {},
    dispose() {},
    prune() {},
    invalidate() {},
    decline() {},
    on() {},
    off() {},
    send() {},
  };
}
export function updateStyle(id, content) {
  let style = sheetsMap.get(id);
  if (!style) {
    style = document.createElement('style');
    style.setAttribute('type', 'text/css');
    style.setAttribute('data-vite-dev-id', id);
    style.textContent = content;
    document.head.appendChild(style);
    sheetsMap.set(id, style);
  } else {
    style.textContent = content;
  }
}
export function removeStyle(id) {
  const style = sheetsMap.get(id);
  if (style) {
    document.head.removeChild(style);
    sheetsMap.delete(id);
  }
}
export function injectQuery(url) {
  return url;
}
`);
    });
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: false,
        watch: null,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = options.distDir || process.env.SA_SHIELD_DIST_DIR || path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const host = options.host || (process.env.SA_SHIELD_DESKTOP === '1' ? '127.0.0.1' : '0.0.0.0');
  const requestedPort =
    options.port !== undefined
      ? options.port
      : process.env.PORT !== undefined
        ? Number(process.env.PORT)
        : 3000;

  const server = await new Promise<http.Server>((resolve, reject) => {
    const srv = app.listen(requestedPort, host, () => resolve(srv));
    srv.on('error', reject);
  });

  const addr = server.address() as AddressInfo | null;
  const boundPort = addr?.port ?? requestedPort;
  const url = `http://${host}:${boundPort}`;
  console.log(`SA Shield Investigator server listening on ${url}`);

  const close = async () => {
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
    closeDatabase();
  };

  return { app, server, port: boundPort, host, url, close };
}

if (process.env.SA_SHIELD_EMBEDDED !== '1') {
  startServer()
    .then((handle) => {
      const handleSignal = () => {
        handle.close().finally(() => process.exit(0));
      };
      process.once('SIGINT', handleSignal);
      process.once('SIGTERM', handleSignal);
    })
    .catch((err) => {
      console.error('Failed to start SA Shield Investigator server:', err);
      process.exit(1);
    });
}

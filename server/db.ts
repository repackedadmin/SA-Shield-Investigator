import Database from 'better-sqlite3';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

const DATA_DIR = process.env.SA_SHIELD_DATA_DIR
  ? path.resolve(process.env.SA_SHIELD_DATA_DIR)
  : path.resolve(process.cwd(), 'data');
const EVIDENCE_DIR = path.join(DATA_DIR, 'evidence');
const EXPORTS_DIR = path.join(DATA_DIR, 'exports');
const BACKUPS_DIR = path.join(DATA_DIR, 'backups');

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(EVIDENCE_DIR, { recursive: true });
fs.mkdirSync(EXPORTS_DIR, { recursive: true });
fs.mkdirSync(BACKUPS_DIR, { recursive: true });

export const DB_PATH = path.join(DATA_DIR, 'sa_shield_investigator.db');
export const EVIDENCE_STORAGE_DIR = EVIDENCE_DIR;
export const EXPORT_STORAGE_DIR = EXPORTS_DIR;
export const BACKUP_STORAGE_DIR = BACKUPS_DIR;

export const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

export function runMigrations() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      applied_at TEXT NOT NULL
    );
  `);

  const applied = new Set(
    (db.prepare('SELECT version FROM schema_migrations').all() as { version: number }[]).map((r) => r.version)
  );

  const migrations: { version: number; name: string; sql: string }[] = [
    {
      version: 1,
      name: '001_core_investigations_users_evidence_audit',
      sql: `
        CREATE TABLE IF NOT EXISTS users (
          id TEXT PRIMARY KEY,
          full_name TEXT NOT NULL,
          role TEXT NOT NULL CHECK(role IN ('LEAD_INVESTIGATOR','SENIOR_REVIEWER','JUNIOR_ANALYST','ADMIN')),
          email TEXT NOT NULL UNIQUE,
          badge_number TEXT NOT NULL,
          can_view_sensitive INTEGER NOT NULL DEFAULT 0,
          can_approve_disclosures INTEGER NOT NULL DEFAULT 0,
          clearance_level TEXT NOT NULL DEFAULT 'STANDARD' CHECK(clearance_level IN ('STANDARD','RESTRICTED'))
        );

        CREATE TABLE IF NOT EXISTS investigations (
          id TEXT PRIMARY KEY,
          case_ref TEXT NOT NULL UNIQUE,
          title TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'OPEN' CHECK(status IN ('OPEN','ACTIVE_ANALYSIS','REFERRED','CLOSED')),
          confidentiality TEXT NOT NULL DEFAULT 'CONFIDENTIAL' CHECK(confidentiality IN ('INTERNAL','CONFIDENTIAL','RESTRICTED')),
          access_level TEXT NOT NULL DEFAULT 'STANDARD' CHECK(access_level IN ('STANDARD','RESTRICTED')),
          authorized_user_ids TEXT NOT NULL DEFAULT '[]',
          suspected_offence TEXT NOT NULL DEFAULT '',
          summary TEXT NOT NULL DEFAULT '',
          incident_description TEXT NOT NULL DEFAULT '',
          victim_statement TEXT NOT NULL DEFAULT '',
          victim_name TEXT NOT NULL DEFAULT '',
          victim_contact TEXT NOT NULL DEFAULT '',
          saps_cas_number TEXT,
          investigating_officer TEXT,
          lead_investigator_id TEXT NOT NULL REFERENCES users(id),
          reported_loss_zar REAL NOT NULL DEFAULT 0,
          verified_loss_zar REAL NOT NULL DEFAULT 0,
          recovered_funds_zar REAL NOT NULL DEFAULT 0,
          actions_taken TEXT NOT NULL DEFAULT '',
          outstanding_questions TEXT NOT NULL DEFAULT '',
          limitations TEXT NOT NULL DEFAULT '',
          outcome TEXT NOT NULL DEFAULT 'Investigation ongoing',
          retention_until TEXT,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_investigations_status ON investigations(status);
        CREATE INDEX IF NOT EXISTS idx_investigations_access ON investigations(access_level);

        CREATE TABLE IF NOT EXISTS evidence_items (
          id TEXT PRIMARY KEY,
          evidence_ref TEXT NOT NULL UNIQUE,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          title TEXT NOT NULL,
          category TEXT NOT NULL,
          file_name TEXT NOT NULL,
          mime_type TEXT NOT NULL,
          file_size INTEGER NOT NULL DEFAULT 0,
          sha256_hash TEXT NOT NULL,
          is_sensitive INTEGER NOT NULL DEFAULT 0,
          approved_for_le INTEGER NOT NULL DEFAULT 1,
          approved_for_takedown INTEGER NOT NULL DEFAULT 0,
          is_redacted_derivative INTEGER NOT NULL DEFAULT 0,
          original_evidence_id TEXT REFERENCES evidence_items(id) ON DELETE SET NULL,
          collected_by TEXT NOT NULL REFERENCES users(id),
          collected_at TEXT NOT NULL,
          custody_notes TEXT NOT NULL DEFAULT '',
          storage_path TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_evidence_inv ON evidence_items(investigation_id);
        CREATE INDEX IF NOT EXISTS idx_evidence_sha256 ON evidence_items(sha256_hash);

        CREATE TABLE IF NOT EXISTS investigation_findings (
          id TEXT PRIMARY KEY,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          finding_ref TEXT NOT NULL,
          classification TEXT NOT NULL CHECK(classification IN ('ALLEGATION','VERIFIED_OBSERVATION','TECHNICAL_ASSESSMENT','UNKNOWN_GAP')),
          title TEXT NOT NULL,
          description TEXT NOT NULL,
          confidence_level TEXT NOT NULL CHECK(confidence_level IN ('HIGH','MEDIUM','LOW')),
          supporting_evidence_ids TEXT NOT NULL DEFAULT '[]',
          created_by TEXT NOT NULL REFERENCES users(id),
          created_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_findings_inv ON investigation_findings(investigation_id);

        CREATE TABLE IF NOT EXISTS timeline_events (
          id TEXT PRIMARY KEY,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          event_timestamp TEXT NOT NULL,
          lane TEXT NOT NULL CHECK(lane IN ('INCIDENT','INFRASTRUCTURE','COMMUNICATION','FINANCIAL','EVIDENCE','TAKEDOWN','LAW_ENFORCEMENT')),
          title TEXT NOT NULL,
          description TEXT NOT NULL,
          entity_id TEXT,
          evidence_id TEXT REFERENCES evidence_items(id) ON DELETE SET NULL,
          verification_status TEXT NOT NULL DEFAULT 'VERIFIED'
        );

        CREATE INDEX IF NOT EXISTS idx_timeline_inv_ts ON timeline_events(investigation_id, event_timestamp);

        CREATE TABLE IF NOT EXISTS audit_logs (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          timestamp TEXT NOT NULL,
          actor_id TEXT NOT NULL,
          actor_name TEXT NOT NULL,
          action TEXT NOT NULL,
          target_type TEXT NOT NULL,
          target_id TEXT NOT NULL,
          investigation_id TEXT,
          details TEXT NOT NULL,
          prev_hash TEXT NOT NULL,
          entry_hash TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_audit_inv ON audit_logs(investigation_id);
      `,
    },
    {
      version: 2,
      name: '002_graph_entities_relationships_layouts_snapshots',
      sql: `
        CREATE TABLE IF NOT EXISTS entity_types (
          code TEXT PRIMARY KEY,
          label TEXT NOT NULL,
          category TEXT NOT NULL,
          color TEXT NOT NULL,
          sensitive_default INTEGER NOT NULL DEFAULT 0,
          icon_key TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS investigation_entities (
          id TEXT PRIMARY KEY,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          entity_type TEXT NOT NULL REFERENCES entity_types(code),
          label TEXT NOT NULL,
          value TEXT NOT NULL,
          is_sensitive INTEGER NOT NULL DEFAULT 0,
          confidence_level TEXT NOT NULL DEFAULT 'MEDIUM' CHECK(confidence_level IN ('HIGH','MEDIUM','LOW')),
          verification_status TEXT NOT NULL DEFAULT 'VERIFIED' CHECK(verification_status IN ('CONFIRMED','VERIFIED','SUSPECTED','UNVERIFIED','DISPUTED')),
          tree_branch TEXT NOT NULL DEFAULT 'Incident',
          cluster_group TEXT,
          tags_json TEXT NOT NULL DEFAULT '[]',
          notes TEXT NOT NULL DEFAULT '',
          metadata_json TEXT NOT NULL DEFAULT '{}',
          pos_x REAL,
          pos_y REAL,
          created_by TEXT NOT NULL REFERENCES users(id),
          created_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_entities_inv ON investigation_entities(investigation_id);
        CREATE INDEX IF NOT EXISTS idx_entities_type_val ON investigation_entities(entity_type, value);

        CREATE TABLE IF NOT EXISTS entity_evidence (
          entity_id TEXT NOT NULL REFERENCES investigation_entities(id) ON DELETE CASCADE,
          evidence_id TEXT NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
          linked_by TEXT NOT NULL REFERENCES users(id),
          linked_at TEXT NOT NULL,
          PRIMARY KEY (entity_id, evidence_id)
        );

        CREATE TABLE IF NOT EXISTS entity_relationships (
          id TEXT PRIMARY KEY,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          source_entity_id TEXT NOT NULL REFERENCES investigation_entities(id) ON DELETE CASCADE,
          target_entity_id TEXT NOT NULL REFERENCES investigation_entities(id) ON DELETE CASCADE,
          relationship_type TEXT NOT NULL,
          investigator_id TEXT NOT NULL REFERENCES users(id),
          discovered_at TEXT NOT NULL,
          last_verified_at TEXT,
          confidence_level TEXT NOT NULL DEFAULT 'MEDIUM' CHECK(confidence_level IN ('HIGH','MEDIUM','LOW')),
          verification_status TEXT NOT NULL DEFAULT 'SUSPECTED' CHECK(verification_status IN ('CONFIRMED','VERIFIED','SUSPECTED','UNVERIFIED','DISPUTED')),
          explanation TEXT NOT NULL DEFAULT '',
          annotation TEXT NOT NULL DEFAULT ''
        );

        CREATE INDEX IF NOT EXISTS idx_rel_inv ON entity_relationships(investigation_id);
        CREATE INDEX IF NOT EXISTS idx_rel_src_tgt ON entity_relationships(source_entity_id, target_entity_id);

        CREATE TABLE IF NOT EXISTS relationship_evidence (
          relationship_id TEXT NOT NULL REFERENCES entity_relationships(id) ON DELETE CASCADE,
          evidence_id TEXT NOT NULL REFERENCES evidence_items(id) ON DELETE CASCADE,
          linked_at TEXT NOT NULL,
          PRIMARY KEY (relationship_id, evidence_id)
        );

        CREATE TABLE IF NOT EXISTS graph_layouts (
          id TEXT PRIMARY KEY,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          name TEXT NOT NULL,
          mode TEXT NOT NULL,
          positions_json TEXT NOT NULL,
          collapsed_groups_json TEXT NOT NULL DEFAULT '[]',
          created_by TEXT NOT NULL REFERENCES users(id),
          created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS graph_snapshots (
          id TEXT PRIMARY KEY,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          snapshot_name TEXT NOT NULL,
          mode TEXT NOT NULL,
          graph_json TEXT NOT NULL,
          sha256_hash TEXT NOT NULL,
          created_by TEXT NOT NULL REFERENCES users(id),
          created_at TEXT NOT NULL
        );
      `,
    },
    {
      version: 3,
      name: '003_campaigns_and_cross_case_correlation',
      sql: `
        CREATE TABLE IF NOT EXISTS scam_campaigns (
          id TEXT PRIMARY KEY,
          campaign_code TEXT NOT NULL UNIQUE,
          name TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(status IN ('ACTIVE','MONITORING','DISRUPTED','ARCHIVED')),
          impersonated_brand TEXT NOT NULL DEFAULT '',
          primary_tactic TEXT NOT NULL DEFAULT '',
          description TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS campaign_investigations (
          campaign_id TEXT NOT NULL REFERENCES scam_campaigns(id) ON DELETE CASCADE,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          linked_by TEXT NOT NULL REFERENCES users(id),
          linked_at TEXT NOT NULL,
          PRIMARY KEY (campaign_id, investigation_id)
        );

        CREATE TABLE IF NOT EXISTS correlation_matches (
          id TEXT PRIMARY KEY,
          indicator_type TEXT NOT NULL,
          indicator_value TEXT NOT NULL,
          source_investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          target_investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          source_entity_id TEXT REFERENCES investigation_entities(id) ON DELETE SET NULL,
          target_entity_id TEXT REFERENCES investigation_entities(id) ON DELETE SET NULL,
          match_reason TEXT NOT NULL,
          confidence_level TEXT NOT NULL CHECK(confidence_level IN ('HIGH','MEDIUM','LOW')),
          status TEXT NOT NULL DEFAULT 'PROPOSED' CHECK(status IN ('PROPOSED','APPROVED','REJECTED')),
          campaign_id TEXT REFERENCES scam_campaigns(id) ON DELETE SET NULL,
          discovered_at TEXT NOT NULL,
          UNIQUE(indicator_type, indicator_value, source_investigation_id, target_investigation_id)
        );

        CREATE INDEX IF NOT EXISTS idx_corr_status ON correlation_matches(status);

        CREATE TABLE IF NOT EXISTS correlation_reviews (
          id TEXT PRIMARY KEY,
          correlation_match_id TEXT NOT NULL REFERENCES correlation_matches(id) ON DELETE CASCADE,
          decision TEXT NOT NULL CHECK(decision IN ('APPROVED','REJECTED')),
          reviewer_id TEXT NOT NULL REFERENCES users(id),
          notes TEXT NOT NULL DEFAULT '',
          reviewed_at TEXT NOT NULL
        );
      `,
    },
    {
      version: 4,
      name: '004_providers_takedowns_referrals_and_exports',
      sql: `
        CREATE TABLE IF NOT EXISTS provider_directory (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          category TEXT NOT NULL CHECK(category IN ('REGISTRAR','HOSTING','CDN','TELECOM','BANK','CRYPTO_EXCHANGE','SOCIAL_TECH','EMAIL_PROVIDER')),
          abuse_email TEXT NOT NULL,
          abuse_url TEXT NOT NULL,
          required_info TEXT NOT NULL,
          supported_formats TEXT NOT NULL,
          escalation_channel TEXT NOT NULL,
          source_url TEXT NOT NULL,
          last_verified_at TEXT,
          verification_status TEXT NOT NULL CHECK(verification_status IN ('VERIFIED_PUBLIC','UNVERIFIED_PLACEHOLDER','OUTDATED_REVIEW_REQUIRED'))
        );

        CREATE TABLE IF NOT EXISTS provider_report_templates (
          id TEXT PRIMARY KEY,
          provider_id TEXT REFERENCES provider_directory(id) ON DELETE SET NULL,
          provider_category TEXT NOT NULL,
          name TEXT NOT NULL,
          subject_template TEXT NOT NULL,
          body_template TEXT NOT NULL,
          disclaimer TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS takedown_requests (
          id TEXT PRIMARY KEY,
          request_ref TEXT NOT NULL UNIQUE,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          entity_id TEXT REFERENCES investigation_entities(id) ON DELETE SET NULL,
          provider_id TEXT REFERENCES provider_directory(id) ON DELETE SET NULL,
          provider_name TEXT NOT NULL,
          request_type TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'DRAFT' CHECK(status IN ('DRAFT','REVIEW_REQUIRED','APPROVED','SUBMITTED','ACKNOWLEDGED','UNDER_REVIEW','MITIGATED','REJECTED','UNRESOLVED','CLOSED')),
          classification TEXT NOT NULL DEFAULT 'TLP:AMBER — ABUSE REPORT',
          reported_indicator TEXT NOT NULL,
          malicious_urls TEXT NOT NULL DEFAULT '',
          observed_at TEXT NOT NULL,
          impersonated_org TEXT NOT NULL DEFAULT '',
          activity_description TEXT NOT NULL,
          technical_analysis TEXT NOT NULL DEFAULT '',
          risk_assessment TEXT NOT NULL DEFAULT '',
          requested_mitigation TEXT NOT NULL,
          approved_evidence_ids TEXT NOT NULL DEFAULT '[]',
          ticket_reference TEXT,
          investigator_id TEXT NOT NULL REFERENCES users(id),
          reviewer_id TEXT REFERENCES users(id),
          submitted_at TEXT,
          follow_up_deadline TEXT,
          last_correspondence_at TEXT,
          mitigation_evidence TEXT,
          closure_reason TEXT,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_takedowns_inv ON takedown_requests(investigation_id);
        CREATE INDEX IF NOT EXISTS idx_takedowns_status ON takedown_requests(status);

        CREATE TABLE IF NOT EXISTS takedown_status_history (
          id TEXT PRIMARY KEY,
          takedown_request_id TEXT NOT NULL REFERENCES takedown_requests(id) ON DELETE CASCADE,
          from_status TEXT,
          to_status TEXT NOT NULL,
          changed_by TEXT NOT NULL REFERENCES users(id),
          notes TEXT NOT NULL DEFAULT '',
          changed_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS takedown_correspondence (
          id TEXT PRIMARY KEY,
          takedown_request_id TEXT NOT NULL REFERENCES takedown_requests(id) ON DELETE CASCADE,
          direction TEXT NOT NULL CHECK(direction IN ('OUTBOUND','INBOUND')),
          summary TEXT NOT NULL,
          recorded_by TEXT NOT NULL REFERENCES users(id),
          recorded_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS law_enforcement_referrals (
          id TEXT PRIMARY KEY,
          referral_ref TEXT NOT NULL UNIQUE,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          agency TEXT NOT NULL,
          station_or_unit TEXT NOT NULL,
          saps_cas_number TEXT,
          investigating_officer TEXT,
          status TEXT NOT NULL DEFAULT 'PREPARED' CHECK(status IN ('PREPARED','APPROVED','SUBMITTED','ACKNOWLEDGED','ACTIVE_INVESTIGATION','CLOSED')),
          export_job_id TEXT,
          submitted_at TEXT,
          created_by TEXT NOT NULL REFERENCES users(id),
          created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS redaction_profiles (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          recipient_category TEXT NOT NULL,
          mask_victim_identity INTEGER NOT NULL DEFAULT 1,
          mask_victim_contact INTEGER NOT NULL DEFAULT 1,
          mask_bank_accounts INTEGER NOT NULL DEFAULT 0,
          strip_unrelated_victims INTEGER NOT NULL DEFAULT 1,
          strip_internal_notes INTEGER NOT NULL DEFAULT 1,
          description TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS export_templates (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          recipient_category TEXT NOT NULL,
          description TEXT NOT NULL,
          sections_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS export_jobs (
          id TEXT PRIMARY KEY,
          export_ref TEXT NOT NULL UNIQUE,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          recipient_category TEXT NOT NULL,
          recipient_name TEXT NOT NULL,
          template_name TEXT NOT NULL,
          format TEXT NOT NULL CHECK(format IN ('PDF','DOCX','HTML','LE_ZIP','LE_ZIP_ENCRYPTED')),
          redaction_profile_id TEXT NOT NULL REFERENCES redaction_profiles(id),
          status TEXT NOT NULL DEFAULT 'DRAFT' CHECK(status IN ('DRAFT','PENDING_APPROVAL','APPROVED','EXPORTED','REJECTED')),
          disclosure_purpose TEXT NOT NULL,
          created_by TEXT NOT NULL REFERENCES users(id),
          approved_by TEXT REFERENCES users(id),
          approved_at TEXT,
          package_sha256 TEXT,
          is_encrypted INTEGER NOT NULL DEFAULT 0,
          file_path TEXT,
          config_json TEXT NOT NULL,
          created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS export_manifests (
          id TEXT PRIMARY KEY,
          export_job_id TEXT NOT NULL REFERENCES export_jobs(id) ON DELETE CASCADE,
          manifest_json TEXT NOT NULL,
          sha256_sums TEXT NOT NULL,
          generated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS export_approvals (
          id TEXT PRIMARY KEY,
          export_job_id TEXT NOT NULL REFERENCES export_jobs(id) ON DELETE CASCADE,
          reviewer_id TEXT NOT NULL REFERENCES users(id),
          decision TEXT NOT NULL CHECK(decision IN ('APPROVED','REJECTED')),
          comments TEXT NOT NULL DEFAULT '',
          decided_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS disclosure_records (
          id TEXT PRIMARY KEY,
          export_job_id TEXT NOT NULL REFERENCES export_jobs(id) ON DELETE CASCADE,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          recipient_name TEXT NOT NULL,
          recipient_category TEXT NOT NULL,
          disclosed_by TEXT NOT NULL REFERENCES users(id),
          disclosure_purpose TEXT NOT NULL,
          package_sha256 TEXT NOT NULL,
          disclosed_at TEXT NOT NULL
        );
      `,
    },
    {
      version: 5,
      name: '005_investigation_library_workspaces_notebook_tasks_milestones',
      sql: `
        ALTER TABLE investigations ADD COLUMN classification TEXT NOT NULL DEFAULT 'PHISHING';
        ALTER TABLE investigations ADD COLUMN severity TEXT NOT NULL DEFAULT 'HIGH';
        ALTER TABLE investigations ADD COLUMN priority TEXT NOT NULL DEFAULT 'P2';
        ALTER TABLE investigations ADD COLUMN source TEXT NOT NULL DEFAULT 'Victim Report';
        ALTER TABLE investigations ADD COLUMN date_discovered TEXT;
        ALTER TABLE investigations ADD COLUMN date_reported TEXT;
        ALTER TABLE investigations ADD COLUMN affected_organisations TEXT NOT NULL DEFAULT '';
        ALTER TABLE investigations ADD COLUMN impersonated_brands TEXT NOT NULL DEFAULT '';
        ALTER TABLE investigations ADD COLUMN reviewer_id TEXT REFERENCES users(id);
        ALTER TABLE investigations ADD COLUMN objectives TEXT NOT NULL DEFAULT '';
        ALTER TABLE investigations ADD COLUMN archived_at TEXT;
        ALTER TABLE investigations ADD COLUMN legal_hold INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE investigations ADD COLUMN deletion_requested_at TEXT;
        ALTER TABLE investigations ADD COLUMN deletion_requested_by TEXT;
        ALTER TABLE investigations ADD COLUMN deletion_reason TEXT;

        CREATE INDEX IF NOT EXISTS idx_investigations_class ON investigations(classification);
        CREATE INDEX IF NOT EXISTS idx_investigations_severity ON investigations(severity);
        CREATE INDEX IF NOT EXISTS idx_investigations_archived ON investigations(archived_at);

        CREATE TABLE IF NOT EXISTS investigation_milestones (
          id TEXT PRIMARY KEY,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          step_order INTEGER NOT NULL,
          code TEXT NOT NULL,
          title TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'PENDING' CHECK(status IN ('PENDING','COMPLETED','NOT_APPLICABLE')),
          justification TEXT NOT NULL DEFAULT '',
          completed_by TEXT REFERENCES users(id),
          completed_at TEXT,
          updated_at TEXT NOT NULL,
          UNIQUE(investigation_id, code)
        );
        CREATE INDEX IF NOT EXISTS idx_milestones_inv ON investigation_milestones(investigation_id);

        CREATE TABLE IF NOT EXISTS notebook_entries (
          id TEXT PRIMARY KEY,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          entry_type TEXT NOT NULL DEFAULT 'NOTE' CHECK(entry_type IN ('NOTE','OBSERVATION','HYPOTHESIS','QUESTION','TECHNICAL')),
          title TEXT NOT NULL,
          content TEXT NOT NULL,
          evidence_ids_json TEXT NOT NULL DEFAULT '[]',
          indicator_ids_json TEXT NOT NULL DEFAULT '[]',
          attachment_name TEXT,
          converted_finding_id TEXT REFERENCES investigation_findings(id) ON DELETE SET NULL,
          created_by TEXT NOT NULL REFERENCES users(id),
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_notebook_inv ON notebook_entries(investigation_id);

        CREATE TABLE IF NOT EXISTS notebook_revisions (
          id TEXT PRIMARY KEY,
          entry_id TEXT NOT NULL REFERENCES notebook_entries(id) ON DELETE CASCADE,
          revision_number INTEGER NOT NULL,
          title TEXT NOT NULL,
          content TEXT NOT NULL,
          edited_by TEXT NOT NULL REFERENCES users(id),
          edited_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_notebook_rev_entry ON notebook_revisions(entry_id);

        CREATE TABLE IF NOT EXISTS investigation_tasks (
          id TEXT PRIMARY KEY,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          title TEXT NOT NULL,
          description TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'TODO' CHECK(status IN ('TODO','IN_PROGRESS','BLOCKED','COMPLETED')),
          priority TEXT NOT NULL DEFAULT 'MEDIUM' CHECK(priority IN ('CRITICAL','HIGH','MEDIUM','LOW')),
          assigned_to TEXT REFERENCES users(id),
          due_date TEXT,
          completed_at TEXT,
          created_by TEXT NOT NULL REFERENCES users(id),
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_tasks_inv ON investigation_tasks(investigation_id);

        CREATE TABLE IF NOT EXISTS investigation_links (
          id TEXT PRIMARY KEY,
          source_investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          target_investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          link_type TEXT NOT NULL DEFAULT 'RELATED_CASE',
          notes TEXT NOT NULL DEFAULT '',
          created_by TEXT NOT NULL REFERENCES users(id),
          created_at TEXT NOT NULL,
          UNIQUE(source_investigation_id, target_investigation_id)
        );
      `,
    },
    {
      version: 6,
      name: '006_intelligence_engine_enrichment_analysers_reports_tagging',
      sql: `
        ALTER TABLE investigations ADD COLUMN tags_json TEXT NOT NULL DEFAULT '[]';
        ALTER TABLE investigations ADD COLUMN enabled_modules_json TEXT NOT NULL DEFAULT '[]';

        ALTER TABLE investigation_entities ADD COLUMN normalized_value TEXT NOT NULL DEFAULT '';
        ALTER TABLE investigation_entities ADD COLUMN first_observed_at TEXT;
        ALTER TABLE investigation_entities ADD COLUMN last_observed_at TEXT;
        ALTER TABLE investigation_entities ADD COLUMN source TEXT NOT NULL DEFAULT 'Investigator entry';
        ALTER TABLE investigation_entities ADD COLUMN is_watchlisted INTEGER NOT NULL DEFAULT 0;

        ALTER TABLE evidence_items ADD COLUMN folder_name TEXT NOT NULL DEFAULT 'General';
        ALTER TABLE evidence_items ADD COLUMN tags_json TEXT NOT NULL DEFAULT '[]';
        ALTER TABLE evidence_items ADD COLUMN annotations_json TEXT NOT NULL DEFAULT '[]';

        ALTER TABLE correlation_matches ADD COLUMN follow_up_requested INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE correlation_matches ADD COLUMN follow_up_notes TEXT NOT NULL DEFAULT '';

        CREATE TABLE IF NOT EXISTS enrichment_records (
          id TEXT PRIMARY KEY,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          entity_id TEXT REFERENCES investigation_entities(id) ON DELETE SET NULL,
          provider TEXT NOT NULL,
          query TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'COMPLETED' CHECK(status IN ('COMPLETED','NOT_CONFIGURED','BLOCKED','ERROR')),
          retrieved_at TEXT NOT NULL,
          raw_subset_json TEXT NOT NULL DEFAULT '{}',
          extracted_json TEXT NOT NULL DEFAULT '[]',
          confidence_level TEXT NOT NULL DEFAULT 'MEDIUM' CHECK(confidence_level IN ('HIGH','MEDIUM','LOW')),
          source_reference TEXT NOT NULL DEFAULT '',
          investigator_id TEXT NOT NULL REFERENCES users(id),
          error_message TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_enrich_inv ON enrichment_records(investigation_id);
        CREATE INDEX IF NOT EXISTS idx_enrich_entity ON enrichment_records(entity_id);

        CREATE TABLE IF NOT EXISTS email_analyses (
          id TEXT PRIMARY KEY,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          evidence_id TEXT REFERENCES evidence_items(id) ON DELETE SET NULL,
          subject TEXT NOT NULL DEFAULT '',
          sender TEXT NOT NULL DEFAULT '',
          reply_to TEXT NOT NULL DEFAULT '',
          return_path TEXT NOT NULL DEFAULT '',
          message_id TEXT NOT NULL DEFAULT '',
          received_headers_json TEXT NOT NULL DEFAULT '[]',
          auth_results_json TEXT NOT NULL DEFAULT '{}',
          sending_ips_json TEXT NOT NULL DEFAULT '[]',
          extracted_urls_json TEXT NOT NULL DEFAULT '[]',
          attachments_json TEXT NOT NULL DEFAULT '[]',
          impersonation_indicators_json TEXT NOT NULL DEFAULT '[]',
          social_engineering_flags_json TEXT NOT NULL DEFAULT '[]',
          raw_headers TEXT NOT NULL DEFAULT '',
          body_preview TEXT NOT NULL DEFAULT '',
          approved_entity_ids_json TEXT NOT NULL DEFAULT '[]',
          created_by TEXT NOT NULL REFERENCES users(id),
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_email_inv ON email_analyses(investigation_id);

        CREATE TABLE IF NOT EXISTS messaging_analyses (
          id TEXT PRIMARY KEY,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          evidence_id TEXT REFERENCES evidence_items(id) ON DELETE SET NULL,
          channel TEXT NOT NULL DEFAULT 'SMS',
          sender_id TEXT NOT NULL DEFAULT '',
          phone_numbers_json TEXT NOT NULL DEFAULT '[]',
          extracted_urls_json TEXT NOT NULL DEFAULT '[]',
          claimed_org TEXT NOT NULL DEFAULT '',
          payment_instructions TEXT NOT NULL DEFAULT '',
          requested_actions_json TEXT NOT NULL DEFAULT '[]',
          urgency_techniques_json TEXT NOT NULL DEFAULT '[]',
          threat_indicators_json TEXT NOT NULL DEFAULT '[]',
          impersonation_techniques_json TEXT NOT NULL DEFAULT '[]',
          message_timestamp TEXT,
          message_content TEXT NOT NULL DEFAULT '',
          message_fingerprint TEXT NOT NULL DEFAULT '',
          ai_assisted INTEGER NOT NULL DEFAULT 0,
          reviewed_by TEXT REFERENCES users(id),
          approved_entity_ids_json TEXT NOT NULL DEFAULT '[]',
          created_by TEXT NOT NULL REFERENCES users(id),
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_msg_inv ON messaging_analyses(investigation_id);
        CREATE INDEX IF NOT EXISTS idx_msg_fp ON messaging_analyses(message_fingerprint);

        CREATE TABLE IF NOT EXISTS report_snapshots (
          id TEXT PRIMARY KEY,
          report_ref TEXT NOT NULL UNIQUE,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          template_code TEXT NOT NULL,
          template_name TEXT NOT NULL,
          title TEXT NOT NULL,
          confidentiality TEXT NOT NULL DEFAULT 'CONFIDENTIAL',
          version_number INTEGER NOT NULL DEFAULT 1,
          status TEXT NOT NULL DEFAULT 'DRAFT' CHECK(status IN ('DRAFT','PENDING_APPROVAL','APPROVED','SUPERSEDED')),
          redaction_profile_id TEXT NOT NULL REFERENCES redaction_profiles(id),
          config_json TEXT NOT NULL DEFAULT '{}',
          html_content TEXT NOT NULL DEFAULT '',
          pdf_path TEXT,
          docx_path TEXT,
          sha256_hash TEXT NOT NULL DEFAULT '',
          created_by TEXT NOT NULL REFERENCES users(id),
          approved_by TEXT REFERENCES users(id),
          approved_at TEXT,
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_repsnap_inv ON report_snapshots(investigation_id);

        CREATE TABLE IF NOT EXISTS watchlist_items (
          id TEXT PRIMARY KEY,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          entity_id TEXT REFERENCES investigation_entities(id) ON DELETE SET NULL,
          indicator_type TEXT NOT NULL,
          indicator_value TEXT NOT NULL,
          notes TEXT NOT NULL DEFAULT '',
          added_by TEXT NOT NULL REFERENCES users(id),
          created_at TEXT NOT NULL,
          UNIQUE(investigation_id, indicator_type, indicator_value)
        );
        CREATE INDEX IF NOT EXISTS idx_watch_inv ON watchlist_items(investigation_id);
      `,
    },
    {
      version: 7,
      name: '007_custom_redaction_profiles_and_pii_blur',
      sql: `
        ALTER TABLE redaction_profiles ADD COLUMN redaction_mode TEXT NOT NULL DEFAULT 'FULL_REDACTION';
        ALTER TABLE redaction_profiles ADD COLUMN mask_ip_addresses INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE redaction_profiles ADD COLUMN mask_domains INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE redaction_profiles ADD COLUMN mask_financial_amounts INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE redaction_profiles ADD COLUMN blur_personal_info INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE redaction_profiles ADD COLUMN is_system INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE redaction_profiles ADD COLUMN created_by TEXT;
        ALTER TABLE redaction_profiles ADD COLUMN created_at TEXT;

        UPDATE redaction_profiles
        SET is_system = 1
        WHERE id IN ('red-saps', 'red-provider', 'red-bank', 'red-public');
      `,
    },
    {
      version: 8,
      name: '008_entity_bookmarks_and_workspace_quick_notes',
      sql: `
        CREATE TABLE IF NOT EXISTS investigation_bookmarks (
          id TEXT PRIMARY KEY,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          target_type TEXT NOT NULL CHECK(target_type IN ('entity', 'evidence')),
          target_id TEXT NOT NULL,
          note TEXT NOT NULL DEFAULT '',
          created_by TEXT NOT NULL REFERENCES users(id),
          created_at TEXT NOT NULL,
          UNIQUE(investigation_id, target_type, target_id)
        );
        CREATE INDEX IF NOT EXISTS idx_bookmarks_inv ON investigation_bookmarks(investigation_id, created_at DESC);

        CREATE TABLE IF NOT EXISTS investigation_quick_notes (
          id TEXT PRIMARY KEY,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          category TEXT NOT NULL DEFAULT 'OBSERVATION' CHECK(category IN ('OBSERVATION', 'HYPOTHESIS', 'LEAD', 'FOLLOW_UP')),
          content TEXT NOT NULL,
          is_pinned INTEGER NOT NULL DEFAULT 0,
          linked_entity_id TEXT,
          linked_evidence_id TEXT,
          promoted_notebook_id TEXT,
          created_by TEXT NOT NULL REFERENCES users(id),
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_quick_notes_inv ON investigation_quick_notes(investigation_id, is_pinned DESC, created_at DESC);
      `,
    },
    {
      version: 9,
      name: '009_user_settings_profiles_and_osint_console',
      sql: `
        CREATE TABLE IF NOT EXISTS user_settings_profiles (
          id TEXT PRIMARY KEY,
          first_name TEXT NOT NULL DEFAULT '',
          surname TEXT NOT NULL DEFAULT '',
          email TEXT NOT NULL DEFAULT '',
          mobile TEXT NOT NULL DEFAULT '',
          website TEXT NOT NULL DEFAULT '',
          organisation TEXT NOT NULL DEFAULT 'SA Shield Investigator',
          role_title TEXT NOT NULL DEFAULT 'Digital Fraud Investigator',
          theme_preset TEXT NOT NULL DEFAULT 'midnight_navy',
          sidebar_bg TEXT NOT NULL DEFAULT '#0B192C',
          accent_color TEXT NOT NULL DEFAULT '#06B6D4',
          surface_mode TEXT NOT NULL DEFAULT 'light' CHECK(surface_mode IN ('light', 'dark')),
          font_scale TEXT NOT NULL DEFAULT 'normal' CHECK(font_scale IN ('compact', 'normal', 'comfortable')),
          updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS osint_console_runs (
          id TEXT PRIMARY KEY,
          investigation_id TEXT REFERENCES investigations(id) ON DELETE SET NULL,
          tool_id TEXT NOT NULL,
          preset_id TEXT NOT NULL DEFAULT '',
          target TEXT NOT NULL,
          command_preview TEXT NOT NULL,
          status TEXT NOT NULL CHECK(status IN ('SUCCESS', 'ERROR', 'TIMEOUT', 'TOOL_NOT_INSTALLED')),
          exit_code INTEGER,
          stdout TEXT NOT NULL DEFAULT '',
          stderr TEXT NOT NULL DEFAULT '',
          duration_ms INTEGER NOT NULL DEFAULT 0,
          executed_by TEXT NOT NULL REFERENCES users(id),
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_osint_runs_created ON osint_console_runs(created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_osint_runs_inv ON osint_console_runs(investigation_id, created_at DESC);
      `,
    },
    {
      version: 10,
      name: '010_investigation_workflow_stage',
      sql: `
        ALTER TABLE investigations ADD COLUMN workflow_stage TEXT NOT NULL DEFAULT 'INITIAL_ASSESSMENT';
        UPDATE investigations
        SET workflow_stage = CASE status
          WHEN 'CLOSED' THEN 'CLOSED'
          WHEN 'REFERRED' THEN 'LAW_ENFORCEMENT_REFERRAL'
          WHEN 'ACTIVE_ANALYSIS' THEN 'EVIDENCE_COLLECTION'
          ELSE 'INITIAL_ASSESSMENT'
        END
        WHERE workflow_stage = 'INITIAL_ASSESSMENT' AND status != 'OPEN';
      `,
    },
    {
      version: 11,
      name: '011_osint_analyst_notebook',
      sql: `
        CREATE TABLE IF NOT EXISTS osint_analyst_notebook (
          id TEXT PRIMARY KEY,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          target_identifier TEXT NOT NULL,
          target_type TEXT NOT NULL CHECK(target_type IN ('DOMAIN', 'IP_ADDRESS', 'EMAIL', 'TELEPHONE', 'USERNAME', 'WALLET', 'SOCIAL', 'OTHER')),
          rdap_whois_summary TEXT NOT NULL DEFAULT '',
          dns_footprint TEXT NOT NULL DEFAULT '',
          social_footprint TEXT NOT NULL DEFAULT '',
          breach_records TEXT NOT NULL DEFAULT '',
          ttps_tags_json TEXT NOT NULL DEFAULT '[]',
          confidence_level TEXT NOT NULL DEFAULT 'MEDIUM' CHECK(confidence_level IN ('HIGH','MEDIUM','LOW')),
          verification_status TEXT NOT NULL DEFAULT 'SUSPECTED' CHECK(verification_status IN ('CONFIRMED','VERIFIED','SUSPECTED','UNVERIFIED','DISPUTED')),
          analyst_hypothesis TEXT NOT NULL DEFAULT '',
          created_by TEXT NOT NULL REFERENCES users(id),
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_osint_notebook_inv ON osint_analyst_notebook(investigation_id, updated_at DESC);
      `,
    },
    {
      version: 12,
      name: '012_osint_analyst_notebook_syndicates',
      sql: `
        ALTER TABLE osint_analyst_notebook ADD COLUMN subject_category TEXT NOT NULL DEFAULT 'INDIVIDUAL';
        ALTER TABLE osint_analyst_notebook ADD COLUMN linked_associates_json TEXT NOT NULL DEFAULT '[]';
        ALTER TABLE osint_analyst_notebook ADD COLUMN operational_infrastructure_json TEXT NOT NULL DEFAULT '[]';
        ALTER TABLE osint_analyst_notebook ADD COLUMN financial_accounts_json TEXT NOT NULL DEFAULT '[]';
      `,
    },
    {
      version: 13,
      name: '013_user_settings_biometric_lock',
      sql: `
        ALTER TABLE user_settings_profiles ADD COLUMN biometric_lock_enabled INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE user_settings_profiles ADD COLUMN biometric_method TEXT NOT NULL DEFAULT 'none';
      `,
    },
    {
      version: 14,
      name: '014_forensic_chain_obtainability_kb_parser_patterns',
      sql: `
        CREATE TABLE IF NOT EXISTS chain_artifacts (
          id TEXT PRIMARY KEY,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          artifact_type TEXT NOT NULL CHECK(artifact_type IN (
            'FakeInvoicePDF',
            'BankAccountDetail',
            'SenderEmail',
            'WhatsAppNumber',
            'LinkedURL',
            'DomainRegistration',
            'HostingRecord',
            'Screenshot',
            'VictimStatement'
          )),
          hop_order INTEGER NOT NULL DEFAULT 1,
          hop_stage TEXT NOT NULL DEFAULT 'FIRST_CONTACT',
          title TEXT NOT NULL,
          raw_input TEXT NOT NULL DEFAULT '',
          source_tag TEXT NOT NULL DEFAULT 'Victim Intake',
          sha256_hash TEXT NOT NULL,
          extracted_json TEXT NOT NULL DEFAULT '{}',
          event_timestamp TEXT NOT NULL,
          created_by TEXT NOT NULL REFERENCES users(id),
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_chain_artifacts_inv ON chain_artifacts(investigation_id, hop_order ASC);

        CREATE TABLE IF NOT EXISTS obtainability_nodes (
          id TEXT PRIMARY KEY,
          investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
          hop_order INTEGER NOT NULL DEFAULT 1,
          tier TEXT NOT NULL CHECK(tier IN ('T0', 'T1', 'T2', 'T3', 'T4')),
          entity_type TEXT NOT NULL,
          entity_label TEXT NOT NULL,
          entity_value TEXT NOT NULL,
          artifact_id TEXT REFERENCES chain_artifacts(id) ON DELETE SET NULL,
          artifact_sha256 TEXT NOT NULL DEFAULT '',
          legal_basis TEXT NOT NULL,
          provider_name TEXT NOT NULL,
          provider_contact TEXT NOT NULL,
          turnaround TEXT NOT NULL,
          response_format TEXT NOT NULL,
          is_stop_boundary INTEGER NOT NULL DEFAULT 0,
          required_instrument TEXT NOT NULL DEFAULT '',
          funded_investigator_adds TEXT NOT NULL DEFAULT '',
          notes TEXT NOT NULL DEFAULT '',
          updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_obtainability_inv ON obtainability_nodes(investigation_id, hop_order ASC);

        CREATE TABLE IF NOT EXISTS sa_provider_kb (
          id TEXT PRIMARY KEY,
          provider_name TEXT NOT NULL,
          category TEXT NOT NULL CHECK(category IN ('BANK', 'ISP', 'HOSTING', 'REGISTRAR', 'TELCO', 'EMAIL_MESSAGING')),
          jurisdiction TEXT NOT NULL DEFAULT 'ZA',
          releases_on_request TEXT NOT NULL DEFAULT '',
          releases_on_subpoena TEXT NOT NULL DEFAULT '',
          releases_nothing_without TEXT NOT NULL DEFAULT '',
          instrument TEXT NOT NULL DEFAULT '',
          turnaround TEXT NOT NULL DEFAULT '',
          response_format TEXT NOT NULL DEFAULT '',
          retention_period TEXT NOT NULL DEFAULT '',
          contact_details TEXT NOT NULL DEFAULT '',
          known_refusals TEXT NOT NULL DEFAULT '',
          cross_border_doj_note TEXT NOT NULL DEFAULT '',
          updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS doj_routing_drafts (
          id TEXT PRIMARY KEY,
          investigation_id TEXT REFERENCES investigations(id) ON DELETE SET NULL,
          provider_id TEXT REFERENCES sa_provider_kb(id) ON DELETE SET NULL,
          provider_name TEXT NOT NULL,
          subject_identifier TEXT NOT NULL,
          jurisdiction TEXT NOT NULL,
          records_sought TEXT NOT NULL,
          routing_path TEXT NOT NULL,
          sa_turnaround TEXT NOT NULL,
          answer_format TEXT NOT NULL,
          draft_text TEXT NOT NULL,
          created_by TEXT NOT NULL REFERENCES users(id),
          created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS parser_test_runs (
          id TEXT PRIMARY KEY,
          run_name TEXT NOT NULL,
          corpus_size INTEGER NOT NULL DEFAULT 0,
          revelare_dump_count INTEGER NOT NULL DEFAULT 0,
          true_positives INTEGER NOT NULL DEFAULT 0,
          misses_count INTEGER NOT NULL DEFAULT 0,
          mislabels_count INTEGER NOT NULL DEFAULT 0,
          format_failures_count INTEGER NOT NULL DEFAULT 0,
          false_positives_count INTEGER NOT NULL DEFAULT 0,
          findings_json TEXT NOT NULL DEFAULT '[]',
          written_report TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS cross_jurisdiction_patterns (
          id TEXT PRIMARY KEY,
          pattern_code TEXT NOT NULL UNIQUE,
          title TEXT NOT NULL,
          jurisdiction_tag TEXT NOT NULL,
          contact_channel TEXT NOT NULL,
          payment_rail TEXT NOT NULL,
          infrastructure TEXT NOT NULL,
          victim_demographic TEXT NOT NULL,
          legal_lever TEXT NOT NULL,
          bottleneck TEXT NOT NULL,
          evidence_stop_point TEXT NOT NULL,
          linked_obtainability_tier TEXT NOT NULL DEFAULT 'T3',
          linked_stop_instrument TEXT NOT NULL DEFAULT 'Section 205 CPA Subpoena',
          updated_at TEXT NOT NULL
        );
      `,
    },
  ];

  const insertMigration = db.prepare(
    'INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)'
  );

  for (const m of migrations) {
    if (!applied.has(m.version)) {
      db.transaction(() => {
        db.exec(m.sql);
        insertMigration.run(m.version, m.name, new Date().toISOString());
      })();
    }
  }
}

export const DEFAULT_INVESTIGATION_MILESTONES: { step_order: number; code: string; title: string }[] = [
  { step_order: 1, code: 'CASE_CREATED', title: 'Case created' },
  { step_order: 2, code: 'INITIAL_TRIAGE', title: 'Initial triage completed' },
  { step_order: 3, code: 'VICTIM_STATEMENT', title: 'Victim statement documented' },
  { step_order: 4, code: 'EVIDENCE_COLLECTED', title: 'Evidence collected' },
  { step_order: 5, code: 'INDICATORS_EXTRACTED', title: 'Indicators extracted' },
  { step_order: 6, code: 'TECHNICAL_ANALYSIS', title: 'Technical analysis completed' },
  { step_order: 7, code: 'RELATIONSHIP_MAPPING', title: 'Relationship mapping completed' },
  { step_order: 8, code: 'FINDINGS_DOCUMENTED', title: 'Findings documented' },
  { step_order: 9, code: 'REPORT_DRAFTED', title: 'Investigation report drafted' },
  { step_order: 10, code: 'QUALITY_REVIEW', title: 'Quality review completed' },
  { step_order: 11, code: 'EXTERNAL_REFERRALS', title: 'External referrals prepared, where applicable' },
  { step_order: 12, code: 'OUTCOME_DOCUMENTED', title: 'Case outcome documented' },
];

export function initializeMilestonesForInvestigation(
  investigationId: string,
  actorId: string,
  completedCodes: string[] = ['CASE_CREATED'],
  naCodes: Record<string, string> = {}
) {
  const now = new Date().toISOString();
  const stmt = db.prepare(`
    INSERT OR IGNORE INTO investigation_milestones
      (id, investigation_id, step_order, code, title, status, justification, completed_by, completed_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  for (const m of DEFAULT_INVESTIGATION_MILESTONES) {
    const isCompleted = completedCodes.includes(m.code);
    const naJustification = naCodes[m.code];
    const status = isCompleted ? 'COMPLETED' : naJustification ? 'NOT_APPLICABLE' : 'PENDING';
    stmt.run(
      `ms-${investigationId}-${m.step_order}`,
      investigationId,
      m.step_order,
      m.code,
      m.title,
      status,
      naJustification || '',
      isCompleted ? actorId : null,
      isCompleted ? now : null,
      now
    );
  }
}

export function computeInvestigationProgress(investigationId: string): {
  progress_percent: number;
  completed_milestones: number;
  applicable_milestones: number;
  total_milestones: number;
} {
  const rows = db
    .prepare('SELECT status FROM investigation_milestones WHERE investigation_id = ?')
    .all(investigationId) as { status: string }[];
  if (rows.length === 0) {
    return { progress_percent: 0, completed_milestones: 0, applicable_milestones: 0, total_milestones: 0 };
  }
  const applicable = rows.filter((r) => r.status !== 'NOT_APPLICABLE');
  const completed = applicable.filter((r) => r.status === 'COMPLETED').length;
  const pct = applicable.length === 0 ? 100 : Math.round((completed / applicable.length) * 100);
  return {
    progress_percent: pct,
    completed_milestones: completed,
    applicable_milestones: applicable.length,
    total_milestones: rows.length,
  };
}

export function appendAuditLog(params: {
  actorId: string;
  actorName: string;
  action: string;
  targetType: string;
  targetId: string;
  investigationId?: string | null;
  details: string;
}) {
  const last = db
    .prepare('SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1')
    .get() as { entry_hash: string } | undefined;
  const prevHash = last?.entry_hash ?? 'GENESIS_SA_SHIELD_0000000000000000';
  const timestamp = new Date().toISOString();
  const payload = `${prevHash}|${timestamp}|${params.actorId}|${params.action}|${params.targetType}|${params.targetId}|${params.details}`;
  const entryHash = crypto.createHash('sha256').update(payload).digest('hex');

  db.prepare(
    `INSERT INTO audit_logs (timestamp, actor_id, actor_name, action, target_type, target_id, investigation_id, details, prev_hash, entry_hash)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    timestamp,
    params.actorId,
    params.actorName,
    params.action,
    params.targetType,
    params.targetId,
    params.investigationId ?? null,
    params.details,
    prevHash,
    entryHash
  );
}

export function verifyAuditChain(): { valid: boolean; totalEntries: number; brokenAtId: number | null } {
  const rows = db
    .prepare('SELECT * FROM audit_logs ORDER BY id ASC')
    .all() as {
    id: number;
    timestamp: string;
    actor_id: string;
    action: string;
    target_type: string;
    target_id: string;
    details: string;
    prev_hash: string;
    entry_hash: string;
  }[];

  let expectedPrev = 'GENESIS_SA_SHIELD_0000000000000000';
  for (const row of rows) {
    if (row.prev_hash !== expectedPrev) {
      return { valid: false, totalEntries: rows.length, brokenAtId: row.id };
    }
    const payload = `${row.prev_hash}|${row.timestamp}|${row.actor_id}|${row.action}|${row.target_type}|${row.target_id}|${row.details}`;
    const recomputed = crypto.createHash('sha256').update(payload).digest('hex');
    if (recomputed !== row.entry_hash) {
      return { valid: false, totalEntries: rows.length, brokenAtId: row.id };
    }
    expectedPrev = row.entry_hash;
  }

  return { valid: true, totalEntries: rows.length, brokenAtId: null };
}

export async function createDatabaseBackup(): Promise<{ fileName: string; filePath: string; sizeBytes: number; sha256: string; createdAt: string }> {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const fileName = `sa_shield_backup_${stamp}.db`;
  const filePath = path.join(BACKUP_STORAGE_DIR, fileName);
  await db.backup(filePath);
  const buf = fs.readFileSync(filePath);
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  return {
    fileName,
    filePath,
    sizeBytes: buf.length,
    sha256,
    createdAt: new Date().toISOString(),
  };
}

export function closeDatabase() {
  try {
    db.pragma('wal_checkpoint(TRUNCATE)');
  } catch {
    // Best-effort WAL checkpoint on shutdown
  }
  try {
    if (db.open) {
      db.close();
    }
  } catch {
    // Already closed
  }
}

export function getDatabaseStatusSummary() {
  const stat = fs.existsSync(DB_PATH) ? fs.statSync(DB_PATH) : null;
  const journalRow = db.pragma('journal_mode', { simple: true });
  const fkRow = db.pragma('foreign_keys', { simple: true });
  const maxVer = (db.prepare('SELECT MAX(version) as v FROM schema_migrations').get() as { v: number | null })?.v ?? 0;
  const countOf = (table: string) => {
    try {
      return (db.prepare(`SELECT COUNT(*) as c FROM ${table}`).get() as { c: number }).c;
    } catch {
      return 0;
    }
  };
  const isDesktop = process.env.SA_SHIELD_DESKTOP === '1';
  const mode = isDesktop
    ? ('DESKTOP_BUILT_IN_SQLITE' as const)
    : process.env.SA_SHIELD_DATA_DIR
      ? ('EXTERNAL_ATTACHED_SQLITE' as const)
      : ('BUILT_IN_SQLITE' as const);
  return {
    engine: 'SQLite 3 (better-sqlite3 embedded)',
    mode,
    runtimeMode: isDesktop ? ('DESKTOP_STANDALONE' as const) : ('WEB_SERVER' as const),
    platform: process.platform,
    dbPath: DB_PATH,
    dataDir: DATA_DIR,
    exportsDir: EXPORT_STORAGE_DIR,
    backupsDir: BACKUP_STORAGE_DIR,
    fileSizeBytes: stat?.size ?? 0,
    journalMode: String(journalRow || 'wal').toUpperCase(),
    foreignKeysEnabled: Boolean(fkRow),
    schemaVersion: maxVer,
    counts: {
      investigations: countOf('investigations'),
      entities: countOf('investigation_entities'),
      evidence: countOf('evidence_items'),
      findings: countOf('investigation_findings'),
      auditLogs: countOf('audit_logs'),
      osintRuns: countOf('osint_console_runs'),
    },
  };
}

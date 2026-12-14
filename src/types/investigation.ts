export type EntityTypeCode =
  | 'investigation'
  | 'scam_campaign'
  | 'victim'
  | 'threat_actor'
  | 'organisation'
  | 'domain'
  | 'subdomain'
  | 'url'
  | 'ip_address'
  | 'autonomous_system'
  | 'hosting_provider'
  | 'registrar'
  | 'dns_record'
  | 'nameserver'
  | 'tls_certificate'
  | 'email_address'
  | 'telephone_number'
  | 'sms_message'
  | 'whatsapp_account'
  | 'telegram_account'
  | 'social_media_account'
  | 'bank_account'
  | 'crypto_wallet'
  | 'financial_transaction'
  | 'document'
  | 'screenshot'
  | 'digital_evidence'
  | 'abuse_complaint'
  | 'law_enforcement_referral';

export type RelationshipTypeCode =
  | 'RESOLVES_TO'
  | 'HOSTED_BY'
  | 'REGISTERED_THROUGH'
  | 'COMMUNICATED_WITH'
  | 'REFERENCES'
  | 'REDIRECTS_TO'
  | 'IMPERSONATES'
  | 'RECEIVED_PAYMENT'
  | 'ASSOCIATED_WITH'
  | 'SHARES_INFRASTRUCTURE_WITH'
  | 'REPORTED_BY'
  | 'OBSERVED_IN'
  | 'SUPPORTED_BY_EVIDENCE'
  | 'POTENTIALLY_RELATED_TO';

export type ConfidenceLevel = 'HIGH' | 'MEDIUM' | 'LOW';
export type VerificationStatus = 'CONFIRMED' | 'VERIFIED' | 'SUSPECTED' | 'UNVERIFIED' | 'DISPUTED';

export type TakedownStatus =
  | 'DRAFT'
  | 'REVIEW_REQUIRED'
  | 'APPROVED'
  | 'SUBMITTED'
  | 'ACKNOWLEDGED'
  | 'UNDER_REVIEW'
  | 'MITIGATED'
  | 'REJECTED'
  | 'UNRESOLVED'
  | 'CLOSED';

export type TakedownRequestType =
  | 'PHISHING_WEBSITE_TAKEDOWN'
  | 'FRAUDULENT_DOMAIN_SUSPENSION'
  | 'MALICIOUS_HOSTING_INVESTIGATION'
  | 'CDN_ABUSE_COMPLAINT'
  | 'BRAND_IMPERSONATION_COMPLAINT'
  | 'SMS_ABUSE_COMPLAINT'
  | 'WHATSAPP_SCAM_REPORT'
  | 'SOCIAL_MEDIA_IMPERSONATION_REPORT'
  | 'FRAUDULENT_MOBILE_APP_REPORT'
  | 'BANK_FRAUD_REFERRAL'
  | 'CRYPTO_EXCHANGE_FRAUD_REFERRAL'
  | 'SEARCH_ENGINE_MALICIOUS_SITE_REPORT'
  | 'EMAIL_PROVIDER_ABUSE_COMPLAINT';

export interface EntityTypeMeta {
  code: EntityTypeCode;
  label: string;
  category:
    | 'Incident'
    | 'Malicious Infrastructure'
    | 'Communication Channels'
    | 'Financial Intelligence'
    | 'Evidence & Findings'
    | 'External Actions';
  color: string;
  bgTint: string;
  sensitiveDefault: boolean;
  iconKey: string;
}

export const ENTITY_TYPE_CATALOG: Record<EntityTypeCode, EntityTypeMeta> = {
  investigation: { code: 'investigation', label: 'Investigation', category: 'Incident', color: '#0F2942', bgTint: '#EFF6FF', sensitiveDefault: false, iconKey: 'shield' },
  scam_campaign: { code: 'scam_campaign', label: 'Scam Campaign', category: 'Incident', color: '#991B1B', bgTint: '#FEF2F2', sensitiveDefault: false, iconKey: 'flame' },
  victim: { code: 'victim', label: 'Victim', category: 'Incident', color: '#0369A1', bgTint: '#F0F9FF', sensitiveDefault: true, iconKey: 'user' },
  threat_actor: { code: 'threat_actor', label: 'Suspected Threat Actor', category: 'Incident', color: '#B91C1C', bgTint: '#FEF2F2', sensitiveDefault: false, iconKey: 'skull' },
  organisation: { code: 'organisation', label: 'Organisation', category: 'Incident', color: '#334155', bgTint: '#F8FAFC', sensitiveDefault: false, iconKey: 'building' },
  domain: { code: 'domain', label: 'Domain Name', category: 'Malicious Infrastructure', color: '#1D4ED8', bgTint: '#EFF6FF', sensitiveDefault: false, iconKey: 'globe' },
  subdomain: { code: 'subdomain', label: 'Subdomain', category: 'Malicious Infrastructure', color: '#2563EB', bgTint: '#EFF6FF', sensitiveDefault: false, iconKey: 'network' },
  url: { code: 'url', label: 'URL', category: 'Malicious Infrastructure', color: '#4338CA', bgTint: '#EEF2FF', sensitiveDefault: false, iconKey: 'link' },
  ip_address: { code: 'ip_address', label: 'IPv4 / IPv6 Address', category: 'Malicious Infrastructure', color: '#0F766E', bgTint: '#F0FDFA', sensitiveDefault: false, iconKey: 'server' },
  autonomous_system: { code: 'autonomous_system', label: 'Autonomous System', category: 'Malicious Infrastructure', color: '#115E59', bgTint: '#F0FDFA', sensitiveDefault: false, iconKey: 'cpu' },
  hosting_provider: { code: 'hosting_provider', label: 'Hosting Provider', category: 'Malicious Infrastructure', color: '#0E7490', bgTint: '#ECFEFF', sensitiveDefault: false, iconKey: 'cloud' },
  registrar: { code: 'registrar', label: 'Domain Registrar', category: 'Malicious Infrastructure', color: '#1E40AF', bgTint: '#EFF6FF', sensitiveDefault: false, iconKey: 'book' },
  dns_record: { code: 'dns_record', label: 'DNS Record', category: 'Malicious Infrastructure', color: '#0284C7', bgTint: '#F0F9FF', sensitiveDefault: false, iconKey: 'database' },
  nameserver: { code: 'nameserver', label: 'Nameserver', category: 'Malicious Infrastructure', color: '#0369A1', bgTint: '#F0F9FF', sensitiveDefault: false, iconKey: 'harddrive' },
  tls_certificate: { code: 'tls_certificate', label: 'TLS Certificate', category: 'Malicious Infrastructure', color: '#15803D', bgTint: '#F0FDF4', sensitiveDefault: false, iconKey: 'lock' },
  email_address: { code: 'email_address', label: 'Email Address', category: 'Communication Channels', color: '#B45309', bgTint: '#FFFBEB', sensitiveDefault: true, iconKey: 'mail' },
  telephone_number: { code: 'telephone_number', label: 'Telephone Number', category: 'Communication Channels', color: '#C2410C', bgTint: '#FFF7ED', sensitiveDefault: true, iconKey: 'phone' },
  sms_message: { code: 'sms_message', label: 'SMS Message', category: 'Communication Channels', color: '#D97706', bgTint: '#FFFBEB', sensitiveDefault: false, iconKey: 'message' },
  whatsapp_account: { code: 'whatsapp_account', label: 'WhatsApp Account', category: 'Communication Channels', color: '#15803D', bgTint: '#F0FDF4', sensitiveDefault: true, iconKey: 'messagecircle' },
  telegram_account: { code: 'telegram_account', label: 'Telegram Account', category: 'Communication Channels', color: '#0284C7', bgTint: '#F0F9FF', sensitiveDefault: false, iconKey: 'send' },
  social_media_account: { code: 'social_media_account', label: 'Social Media Account', category: 'Communication Channels', color: '#6D28D9', bgTint: '#F5F3FF', sensitiveDefault: false, iconKey: 'at' },
  bank_account: { code: 'bank_account', label: 'Bank Account', category: 'Financial Intelligence', color: '#047857', bgTint: '#ECFDF5', sensitiveDefault: true, iconKey: 'landmark' },
  crypto_wallet: { code: 'crypto_wallet', label: 'Cryptocurrency Wallet', category: 'Financial Intelligence', color: '#A16207', bgTint: '#FEFCE8', sensitiveDefault: false, iconKey: 'wallet' },
  financial_transaction: { code: 'financial_transaction', label: 'Financial Transaction', category: 'Financial Intelligence', color: '#065F46', bgTint: '#ECFDF5', sensitiveDefault: false, iconKey: 'banknote' },
  document: { code: 'document', label: 'Document', category: 'Evidence & Findings', color: '#475569', bgTint: '#F8FAFC', sensitiveDefault: false, iconKey: 'filetext' },
  screenshot: { code: 'screenshot', label: 'Screenshot', category: 'Evidence & Findings', color: '#52525B', bgTint: '#FAFAFA', sensitiveDefault: false, iconKey: 'image' },
  digital_evidence: { code: 'digital_evidence', label: 'Digital Evidence', category: 'Evidence & Findings', color: '#334155', bgTint: '#F1F5F9', sensitiveDefault: false, iconKey: 'fingerprint' },
  abuse_complaint: { code: 'abuse_complaint', label: 'Abuse Complaint', category: 'External Actions', color: '#DC2626', bgTint: '#FEF2F2', sensitiveDefault: false, iconKey: 'flag' },
  law_enforcement_referral: { code: 'law_enforcement_referral', label: 'Law Enforcement Referral', category: 'External Actions', color: '#0F2942', bgTint: '#EFF6FF', sensitiveDefault: false, iconKey: 'scale' },
};

export const RELATIONSHIP_TYPE_LABELS: Record<RelationshipTypeCode, string> = {
  RESOLVES_TO: 'Resolves to',
  HOSTED_BY: 'Hosted by',
  REGISTERED_THROUGH: 'Registered through',
  COMMUNICATED_WITH: 'Communicated with',
  REFERENCES: 'References',
  REDIRECTS_TO: 'Redirects to',
  IMPERSONATES: 'Impersonates',
  RECEIVED_PAYMENT: 'Received payment',
  ASSOCIATED_WITH: 'Associated with',
  SHARES_INFRASTRUCTURE_WITH: 'Shares infrastructure with',
  REPORTED_BY: 'Reported by',
  OBSERVED_IN: 'Observed in',
  SUPPORTED_BY_EVIDENCE: 'Supported by evidence',
  POTENTIALLY_RELATED_TO: 'Potentially related to',
};

export const TAKEDOWN_REQUEST_TYPE_LABELS: Record<TakedownRequestType, string> = {
  PHISHING_WEBSITE_TAKEDOWN: 'Phishing website takedown',
  FRAUDULENT_DOMAIN_SUSPENSION: 'Fraudulent domain suspension',
  MALICIOUS_HOSTING_INVESTIGATION: 'Malicious hosting investigation',
  CDN_ABUSE_COMPLAINT: 'CDN abuse complaint',
  BRAND_IMPERSONATION_COMPLAINT: 'Brand impersonation complaint',
  SMS_ABUSE_COMPLAINT: 'SMS abuse complaint',
  WHATSAPP_SCAM_REPORT: 'WhatsApp scam report',
  SOCIAL_MEDIA_IMPERSONATION_REPORT: 'Social media impersonation report',
  FRAUDULENT_MOBILE_APP_REPORT: 'Fraudulent mobile application report',
  BANK_FRAUD_REFERRAL: 'Bank fraud referral',
  CRYPTO_EXCHANGE_FRAUD_REFERRAL: 'Cryptocurrency exchange fraud referral',
  SEARCH_ENGINE_MALICIOUS_SITE_REPORT: 'Search engine malicious website report',
  EMAIL_PROVIDER_ABUSE_COMPLAINT: 'Email provider abuse complaint',
};

export const TAKEDOWN_LIFECYCLE: TakedownStatus[] = [
  'DRAFT',
  'REVIEW_REQUIRED',
  'APPROVED',
  'SUBMITTED',
  'ACKNOWLEDGED',
  'UNDER_REVIEW',
  'MITIGATED',
  'REJECTED',
  'UNRESOLVED',
  'CLOSED',
];

export interface InvestigatorUser {
  id: string;
  full_name: string;
  role: 'LEAD_INVESTIGATOR' | 'SENIOR_REVIEWER' | 'JUNIOR_ANALYST' | 'ADMIN';
  email: string;
  badge_number: string;
  can_view_sensitive: boolean;
  can_approve_disclosures: boolean;
  clearance_level: 'RESTRICTED' | 'STANDARD';
}

export type InvestigationClassification =
  | 'PHISHING'
  | 'SMISHING'
  | 'WHATSAPP_SCAM'
  | 'INVESTMENT_FRAUD'
  | 'BEC_FRAUD'
  | 'CRYPTO_SCAM'
  | 'IMPERSONATION'
  | 'MARKETPLACE_SCAM'
  | 'OTHER';

export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type PriorityLevel = 'P1' | 'P2' | 'P3' | 'P4';

export const INVESTIGATION_CLASSIFICATIONS: Record<
  InvestigationClassification,
  { code: InvestigationClassification; refCode: string; label: string; shortLabel: string; accent: string }
> = {
  PHISHING: { code: 'PHISHING', refCode: 'PHISH', label: 'Credential Phishing & Brand Spoofing', shortLabel: 'Phishing', accent: '#0284C7' },
  SMISHING: { code: 'SMISHING', refCode: 'SMISH', label: 'SMS Smishing & Link Lures', shortLabel: 'Smishing', accent: '#0891B2' },
  WHATSAPP_SCAM: { code: 'WHATSAPP_SCAM', refCode: 'WHATS', label: 'WhatsApp & Messaging Fraud', shortLabel: 'WhatsApp Scam', accent: '#15803D' },
  INVESTMENT_FRAUD: { code: 'INVESTMENT_FRAUD', refCode: 'INVST', label: 'Advance-Fee & Investment Fraud', shortLabel: 'Investment Fraud', accent: '#B45309' },
  BEC_FRAUD: { code: 'BEC_FRAUD', refCode: 'BEC', label: 'Business Email Compromise (BEC)', shortLabel: 'BEC Fraud', accent: '#991B1B' },
  CRYPTO_SCAM: { code: 'CRYPTO_SCAM', refCode: 'CRYPT', label: 'Cryptocurrency & Wallet Fraud', shortLabel: 'Crypto Scam', accent: '#A16207' },
  IMPERSONATION: { code: 'IMPERSONATION', refCode: 'IMPER', label: 'Executive & Institutional Impersonation', shortLabel: 'Impersonation', accent: '#4338CA' },
  MARKETPLACE_SCAM: { code: 'MARKETPLACE_SCAM', refCode: 'MKTP', label: 'Marketplace & Auction Deposit Fraud', shortLabel: 'Marketplace Scam', accent: '#0F766E' },
  OTHER: { code: 'OTHER', refCode: 'CYBER', label: 'General Cybercrime Investigation', shortLabel: 'Cybercrime', accent: '#334155' },
};

export type InvestigationWorkflowStage =
  | 'INITIAL_ASSESSMENT'
  | 'EVIDENCE_COLLECTION'
  | 'CORRELATION'
  | 'LAW_ENFORCEMENT_REFERRAL'
  | 'CLOSED';

export const INVESTIGATION_WORKFLOW_STAGES: {
  id: InvestigationWorkflowStage;
  label: string;
  shortLabel: string;
  description: string;
  accentHex: string;
}[] = [
  {
    id: 'INITIAL_ASSESSMENT',
    label: 'Initial Assessment',
    shortLabel: 'Assessment',
    description: 'Intake triage, offence classification, victim scoping & POPIA sensitivity check.',
    accentHex: '#0284C7',
  },
  {
    id: 'EVIDENCE_COLLECTION',
    label: 'Evidence Collection',
    shortLabel: 'Evidence',
    description: 'SHA-256 artifact sealing, email/SMS forensics, OSINT capture & IOC extraction.',
    accentHex: '#0891B2',
  },
  {
    id: 'CORRELATION',
    label: 'Correlation',
    shortLabel: 'Correlation',
    description: 'Cross-case overlap discovery, network mapping, campaign linking & takedown disruption.',
    accentHex: '#7C3AED',
  },
  {
    id: 'LAW_ENFORCEMENT_REFERRAL',
    label: 'Law Enforcement Referral',
    shortLabel: 'LE Referral',
    description: 'SAPS / Hawks CAS registration, four-eyes dossier sign-off & encrypted referral handover.',
    accentHex: '#D97706',
  },
  {
    id: 'CLOSED',
    label: 'Closed',
    shortLabel: 'Closed',
    description: 'Final outcome documented, takedowns verified, and archive retention active.',
    accentHex: '#059669',
  },
];

export interface EntityActivityPoint {
  date: string;
  count: number;
}

export interface Investigation {
  id: string;
  case_ref: string;
  title: string;
  status: 'OPEN' | 'ACTIVE_ANALYSIS' | 'REFERRED' | 'CLOSED';
  workflow_stage?: InvestigationWorkflowStage;
  classification: InvestigationClassification;
  severity: SeverityLevel;
  priority: PriorityLevel;
  source?: string;
  date_discovered?: string | null;
  date_reported?: string | null;
  affected_organisations?: string;
  impersonated_brands?: string;
  reviewer_id?: string | null;
  reviewer_name?: string | null;
  lead_investigator_name?: string | null;
  objectives?: string;
  archived_at?: string | null;
  legal_hold?: boolean;
  deletion_requested_at?: string | null;
  deletion_requested_by?: string | null;
  deletion_reason?: string | null;
  confidentiality: 'CONFIDENTIAL' | 'RESTRICTED' | 'INTERNAL';
  access_level: 'STANDARD' | 'RESTRICTED';
  suspected_offence: string;
  summary: string;
  incident_description: string;
  victim_statement: string;
  victim_name: string;
  victim_contact: string;
  saps_cas_number: string | null;
  investigating_officer: string | null;
  lead_investigator_id: string;
  reported_loss_zar: number;
  verified_loss_zar: number;
  recovered_funds_zar: number;
  actions_taken: string;
  outstanding_questions: string;
  limitations: string;
  outcome: string;
  retention_until?: string | null;
  created_at: string;
  updated_at: string;
  campaign_names?: string[];
  entity_count?: number;
  indicator_count?: number;
  evidence_count?: number;
  takedown_count?: number;
  outstanding_takedown_count?: number;
  related_cases_count?: number;
  report_approval_status?: string;
  progress_percent?: number;
  completed_milestones?: number;
  applicable_milestones?: number;
  open_task_count?: number;
  tags?: string[];
  enabled_modules?: string[];
  entity_activity_timeline?: EntityActivityPoint[];
  entity_activity_recent_7d?: number;
  entity_activity_window?: '14d' | 'span';
}

export interface InvestigationEntity {
  id: string;
  investigation_id: string;
  entity_type: EntityTypeCode;
  label: string;
  value: string;
  masked_value?: string;
  is_sensitive: boolean;
  is_masked?: boolean;
  confidence_level: ConfidenceLevel;
  verification_status: VerificationStatus;
  tree_branch: string;
  cluster_group: string | null;
  tags: string[];
  notes: string;
  metadata: Record<string, unknown>;
  pos_x: number | null;
  pos_y: number | null;
  created_by: string;
  created_at: string;
  normalized_value?: string;
  first_observed_at?: string;
  last_observed_at?: string;
  source?: string;
  is_watchlisted?: boolean;
  evidence_ids?: string[];
  related_cases?: { id: string; case_ref: string; title: string }[];
}

export interface EntityRelationship {
  id: string;
  investigation_id: string;
  source_entity_id: string;
  target_entity_id: string;
  relationship_type: RelationshipTypeCode;
  investigator_id: string;
  investigator_name?: string;
  discovered_at: string;
  last_verified_at: string | null;
  confidence_level: ConfidenceLevel;
  verification_status: VerificationStatus;
  explanation: string;
  annotation: string;
  evidence_ids: string[];
}

export interface EvidenceItem {
  id: string;
  evidence_ref: string;
  investigation_id: string;
  title: string;
  category: string;
  file_name: string;
  mime_type: string;
  file_size: number;
  sha256_hash: string;
  is_sensitive: boolean;
  approved_for_le: boolean;
  approved_for_takedown: boolean;
  is_redacted_derivative: boolean;
  original_evidence_id: string | null;
  collected_by: string;
  collected_at: string;
  custody_notes: string;
  storage_path: string;
  folder_name?: string;
  tags?: string[];
  annotations?: { id: string; text: string; author: string; created_at: string }[];
}

export interface InvestigationFinding {
  id: string;
  investigation_id: string;
  finding_ref: string;
  classification: 'ALLEGATION' | 'VERIFIED_OBSERVATION' | 'TECHNICAL_ASSESSMENT' | 'UNKNOWN_GAP';
  title: string;
  description: string;
  confidence_level: ConfidenceLevel;
  supporting_evidence_ids: string[];
  created_by: string;
  created_at: string;
}

export interface TimelineEvent {
  id: string;
  investigation_id: string;
  event_timestamp: string;
  lane: 'INCIDENT' | 'INFRASTRUCTURE' | 'COMMUNICATION' | 'FINANCIAL' | 'EVIDENCE' | 'TAKEDOWN' | 'LAW_ENFORCEMENT';
  title: string;
  description: string;
  entity_id: string | null;
  evidence_id: string | null;
  verification_status: VerificationStatus;
}

export interface CorrelationMatch {
  id: string;
  indicator_type: string;
  indicator_value: string;
  source_investigation_id: string;
  target_investigation_id: string;
  source_case_ref: string;
  target_case_ref: string;
  source_case_title: string;
  target_case_title: string;
  source_entity_id: string | null;
  target_entity_id: string | null;
  match_reason: string;
  confidence_level: ConfidenceLevel;
  status: 'PROPOSED' | 'APPROVED' | 'REJECTED';
  campaign_id: string | null;
  campaign_name?: string | null;
  discovered_at: string;
  reviewed_by?: string | null;
  reviewed_at?: string | null;
  review_notes?: string | null;
  follow_up_requested?: boolean;
  follow_up_notes?: string | null;
}

export interface ProviderEntry {
  id: string;
  name: string;
  category: 'REGISTRAR' | 'HOSTING' | 'CDN' | 'TELECOM' | 'BANK' | 'CRYPTO_EXCHANGE' | 'SOCIAL_TECH' | 'EMAIL_PROVIDER';
  abuse_email: string;
  abuse_url: string;
  required_info: string;
  supported_formats: string;
  escalation_channel: string;
  source_url: string;
  last_verified_at: string | null;
  verification_status: 'VERIFIED_PUBLIC' | 'UNVERIFIED_PLACEHOLDER' | 'OUTDATED_REVIEW_REQUIRED';
  templates?: ProviderTemplate[];
}

export interface ProviderTemplate {
  id: string;
  provider_id: string | null;
  provider_category: string;
  name: string;
  subject_template: string;
  body_template: string;
  disclaimer: string;
}

export interface TakedownRequest {
  id: string;
  request_ref: string;
  investigation_id: string;
  case_ref?: string;
  entity_id: string | null;
  entity_label?: string | null;
  entity_value?: string | null;
  provider_id: string | null;
  provider_name: string;
  request_type: TakedownRequestType;
  status: TakedownStatus;
  classification: string;
  reported_indicator: string;
  malicious_urls: string;
  observed_at: string;
  impersonated_org: string;
  activity_description: string;
  technical_analysis: string;
  risk_assessment: string;
  requested_mitigation: string;
  approved_evidence_ids: string[];
  ticket_reference: string | null;
  investigator_id: string;
  investigator_name?: string;
  reviewer_id: string | null;
  reviewer_name?: string | null;
  submitted_at: string | null;
  follow_up_deadline: string | null;
  last_correspondence_at: string | null;
  mitigation_evidence: string | null;
  closure_reason: string | null;
  created_at: string;
  updated_at: string;
  history?: { id: string; from_status: string | null; to_status: string; changed_by: string; notes: string; changed_at: string }[];
  correspondence?: { id: string; direction: 'OUTBOUND' | 'INBOUND'; summary: string; recorded_by: string; recorded_at: string }[];
}

export type RedactionMode = 'FULL_REDACTION' | 'PARTIAL_MASKING' | 'PII_ONLY';

export interface RedactionProfile {
  id: string;
  name: string;
  recipient_category: 'SAPS_HAWKS' | 'ABUSE_PROVIDER' | 'BANK_FIU' | 'INTERNAL_REVIEW' | 'PUBLIC_ADVISORY';
  redaction_mode?: RedactionMode;
  mask_victim_identity: boolean;
  mask_victim_contact: boolean;
  mask_bank_accounts: boolean;
  mask_ip_addresses?: boolean;
  mask_domains?: boolean;
  mask_financial_amounts?: boolean;
  strip_unrelated_victims: boolean;
  strip_internal_notes: boolean;
  blur_personal_info?: boolean;
  is_system?: boolean;
  created_by?: string | null;
  created_at?: string | null;
  description: string;
}

export interface ExportJob {
  id: string;
  export_ref: string;
  investigation_id: string;
  case_ref?: string;
  recipient_category: string;
  recipient_name: string;
  template_name: string;
  format: 'PDF' | 'DOCX' | 'HTML' | 'LE_ZIP' | 'LE_ZIP_ENCRYPTED';
  redaction_profile_id: string;
  status: 'DRAFT' | 'PENDING_APPROVAL' | 'APPROVED' | 'EXPORTED' | 'REJECTED';
  disclosure_purpose: string;
  created_by: string;
  created_by_name?: string;
  approved_by: string | null;
  approved_by_name?: string | null;
  approved_at: string | null;
  package_sha256: string | null;
  is_encrypted: boolean;
  config_json: string;
  created_at: string;
}

export interface DashboardMetrics {
  active_scam_campaigns: number;
  linked_investigations: number;
  unique_malicious_indicators: number;
  pending_takedown_requests: number;
  submitted_abuse_complaints: number;
  confirmed_infrastructure_disruptions: number;
  outstanding_provider_responses: number;
  law_enforcement_referrals: number;
  approved_evidence_packages: number;
  reported_financial_losses_zar: number;
  verified_financial_losses_zar: number;
  recovered_funds_zar: number;
}

export interface InvestigationMilestone {
  id: string;
  investigation_id: string;
  step_order: number;
  code: string;
  title: string;
  status: 'PENDING' | 'COMPLETED' | 'NOT_APPLICABLE';
  justification: string;
  completed_by: string | null;
  completed_by_name?: string | null;
  completed_at: string | null;
  updated_at: string;
}

export type NotebookEntryType = 'NOTE' | 'OBSERVATION' | 'HYPOTHESIS' | 'QUESTION' | 'TECHNICAL';

export interface NotebookRevision {
  id: string;
  entry_id: string;
  revision_number: number;
  title: string;
  content: string;
  edited_by: string;
  edited_by_name?: string;
  edited_at: string;
}

export interface NotebookEntry {
  id: string;
  investigation_id: string;
  entry_type: NotebookEntryType;
  title: string;
  content: string;
  evidence_ids: string[];
  indicator_ids: string[];
  attachment_name: string | null;
  converted_finding_id: string | null;
  created_by: string;
  created_by_name?: string;
  created_at: string;
  updated_at: string;
  revisions?: NotebookRevision[];
}

export interface InvestigationTask {
  id: string;
  investigation_id: string;
  title: string;
  description: string;
  status: 'TODO' | 'IN_PROGRESS' | 'BLOCKED' | 'COMPLETED';
  priority: SeverityLevel;
  assigned_to: string | null;
  assigned_to_name?: string | null;
  due_date: string | null;
  completed_at: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface GraphSnapshotSummary {
  id: string;
  snapshot_name: string;
  mode: string;
  sha256_hash: string;
  created_by: string;
  created_by_name?: string;
  created_at: string;
  viewport?: { x: number; y: number; zoom: number } | null;
  node_count?: number;
}

export interface LawEnforcementReferral {
  id: string;
  referral_ref: string;
  investigation_id: string;
  agency: string;
  station_or_unit: string;
  saps_cas_number: string | null;
  investigating_officer: string | null;
  status: 'PREPARED' | 'APPROVED' | 'SUBMITTED' | 'ACKNOWLEDGED' | 'ACTIVE_INVESTIGATION' | 'CLOSED';
  export_job_id: string | null;
  submitted_at: string | null;
  created_by: string;
  created_at: string;
}

export interface RelatedInvestigationSummary {
  id: string;
  case_ref: string;
  title: string;
  classification: InvestigationClassification;
  severity: SeverityLevel;
  status: string;
  link_source: 'MANUAL' | 'CORRELATION' | 'CAMPAIGN';
  reason: string;
}

export interface EnrichmentProviderInfo {
  code: string;
  label: string;
  category: 'CORE_PASSIVE' | 'THREAT_INTEL' | 'BLOCKCHAIN';
  configured: boolean;
  requiresEnv: string[];
  supportedTargets: string[];
  notes: string;
}

export interface EnrichmentExtractedIndicator {
  entity_type: EntityTypeCode;
  label: string;
  value: string;
  relationship_type?: RelationshipTypeCode;
  notes?: string;
}

export interface EnrichmentRecord {
  id: string;
  investigation_id: string;
  entity_id: string | null;
  provider: string;
  query_value: string;
  status: 'SUCCESS' | 'NOT_CONFIGURED' | 'ERROR' | 'NO_DATA';
  summary: string;
  raw_subset: Record<string, unknown>;
  extracted: EnrichmentExtractedIndicator[];
  promoted_count: number;
  investigator_id: string;
  investigator_name?: string;
  retrieved_at: string;
}

export interface EmailAnalysisRecord {
  id: string;
  investigation_id: string;
  evidence_id: string | null;
  subject: string;
  sender: string;
  reply_to: string;
  return_path: string;
  message_id: string;
  received_headers: string[];
  sending_ips: string[];
  auth_results: {
    spf_recorded?: string;
    dkim_recorded?: string;
    dmarc_recorded?: string;
    independently_verified?: boolean;
    note?: string;
  };
  extracted_urls: string[];
  attachments: {
    filename: string;
    content_type: string;
    size: number;
    sha256: string;
    evidence_id?: string | null;
    quarantined?: boolean;
  }[];
  impersonation_indicators: string[];
  social_engineering_flags: string[];
  approved_entity_ids: string[];
  created_by: string;
  created_at: string;
}

export interface MessagingAnalysisRecord {
  id: string;
  investigation_id: string;
  evidence_id: string | null;
  channel: 'SMS' | 'WHATSAPP' | 'TELEGRAM' | 'SOCIAL_MEDIA' | 'OTHER';
  sender_id: string;
  message_content: string;
  message_timestamp: string | null;
  message_fingerprint: string;
  extracted_urls: string[];
  phone_numbers: string[];
  claimed_organisation: string;
  payment_instructions: string;
  requested_actions: string[];
  urgency_techniques: string[];
  threat_indicators: string[];
  impersonation_techniques: string[];
  ai_assisted: boolean;
  approved_entity_ids: string[];
  created_by: string;
  created_at: string;
}

export interface ReportSnapshotSummary {
  id: string;
  investigation_id: string;
  report_ref: string;
  template_code: string;
  template_name: string;
  title: string;
  confidentiality: string;
  version_number: number;
  redaction_profile_id: string;
  status: 'DRAFT' | 'APPROVED';
  sha256_hash: string;
  created_by: string;
  created_by_name?: string;
  approved_by: string | null;
  approved_by_name?: string | null;
  approved_at: string | null;
  created_at: string;
}

export interface WatchlistItem {
  id: string;
  investigation_id: string;
  entity_id: string | null;
  indicator_type: string;
  indicator_value: string;
  notes: string;
  added_by: string;
  created_at: string;
}

export interface ReportTemplateDef {
  code: string;
  name: string;
  audience: string;
  defaultRedactionProfileId: string;
  description: string;
  sections: string[];
}

export interface TakedownCategoryDef {
  code: string;
  label: string;
  defaultRequestType: TakedownRequestType;
  defaultMitigation: string;
  subjectPrefix: string;
  guidance: string;
}

export type BookmarkTargetType = 'entity' | 'evidence';

export interface InvestigationBookmark {
  id: string;
  investigation_id: string;
  target_type: BookmarkTargetType;
  target_id: string;
  note: string;
  created_by: string;
  created_by_name?: string;
  created_at: string;
}

export type QuickNoteCategory = 'OBSERVATION' | 'HYPOTHESIS' | 'LEAD' | 'FOLLOW_UP';

export interface InvestigationQuickNote {
  id: string;
  investigation_id: string;
  category: QuickNoteCategory;
  content: string;
  is_pinned: boolean;
  linked_entity_id: string | null;
  linked_evidence_id: string | null;
  promoted_notebook_id: string | null;
  created_by: string;
  created_by_name?: string;
  created_at: string;
  updated_at: string;
}

export type ThemePresetId = 'midnight_navy' | 'parrot_cyber' | 'stealth_dark' | 'slate_light' | 'custom';

export interface UserSettingsProfile {
  id: string;
  first_name: string;
  surname: string;
  email: string;
  mobile: string;
  website: string;
  organisation: string;
  role_title: string;
  theme_preset: ThemePresetId;
  sidebar_bg: string;
  accent_color: string;
  surface_mode: 'light' | 'dark';
  font_scale: 'compact' | 'normal' | 'comfortable';
  biometric_lock_enabled: number;
  biometric_method: string;
  updated_at: string;
}

export interface DatabaseStatusInfo {
  engine: string;
  mode: 'BUILT_IN_SQLITE' | 'EXTERNAL_ATTACHED_SQLITE' | 'DESKTOP_BUILT_IN_SQLITE';
  runtimeMode?: 'DESKTOP_STANDALONE' | 'WEB_SERVER';
  platform?: string;
  dbPath: string;
  dataDir: string;
  exportsDir?: string;
  backupsDir?: string;
  fileSizeBytes: number;
  journalMode: string;
  foreignKeysEnabled: boolean;
  schemaVersion: number;
  counts: {
    investigations: number;
    entities: number;
    evidence: number;
    findings: number;
    auditLogs: number;
    osintRuns: number;
  };
}

export interface DesktopRuntimeInfo {
  isDesktop: boolean;
  platform: string;
  arch: string;
  appVersion: string;
  electronVersion: string;
  nodeVersion: string;
  dataDir: string;
  dbPath: string;
  evidenceDir: string;
  exportsDir: string;
  backupsDir: string;
  serverOrigin: string;
}

export interface DesktopBridgeAPI {
  isDesktop: boolean;
  platform: string;
  arch: string;
  getRuntimeInfo: () => Promise<DesktopRuntimeInfo | null>;
  openDataFolder: (target: 'data' | 'exports' | 'backups') => Promise<{ ok: boolean; path?: string; error?: string }>;
  sqliteQuery?: (sql: string, params?: any[]) => Promise<any>;
  sqliteRun?: (sql: string, params?: any[]) => Promise<any>;
}

declare global {
  interface Window {
    saShieldDesktop?: DesktopBridgeAPI;
  }
}

export interface EvidenceAITagSuggestion {
  categories: string[];
  suggestedTags: string[];
  suggestedFolder: string;
  sensitivityFlag: boolean;
  rationale: string;
  model: string;
}

export type OsintToolId =
  | 'theharvester'
  | 'amass'
  | 'recon-ng'
  | 'sherlock'
  | 'maigret'
  | 'holehe'
  | 'ghunt'
  | 'phoneinfoga'
  | 'whatsmyname'
  | 'sa_mobile_recon';

export interface OsintPresetDef {
  id: string;
  label: string;
  description: string;
  targetType: 'domain' | 'username' | 'email' | 'gaia_or_email' | 'phone' | 'username_or_phone' | 'none';
  targetPlaceholder: string;
  previewTemplate: string;
}

export interface OsintToolInfo {
  id: OsintToolId;
  name: string;
  category: 'Domain & Infrastructure' | 'Username OSINT' | 'Email & Identity' | 'Modular Recon' | 'Mobile OSINT';
  description: string;
  installed: boolean;
  binaryPath: string | null;
  version: string | null;
  parrotInstallHint: string;
  presets: OsintPresetDef[];
}

export interface OsintHostEnvironment {
  platform: string;
  arch: string;
  hostname: string;
  osPrettyName: string;
  isParrotOS: boolean;
  isLinux: boolean;
  detectedAt: string;
}

export interface OsintRunRecord {
  id: string;
  investigation_id: string | null;
  case_ref?: string | null;
  tool_id: OsintToolId;
  preset_id: string;
  target: string;
  command_preview: string;
  status: 'SUCCESS' | 'ERROR' | 'TIMEOUT' | 'TOOL_NOT_INSTALLED';
  exit_code: number | null;
  stdout: string;
  stderr: string;
  duration_ms: number;
  executed_by: string;
  executed_by_name?: string;
  created_at: string;
}

export type GlobalNetworkCategory =
  | 'PHONE_MESSAGING'
  | 'EMAIL'
  | 'CRYPTO_FINANCIAL'
  | 'INFRASTRUCTURE'
  | 'ACTOR_ORG';

export interface GlobalNetworkCaseNode {
  id: string;
  kind: 'CASE';
  investigation_id: string;
  case_ref: string;
  title: string;
  classification: InvestigationClassification;
  severity: SeverityLevel;
  status: string;
  workflow_stage: InvestigationWorkflowStage;
  verified_loss_zar: number;
  cluster_id: number;
  degree: number;
}

export interface GlobalNetworkEntityNode {
  id: string;
  kind: 'ENTITY';
  entity_type: EntityTypeCode;
  category: GlobalNetworkCategory;
  label: string;
  value: string;
  is_sensitive: boolean;
  case_count: number;
  case_refs: string[];
  cluster_id: number;
  degree: number;
}

export type GlobalNetworkNode = GlobalNetworkCaseNode | GlobalNetworkEntityNode;

export interface GlobalNetworkEdge {
  id: string;
  source: string;
  target: string;
  entity_type: EntityTypeCode;
  confidence_level: ConfidenceLevel;
  verification_status: VerificationStatus;
  correlation_status?: 'PROPOSED' | 'APPROVED' | 'REJECTED' | 'DISCOVERED';
}

export interface GlobalNetworkCluster {
  cluster_id: number;
  case_count: number;
  shared_entity_count: number;
  case_refs: string[];
  top_entity_types: string[];
  total_verified_loss_zar: number;
}

export interface GlobalEntityNetworkPayload {
  nodes: GlobalNetworkNode[];
  edges: GlobalNetworkEdge[];
  clusters: GlobalNetworkCluster[];
  stats: {
    total_authorized_cases: number;
    linked_case_count: number;
    shared_entity_count: number;
    cluster_count: number;
    total_connections: number;
  };
}



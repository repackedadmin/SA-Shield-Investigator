import { ENTITY_TYPE_CATALOG } from '../src/types/investigation';
import { db } from './db';

/**
 * Seeds only operational platform reference configuration (entity type catalog,
 * RBAC investigator accounts, POPIA redaction profiles, export templates, and
 * public abuse reporting channel references). No mock, synthetic, or test
 * investigations, victims, evidence, or case records are seeded.
 */
export function seedDatabaseIfEmpty() {
  // Always ensure entity_types catalog is synced
  const upsertEntityType = db.prepare(`
    INSERT OR IGNORE INTO entity_types (code, label, category, color, sensitive_default, icon_key)
    VALUES (?, ?, ?, ?, ?, ?)
  `);
  for (const meta of Object.values(ENTITY_TYPE_CATALOG)) {
    upsertEntityType.run(meta.code, meta.label, meta.category, meta.color, meta.sensitiveDefault ? 1 : 0, meta.iconKey);
  }

  // 1. Operational Investigator Accounts (RBAC & four-eyes approval)
  const insertUser = db.prepare(`
    INSERT OR IGNORE INTO users (id, full_name, role, email, badge_number, can_view_sensitive, can_approve_disclosures, clearance_level)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);
  insertUser.run('usr-lead', 'Lead Investigator', 'LEAD_INVESTIGATOR', 'lead.investigator@sashield.co.za', 'SAS-INV-104', 1, 1, 'RESTRICTED');
  insertUser.run('usr-rev', 'Senior Reviewer', 'SENIOR_REVIEWER', 'senior.reviewer@sashield.co.za', 'SAS-REV-201', 1, 1, 'RESTRICTED');
  insertUser.run('usr-junior', 'Junior Analyst', 'JUNIOR_ANALYST', 'analyst@sashield.co.za', 'SAS-ANL-318', 0, 0, 'STANDARD');
  insertUser.run('usr-admin', 'System Administrator', 'ADMIN', 'admin@sashield.co.za', 'SAS-ADM-002', 1, 1, 'RESTRICTED');

  // 2. POPIA & Recording Redaction Profiles
  const insertProfile = db.prepare(`
    INSERT OR IGNORE INTO redaction_profiles (
      id, name, recipient_category, redaction_mode,
      mask_victim_identity, mask_victim_contact, mask_bank_accounts,
      mask_ip_addresses, mask_domains, mask_financial_amounts,
      strip_unrelated_victims, strip_internal_notes, blur_personal_info,
      is_system, created_at, description
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, '2026-11-01T00:00:00.000Z', ?)
  `);
  insertProfile.run(
    'red-saps',
    'SAPS / Hawks Full Authorised Referral',
    'SAPS_HAWKS',
    'FULL_REDACTION',
    0, 0, 0, 0, 0, 0, 1, 1, 0,
    'Includes authorised reporting person details and financial identifiers for South African law enforcement; strips unrelated victims and internal analyst scratch notes.'
  );
  insertProfile.run(
    'red-provider',
    'Infrastructure Provider Abuse Minimisation (POPIA)',
    'ABUSE_PROVIDER',
    'FULL_REDACTION',
    1, 1, 1, 0, 0, 0, 1, 1, 1,
    'Strictly strips all victim PII, bank accounts, and personal phone numbers; retains only malicious domains, URLs, IPs, logs, and technical observations.'
  );
  insertProfile.run(
    'red-bank',
    'Bank / FIC Financial Fraud Referral',
    'BANK_FIU',
    'PARTIAL_MASKING',
    0, 1, 0, 0, 0, 0, 1, 1, 0,
    'Retains transaction references, beneficiary mule accounts, and verified loss figures while minimising personal contact details.'
  );
  insertProfile.run(
    'red-public',
    'Public / Industry Threat Advisory (TLP:CLEAR)',
    'PUBLIC_ADVISORY',
    'FULL_REDACTION',
    1, 1, 1, 1, 0, 1, 1, 1, 1,
    'Maximum POPIA redaction: removes all personal identifiers, victim statements, IP addresses, and financial account numbers.'
  );
  insertProfile.run(
    'red-full-pii',
    'Full PII Redaction',
    'PUBLIC_ADVISORY',
    'FULL_REDACTION',
    1, 1, 1, 1, 0, 1, 1, 1, 1,
    'Comprehensive redaction preset for recordings and external briefings: obscures victim identity, personal contacts, emails, phone numbers, bank accounts, IP addresses, and financial figures.'
  );
  insertProfile.run(
    'red-partial-mask',
    'Partial Masking',
    'INTERNAL_REVIEW',
    'PARTIAL_MASKING',
    1, 1, 1, 1, 0, 0, 1, 0, 1,
    'Partially masks emails, phone numbers, IP addresses, and account numbers (e.g., j***@domain.za, +27 *** 4567) while preserving structural context for walkthroughs and demonstrations.'
  );
  insertProfile.run(
    'red-pii-only',
    'PII Only',
    'INTERNAL_REVIEW',
    'PII_ONLY',
    1, 1, 0, 0, 0, 0, 1, 0, 1,
    'Targets strictly personal identifying information (victim names, statements, personal phone numbers, and email addresses) while keeping all technical indicators, domains, and IPs visible.'
  );

  // 3. Export Templates
  const insertTemplate = db.prepare(`
    INSERT OR IGNORE INTO export_templates (id, name, recipient_category, description, sections_json)
    VALUES (?, ?, ?, ?, ?)
  `);
  insertTemplate.run(
    'tpl-saps-referral',
    'SAPS / Hawks Evidence Referral Package (27-Section Standard)',
    'SAPS_HAWKS',
    'Comprehensive 27-section SA Shield evidence referral separating allegations, verified observations, technical assessments, and evidence integrity records. Not an official SAPS form.',
    JSON.stringify([
      'Cover Page & Confidentiality', 'Executive Case Summary', 'Suspected Nature of Offence',
      'Incident Description & Victim Statement', 'Chronological Timeline', 'Financial Losses',
      'Technical Findings & Digital Infrastructure', 'Communication & Financial Records',
      'Relationship Mapping Diagrams', 'Evidence Register & Chain of Custody', 'Integrity Verification & Approvals'
    ])
  );
  insertTemplate.run(
    'tpl-abuse-report',
    'Infrastructure Abuse & Takedown Report',
    'ABUSE_PROVIDER',
    'Targeted technical abuse submission for registrars, hosting providers, CDNs, or telecommunications operators with POPIA-minimised indicators.',
    JSON.stringify(['SA Shield Identification', 'Reported Infrastructure & URLs', 'Observed Malicious Activity', 'Technical Analysis & IoCs', 'Requested Mitigation'])
  );
  insertTemplate.run(
    'tpl-bank-referral',
    'Financial Institution Mule Account & Loss Referral',
    'BANK_FIU',
    'Structured financial fraud briefing detailing reported vs verified losses, beneficiary accounts, transaction traces, and supporting proofs of payment.',
    JSON.stringify(['Case Reference', 'Verified Financial Impact', 'Beneficiary Accounts & Wallets', 'Transaction Flow Diagram', 'Supporting Evidence'])
  );

  // 4. Verified Public Abuse Reporting Channels (Reference Directory — No Mock Providers)
  const insertProvider = db.prepare(`
    INSERT OR IGNORE INTO provider_directory (id, name, category, abuse_email, abuse_url, required_info, supported_formats, escalation_channel, source_url, last_verified_at, verification_status)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  insertProvider.run(
    'prov-cf',
    'Cloudflare, Inc.',
    'CDN',
    'Webform required (do not rely on unverified email)',
    'https://abuse.cloudflare.com/phishing',
    'Exact phishing URL(s), observed timestamps (UTC), description of deceptive activity, target brand.',
    'Webform + plain-text logs / screenshots',
    'Trust & Safety Portal Escalation',
    'https://abuse.cloudflare.com/',
    '2026-11-01',
    'VERIFIED_PUBLIC'
  );
  insertProvider.run(
    'prov-zacr',
    'ZA Central Registry (ZACR / .za Registry)',
    'REGISTRAR',
    'Confirm registrar of record via WHOIS / ZACR portal',
    'https://www.registry.net.za/',
    'Domain name, phishing URLs, DNS evidence, screenshot of brand impersonation, investigator contact.',
    'PDF, PNG, TXT',
    'ZADNA / Accredited Registrar Abuse Contact',
    'https://www.registry.net.za/',
    '2026-11-01',
    'VERIFIED_PUBLIC'
  );
  insertProvider.run(
    'prov-telco-za',
    'South African Mobile Carrier Abuse Desk (WASPA Channel)',
    'TELECOM',
    'Confirm via official WASPA / Operator portal before sending',
    'https://waspa.org.za/',
    'Originating MSISDN, exact SMS timestamp (SAST), full message body, recipient network, no unrelated victim PII.',
    'PDF, CSV',
    'ICASA / WASPA Code Compliance',
    'https://waspa.org.za/',
    '2026-11-01',
    'VERIFIED_PUBLIC'
  );
  insertProvider.run(
    'prov-bank-za',
    'South African Retail Bank Fraud Desk (SABRIC Channel)',
    'BANK',
    'Use verified bank fraud reporting channel / SABRIC liaison',
    'https://www.sabric.co.za/',
    'Beneficiary account number, branch code, EFT reference, verified ZAR amount, SAPS CAS number if available.',
    'PDF, CSV',
    'Bank Forensic Fraud Unit / FIC',
    'https://www.sabric.co.za/',
    '2026-11-01',
    'VERIFIED_PUBLIC'
  );

  // 5. Reusable Provider Report Templates
  const insertProvTpl = db.prepare(`
    INSERT OR IGNORE INTO provider_report_templates (id, provider_id, provider_category, name, subject_template, body_template, disclaimer)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  insertProvTpl.run(
    'ptpl-registrar',
    'prov-zacr',
    'REGISTRAR',
    'Domain Registrar Phishing & Impersonation Suspension Request',
    '[SA Shield Abuse Report {{REQUEST_REF}}] Request for Investigation & Suspension — {{INDICATOR}}',
    `Dear Abuse & Compliance Team,\n\nSA Shield Investigator submits this abuse notification regarding domain {{INDICATOR}}, observed conducting deceptive credential-harvesting impersonating {{IMPERSONATED_ORG}}.\n\nInvestigation Reference: {{CASE_REF}}\nObserved Timestamp: {{OBSERVED_AT}}\nMalicious URLs:\n{{URLS}}\n\nObserved Activity:\n{{ACTIVITY}}\n\nTechnical Summary:\n{{TECHNICAL}}\n\nRequested Mitigation:\nWe respectfully request that your team review this evidence under your Acceptable Use Policy and consider suspension (clientHold) or other appropriate mitigation.\n\nNotice: This template is maintained by SA Shield and is not officially endorsed by the recipient. Final determination rests solely with the provider.`,
    'Not officially endorsed by recipient registrar. Recipient determines appropriate mitigation.'
  );
  insertProvTpl.run(
    'ptpl-hosting',
    null,
    'HOSTING',
    'Hosting Provider / ASN Malicious Infrastructure Report',
    '[SA Shield Hosting Abuse {{REQUEST_REF}}] Phishing Infrastructure Observed on {{INDICATOR}}',
    `Dear Network Abuse Team,\n\nSA Shield has documented active phishing infrastructure hosted on {{INDICATOR}} targeting South African consumers.\n\nInvestigation Reference: {{CASE_REF}}\nObserved Timestamp: {{OBSERVED_AT}}\nAssociated URLs:\n{{URLS}}\n\nTechnical Findings:\n{{TECHNICAL}}\n\nRequested Action:\nPlease investigate the hosted content and take appropriate mitigation action in accordance with your Terms of Service.`,
    'POPIA data minimisation applied: no unrelated victim personal information included.'
  );
  insertProvTpl.run(
    'ptpl-cdn',
    'prov-cf',
    'CDN',
    'CDN / Reverse-Proxy Abuse Notification',
    '[SA Shield CDN Abuse {{REQUEST_REF}}] Deceptive Phishing Proxy — {{INDICATOR}}',
    `Dear Trust & Safety Team,\n\nThe following domain/URLs routed through your network have been observed impersonating {{IMPERSONATED_ORG}}:\n{{URLS}}\n\nObserved: {{OBSERVED_AT}}\nTechnical Evidence: {{TECHNICAL}}\n\nWe request review for phishing warning interstitial placement or termination of proxy services where warranted.`,
    'Template is an independent SA Shield format and is not endorsed by Cloudflare or any CDN.'
  );
  insertProvTpl.run(
    'ptpl-telecom',
    'prov-telco-za',
    'TELECOM',
    'Telecommunications / SMS Smishing Abuse Complaint',
    '[SA Shield SMS Abuse {{REQUEST_REF}}] Fraudulent Smishing Activity from {{INDICATOR}}',
    `Dear Fraud & Abuse Operations,\n\nSA Shield has received verified victim evidence of fraudulent SMS/WhatsApp lure messages originating from {{INDICATOR}} impersonating {{IMPERSONATED_ORG}}.\n\nObserved: {{OBSERVED_AT}}\nSummary: {{ACTIVITY}}\n\nWe request investigation of the originating route/MSISDN in accordance with applicable telecommunications regulations.`,
    'Unrelated victim PII excluded.'
  );
}

import crypto from 'crypto';
import { Document, HeadingLevel, Packer, Paragraph, TextRun } from 'docx';
import fs from 'fs';
import { jsPDF } from 'jspdf';
import JSZip from 'jszip';
import path from 'path';
import { db, EXPORT_STORAGE_DIR } from './db';
import { applyServerRedaction, buildExportContextFromDb, ExportContext, generateSanitizedGraphSvg } from './exports';
import { safeJsonParse } from './security';

export interface ReportTemplateDef {
  code: string;
  name: string;
  audience: string;
  defaultRedactionProfileId: string;
  description: string;
  sections: string[];
}

export const REPORT_STUDIO_TEMPLATES: ReportTemplateDef[] = [
  {
    code: 'FULL_CYBERCRIME',
    name: 'Full Cybercrime Investigation Report',
    audience: 'Senior Reviewers & Authorised Stakeholders',
    defaultRedactionProfileId: 'red-saps',
    description: 'Complete evidentiary dossier covering incident overview, technical intelligence, timeline, findings, IOCs, relationship map, evidence register, and appendices.',
    sections: ['Executive Summary', 'Incident Overview & Impact', 'Technical & Infrastructure Analysis', 'Communication & Financial Intelligence', 'Relationship Map', 'Structured Findings', 'Indicators of Compromise', 'Chronological Timeline', 'Evidence Register & Chain of Custody', 'Approvals & Appendices'],
  },
  {
    code: 'PHISHING_INVESTIGATION',
    name: 'Phishing Investigation Report',
    audience: 'Technical Security, Brand Owners & Law Enforcement',
    defaultRedactionProfileId: 'red-provider',
    description: 'Focused credential-harvesting and domain impersonation report detailing email headers, recorded SPF/DKIM/DMARC assertions, phishing URLs, RDAP/DNS/TLS enrichment, and takedown actions.',
    sections: ['Executive Summary', 'Phishing Email & Header Analysis', 'Domain & Hosting Infrastructure', 'Relationship Map', 'Structured Findings', 'Indicators of Compromise', 'Takedown Actions', 'Evidence Register'],
  },
  {
    code: 'SMISHING_INVESTIGATION',
    name: 'Smishing Investigation Report',
    audience: 'Telecom Operators, WASPA & Law Enforcement',
    defaultRedactionProfileId: 'red-provider',
    description: 'SMS lure investigation report highlighting originating MSISDNs, sender IDs, lure wording, extracted landing URLs, and carrier mitigation steps.',
    sections: ['Executive Summary', 'SMS Lure & Messaging Analysis', 'Landing Infrastructure & URLs', 'Relationship Map', 'Structured Findings', 'Indicators of Compromise', 'Evidence Register'],
  },
  {
    code: 'WHATSAPP_SCAM',
    name: 'WhatsApp Scam Investigation Report',
    audience: 'Messaging Platforms, Telecoms & Law Enforcement',
    defaultRedactionProfileId: 'red-saps',
    description: 'Messaging impersonation and advance-fee fraud dossier documenting WhatsApp accounts, screenshot evidence, payment instructions, and social engineering tactics.',
    sections: ['Executive Summary', 'WhatsApp & Messaging Analysis', 'Financial & Payment Instructions', 'Relationship Map', 'Structured Findings', 'Chronological Timeline', 'Evidence Register'],
  },
  {
    code: 'FINANCIAL_FRAUD',
    name: 'Financial Fraud Investigation Report',
    audience: 'Banks, SABRIC & FIC Liaison',
    defaultRedactionProfileId: 'red-bank',
    description: 'Financial loss and beneficiary mule account report separating reported vs verified ZAR losses, payment trails, and supporting proofs of payment.',
    sections: ['Executive Summary', 'Financial Impact Assessment (ZAR)', 'Beneficiary Accounts & Transactions', 'Relationship Map', 'Structured Findings', 'Chronological Timeline', 'Evidence Register'],
  },
  {
    code: 'CRYPTO_SCAM',
    name: 'Cryptocurrency Scam Investigation Report',
    audience: 'Crypto Exchanges, FSCA & Law Enforcement',
    defaultRedactionProfileId: 'red-bank',
    description: 'Blockchain wallet trace and exchange referral dossier detailing wallet addresses, public explorer lookups, lure websites, and verified victim losses.',
    sections: ['Executive Summary', 'Cryptocurrency Wallets & On-Chain Intelligence', 'Associated Scam Infrastructure', 'Relationship Map', 'Structured Findings', 'Indicators of Compromise', 'Evidence Register'],
  },
  {
    code: 'SAPS_REFERRAL',
    name: 'SAPS Evidence Referral Report',
    audience: 'South African Police Service (SAPS) / Hawks DPCI',
    defaultRedactionProfileId: 'red-saps',
    description: 'SA Shield-prepared evidentiary referral for SAPS consideration, clearly distinguishing verified observations, allegations, technical assessments, and unknown gaps. Not an official SAPS form.',
    sections: ['Document Control & Legal Notice', 'SAPS CAS & Officer Reference', 'Executive Case Summary', 'Incident & Reporting Person Account', 'Financial Impact (ZAR)', 'Technical Findings (Categorised)', 'Relationship Map', 'Indicators of Compromise', 'Chronological Timeline', 'Evidence Register & SHA-256 Custody', 'Investigator & Reviewer Approvals'],
  },
  {
    code: 'INFRASTRUCTURE_TAKEDOWN',
    name: 'Infrastructure Takedown Report',
    audience: 'Registrars, Hosting Providers, CDNs & Abuse Desks',
    defaultRedactionProfileId: 'red-provider',
    description: 'POPIA-minimised technical abuse briefing stripped of victim PII, focused strictly on deceptive domains, URLs, IPs, ASN ownership, and requested mitigation.',
    sections: ['Abuse Summary & Scope', 'Reported Malicious Infrastructure', 'Technical Observations & Enrichment', 'Indicators of Compromise', 'Supporting Non-PII Evidence', 'Requested Mitigation & Notice'],
  },
  {
    code: 'VICTIM_SUMMARY',
    name: 'Victim Summary Report',
    audience: 'Affected Victim / Reporting Person',
    defaultRedactionProfileId: 'red-public',
    description: 'Plain-language summary for the reporting person outlining documented incident facts, protective actions taken, and practical next steps without exposing third-party PII.',
    sections: ['Case Reference & Status', 'Plain-Language Incident Summary', 'Recorded Financial Impact', 'Actions Taken by SA Shield', 'Recommended Protective Steps'],
  },
  {
    code: 'PUBLIC_ADVISORY',
    name: 'Public Threat Advisory (TLP:CLEAR)',
    audience: 'South African Public & Industry Partners',
    defaultRedactionProfileId: 'red-public',
    description: 'Maximum POPIA-redacted threat advisory sharing confirmed impersonation tactics and public indicators to warn South African consumers.',
    sections: ['Advisory Overview (TLP:CLEAR)', 'Observed Scam Modus Operandi', 'Public Indicators of Compromise', 'Consumer Protection Guidance'],
  },
  {
    code: 'INVESTIGATION_CLOSURE',
    name: 'Investigation Closure Report',
    audience: 'Governance, Quality Review & Archiving',
    defaultRedactionProfileId: 'red-saps',
    description: 'Formal case closure record summarising investigative milestones, confirmed mitigations, SAPS referral status, financial recovery, limitations, and retention schedule.',
    sections: ['Case Closure Summary', 'Outcome & Confirmed Mitigations', 'Financial Losses & Recovery Summary', 'Structured Findings Summary', 'External Referrals & Takedowns', 'Retention & Governance Sign-Off'],
  },
];

export const TAKEDOWN_RECIPIENT_CATEGORIES: {
  code: string;
  label: string;
  defaultRequestType: string;
  defaultMitigation: string;
  subjectPrefix: string;
  guidance: string;
}[] = [
  {
    code: 'REGISTRAR',
    label: 'Domain Registrar',
    defaultRequestType: 'FRAUDULENT_DOMAIN_SUSPENSION',
    defaultMitigation: 'Investigate domain registration for deceptive brand impersonation / phishing and consider placing domain on clientHold suspension under your Acceptable Use Policy.',
    subjectPrefix: 'Domain Suspension Request',
    guidance: 'Include exact domain, RDAP registrar confirmation, phishing URLs, and brand impersonation screenshots (POPIA-minimised).',
  },
  {
    code: 'HOSTING',
    label: 'Hosting Provider / ASN',
    defaultRequestType: 'MALICIOUS_HOSTING_INVESTIGATION',
    defaultMitigation: 'Investigate hosted content on the specified IP/server for active credential harvesting or fraud and disable malicious hosting if confirmed.',
    subjectPrefix: 'Malicious Hosting Abuse Report',
    guidance: 'Include destination IPv4/IPv6, ASN, timestamps (UTC), full phishing URLs, and observed deceptive behaviour.',
  },
  {
    code: 'CDN',
    label: 'Cloudflare / CDN Provider',
    defaultRequestType: 'CDN_ABUSE_COMPLAINT',
    defaultMitigation: 'Review proxied URLs for deceptive phishing activity, apply interstitial warning, or terminate reverse-proxy routing as appropriate.',
    subjectPrefix: 'CDN Phishing Proxy Report',
    guidance: 'Use provider abuse webform where required; include exact URLs, UTC timestamps, and impersonated brand.',
  },
  {
    code: 'TELECOM',
    label: 'Telecommunications Provider (SMS / Voice)',
    defaultRequestType: 'SMS_ABUSE_COMPLAINT',
    defaultMitigation: 'Investigate originating MSISDN / SMS route for fraudulent smishing activity and suspend abusive messaging route per ICASA / WASPA standards.',
    subjectPrefix: 'SMS Smishing Abuse Report',
    guidance: 'Include originating number/sender ID, SAST/UTC timestamp, exact SMS lure text, and embedded URL (exclude unrelated victim PII).',
  },
  {
    code: 'BANK',
    label: 'Bank / Financial Institution (SABRIC)',
    defaultRequestType: 'BANK_FRAUD_REFERRAL',
    defaultMitigation: 'Flag suspected beneficiary account for internal forensic fraud review, preservation of funds where legally permissible, and liaison with SAPS/FIC.',
    subjectPrefix: 'Suspected Fraudulent Beneficiary Account Referral',
    guidance: 'Include beneficiary account identifier, verified ZAR transfer amount, EFT reference, and SAPS CAS number if available.',
  },
  {
    code: 'CRYPTO_EXCHANGE',
    label: 'Cryptocurrency Exchange',
    defaultRequestType: 'CRYPTO_EXCHANGE_FRAUD_REFERRAL',
    defaultMitigation: 'Review flagged deposit wallet address for fraud compliance screening and preserve KYC/transaction records pending lawful law enforcement request.',
    subjectPrefix: 'Suspected Fraud Wallet Compliance Referral',
    guidance: 'Include exact wallet address, blockchain network, transaction hash/timestamp, and SAPS CAS number if available.',
  },
  {
    code: 'SOCIAL_MEDIA',
    label: 'Social Media Platform',
    defaultRequestType: 'SOCIAL_MEDIA_IMPERSONATION_REPORT',
    defaultMitigation: 'Review reported profile/page for deceptive impersonation or advance-fee scam promotion and remove content violating platform Terms of Service.',
    subjectPrefix: 'Fraudulent Impersonation Account Report',
    guidance: 'Include exact profile URL/handle, screenshots of impersonation, and lure links.',
  },
  {
    code: 'MESSAGING',
    label: 'Messaging Platform (WhatsApp / Telegram)',
    defaultRequestType: 'WHATSAPP_SCAM_REPORT',
    defaultMitigation: 'Investigate reported messaging account/channel for coordinated impersonation or financial scam solicitation under platform safety policies.',
    subjectPrefix: 'Scam Messaging Account Report',
    guidance: 'Include normalised phone number or @handle, UTC timestamps, and redacted screenshot evidence.',
  },
  {
    code: 'BRAND_OWNER',
    label: 'Impersonated Brand Owner / Security Team',
    defaultRequestType: 'BRAND_IMPERSONATION_COMPLAINT',
    defaultMitigation: 'Alert brand security / fraud operations of active lookalike domain or customer-targeting scam campaign for customer warning and joint takedown support.',
    subjectPrefix: 'Active Brand Impersonation Threat Advisory',
    guidance: 'Share confirmed lookalike domains, phishing screenshots, and lure templates stripped of victim personal details.',
  },
];

function escapeHtml(str: string): string {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const SA_SHIELD_SVG_CREST = `<svg xmlns="http://www.w3.org/2000/svg" width="44" height="44" viewBox="0 0 64 64" fill="none">
  <path d="M32 4L56 14V31C56 46.5 45.8 56.8 32 60C18.2 56.8 8 46.5 8 31V14L32 4Z" fill="#0B192C" stroke="#0891B2" stroke-width="2.5"/>
  <path d="M32 11L49 18.5V31C49 42.6 41.4 50.3 32 53C22.6 50.3 15 42.6 15 31V18.5L32 11Z" stroke="#38BDF8" stroke-width="1.5" stroke-opacity="0.7"/>
  <path d="M23 32L29.5 38.5L42 25" stroke="#38BDF8" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/>
</svg>`;

export function generateReportStudioHtml(params: {
  ctx: ExportContext;
  template: ReportTemplateDef;
  reportRef: string;
  versionNumber: number;
  title: string;
  includeEvidenceImages?: boolean;
  includeRelationshipMap?: boolean;
  blurPersonalInfo?: boolean;
}): string {
  const blurPii = Boolean(params.blurPersonalInfo || params.ctx.redaction.blur_personal_info);
  const clean = applyServerRedaction(params.ctx, blurPii);
  const inv = clean.investigation;
  const emailAnalyses = (db.prepare('SELECT * FROM email_analyses WHERE investigation_id = ? ORDER BY created_at DESC').all(inv.id) as any[]).map((e) => ({
    ...e,
    auth_results: safeJsonParse<any>(e.auth_results_json, {}),
    sending_ips: safeJsonParse<string[]>(e.sending_ips_json, []),
    extracted_urls: safeJsonParse<string[]>(e.extracted_urls_json, []),
    impersonation_indicators: safeJsonParse<string[]>(e.impersonation_indicators_json, []),
  }));
  const msgAnalyses = (db.prepare('SELECT * FROM messaging_analyses WHERE investigation_id = ? ORDER BY created_at DESC').all(inv.id) as any[]).map((m) => ({
    ...m,
    phone_numbers: safeJsonParse<string[]>(m.phone_numbers_json, []),
    extracted_urls: safeJsonParse<string[]>(m.extracted_urls_json, []),
    requested_actions: safeJsonParse<string[]>(m.requested_actions_json, []),
  }));
  const enrichments = (db.prepare('SELECT * FROM enrichment_records WHERE investigation_id = ? ORDER BY retrieved_at DESC LIMIT 12').all(inv.id) as any[]).map((r) => ({
    ...r,
    extracted: safeJsonParse<any[]>(r.extracted_json, []),
  }));

  const svgMap = params.includeRelationshipMap !== false ? generateSanitizedGraphSvg(clean) : '';

  // Safely embed small approved image evidence (PNG/JPEG) as base64 thumbnails
  const embeddedImages: { ref: string; title: string; sha256: string; dataUri: string }[] = [];
  if (params.includeEvidenceImages !== false) {
    for (const ev of clean.evidence) {
      if (
        (ev.mime_type === 'image/png' || ev.mime_type === 'image/jpeg' || ev.mime_type === 'image/webp') &&
        ev.storage_path &&
        fs.existsSync(ev.storage_path) &&
        ev.file_size <= 2 * 1024 * 1024
      ) {
        const b64 = fs.readFileSync(ev.storage_path).toString('base64');
        embeddedImages.push({
          ref: ev.evidence_ref,
          title: ev.title,
          sha256: ev.sha256_hash,
          dataUri: `data:${ev.mime_type};base64,${b64}`,
        });
      }
    }
  }

  const tocItems = params.template.sections.map((sec, idx) => `<li><a href="#sec-${idx + 1}">${idx + 1}. ${escapeHtml(sec)}</a></li>`).join('\n');

  const findingsRows = clean.findings
    .map(
      (f) => `<tr>
        <td class="mono">${escapeHtml(f.finding_ref)}</td>
        <td><strong>${escapeHtml(f.classification)}</strong></td>
        <td><strong>${escapeHtml(f.title)}</strong><div class="sub">${escapeHtml(f.description)}</div></td>
        <td class="mono">${escapeHtml(f.confidence_level)}</td>
      </tr>`
    )
    .join('');

  const iocRows = clean.entities
    .filter((e) => e.entity_type !== 'investigation')
    .map((e) => {
      const piiCat =
        e.entity_type === 'victim'
          ? 'personal'
          : e.entity_type === 'email_address' || e.entity_type === 'telephone_number' || e.entity_type === 'whatsapp_account' || e.entity_type === 'telegram_account' || e.entity_type === 'social_media_account'
          ? 'contact'
          : e.entity_type === 'bank_account' || e.entity_type === 'financial_transaction'
          ? 'financial'
          : e.entity_type === 'ip_address'
          ? 'ip'
          : e.entity_type === 'domain_name' || e.entity_type === 'subdomain' || e.entity_type === 'url'
          ? 'domain'
          : '';
      const isPii = Boolean(piiCat === 'personal' || piiCat === 'contact' || piiCat === 'financial' || e._redacted_pii || e.is_sensitive);
      const valClass = isPii ? `mono sa-pii-field${blurPii ? ' sa-pii-blurred' : ''}` : 'mono';
      return `<tr>
        <td class="mono">${escapeHtml(e.entity_type)}</td>
        <td class="${piiCat === 'personal' ? `sa-pii-field${blurPii ? ' sa-pii-blurred' : ''}` : ''}" data-pii-cat="${piiCat}">${escapeHtml(e.label)}</td>
        <td class="${valClass}" data-pii-cat="${piiCat}">${escapeHtml(e.value)}</td>
        <td class="mono">${escapeHtml(e.verification_status)}</td>
        <td class="mono">${escapeHtml(e.confidence_level)}</td>
      </tr>`;
    })
    .join('');

  const timelineRows = clean.timeline
    .map(
      (t) => `<tr>
        <td class="mono">${escapeHtml(String(t.event_timestamp).slice(0, 19).replace('T', ' '))}</td>
        <td class="mono">${escapeHtml(t.lane)}</td>
        <td><strong>${escapeHtml(t.title)}</strong><div class="sub">${escapeHtml(t.description)}</div></td>
        <td class="mono">${escapeHtml(t.verification_status)}</td>
      </tr>`
    )
    .join('');

  const evidenceRows = clean.evidence
    .map(
      (ev) => `<tr>
        <td class="mono">${escapeHtml(ev.evidence_ref)}</td>
        <td>${escapeHtml(ev.title)}<div class="sub">${escapeHtml(ev.file_name)} · ${ev.is_redacted_derivative ? 'REDACTED DERIVATIVE' : 'ORIGINAL'}</div></td>
        <td class="mono" style="word-break:break-all;font-size:10px;">${escapeHtml(ev.sha256_hash)}</td>
        <td class="mono">${escapeHtml(String(ev.collected_at).slice(0, 16).replace('T', ' '))}</td>
      </tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<title>${escapeHtml(params.title)} — ${escapeHtml(inv.case_ref)}</title>
<style>
  @page { size: A4; margin: 18mm 16mm 20mm 16mm; }
  * { box-sizing: border-box; }
  body { font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #FFFFFF; color: #0F172A; margin: 0; padding: 0; font-size: 12px; line-height: 1.55; }
  .page { max-width: 920px; margin: 0 auto; padding: 32px 36px; background: #FFFFFF; }
  .cover { border-bottom: 3px solid #0B192C; padding-bottom: 24px; margin-bottom: 24px; }
  .cover-top { display: flex; align-items: center; justify-content: space-between; gap: 16px; }
  .brand { display: flex; align-items: center; gap: 14px; }
  .brand-title { font-size: 20px; font-weight: 700; color: #0B192C; letter-spacing: -0.02em; }
  .brand-sub { font-size: 11px; color: #0891B2; font-family: monospace; text-transform: uppercase; letter-spacing: 0.08em; }
  .class-box { border: 1.5px solid #0B192C; padding: 6px 12px; font-family: monospace; font-size: 11px; font-weight: 700; color: #0B192C; }
  h1 { font-size: 22px; color: #0B192C; margin: 20px 0 6px; }
  h2 { font-size: 14px; color: #0B192C; border-bottom: 1px solid #CBD5E1; padding-bottom: 5px; margin: 26px 0 12px; text-transform: uppercase; letter-spacing: 0.04em; }
  .meta-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px 20px; margin-top: 16px; padding: 14px; background: #F8FAFC; border: 1px solid #E2E8F0; font-size: 11.5px; }
  .notice { background: #FFFBEB; border: 1px solid #F59E0B; border-left: 4px solid #B45309; padding: 11px 14px; font-size: 11px; color: #78350F; margin: 16px 0; }
  .toc { background: #F8FAFC; border: 1px solid #E2E8F0; padding: 14px 18px; margin: 18px 0; }
  .toc ol { margin: 8px 0 0; padding-left: 18px; columns: 2; font-size: 11.5px; }
  .toc a { color: #0B192C; text-decoration: none; }
  table { width: 100%; border-collapse: collapse; margin: 10px 0 16px; font-size: 11px; }
  th, td { text-align: left; padding: 7px 9px; border: 1px solid #E2E8F0; vertical-align: top; }
  th { background: #F1F5F9; font-weight: 600; color: #0B192C; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-variant-numeric: tabular-nums; }
  .sub { color: #475569; font-size: 10.5px; margin-top: 2px; }
  .kpi-row { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin: 12px 0; }
  .kpi { border: 1px solid #E2E8F0; padding: 10px 12px; background: #FFFFFF; }
  .kpi-lbl { font-size: 10px; text-transform: uppercase; color: #64748B; }
  .kpi-val { font-size: 15px; font-weight: 700; color: #0B192C; margin-top: 3px; }
  .ev-img-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 14px; margin-top: 12px; }
  .ev-img-card { border: 1px solid #CBD5E1; padding: 10px; background: #FFFFFF; break-inside: avoid; }
  .ev-img-card img { max-width: 100%; max-height: 240px; display: block; margin: 8px auto; border: 1px solid #E2E8F0; }
  .map-wrap { border: 1px solid #CBD5E1; padding: 8px; background: #FFFFFF; overflow: hidden; }
  .map-wrap svg { width: 100%; height: auto; }
  footer { margin-top: 36px; padding-top: 12px; border-top: 1px solid #CBD5E1; display: flex; justify-content: space-between; font-size: 10px; color: #64748B; font-family: monospace; }
  .sa-pii-blurred { filter: blur(7px); -webkit-filter: blur(7px); user-select: none; background: rgba(226, 232, 240, 0.72); border-radius: 3px; padding: 0 3px; transition: filter 150ms ease; }
  .pii-banner { background: #0B192C; color: #E0F2FE; padding: 8px 14px; font-size: 11px; font-family: monospace; margin-bottom: 14px; display: flex; justify-content: space-between; align-items: center; }
  @media print { .page { padding: 0; max-width: none; } .sa-pii-blurred { filter: blur(7px) !important; -webkit-filter: blur(7px) !important; color: transparent !important; text-shadow: 0 0 9px rgba(15, 23, 42, 0.65) !important; } }
</style>
</head>
<body>
<div class="page">
  ${blurPii ? `<div class="pii-banner"><span>RECORDING PRIVACY SHIELD ACTIVE · PERSONAL INFORMATION OBSCURED</span><span>Profile: ${escapeHtml(clean.redaction.name)}</span></div>` : ''}
  <div class="cover">
    <div class="cover-top">
      <div class="brand">
        ${SA_SHIELD_SVG_CREST}
        <div>
          <div class="brand-title">SA SHIELD INVESTIGATOR</div>
          <div class="brand-sub">Digital Fraud &amp; Cybercrime Intelligence Unit</div>
        </div>
      </div>
      <div class="class-box">${escapeHtml(inv.confidentiality)} · v${params.versionNumber}.0</div>
    </div>
    <h1>${escapeHtml(params.title)}</h1>
    <div class="sub">Template: ${escapeHtml(params.template.name)} · Audience: ${escapeHtml(params.template.audience)}</div>

    <div class="meta-grid">
      <div><strong>Case Reference:</strong> <span class="mono">${escapeHtml(inv.case_ref)}</span></div>
      <div><strong>Report Reference:</strong> <span class="mono">${escapeHtml(params.reportRef)}</span></div>
      <div><strong>Investigation Name:</strong> ${escapeHtml(inv.title)}</div>
      <div><strong>Classification / Severity:</strong> ${escapeHtml(inv.classification || 'PHISHING')} · ${escapeHtml(inv.severity || 'HIGH')}</div>
      <div><strong>SAPS CAS Number:</strong> <span class="mono sa-pii-field${blurPii ? ' sa-pii-blurred' : ''}" data-pii-cat="personal">${escapeHtml(inv.saps_cas_number || 'Not recorded')}</span></div>
      <div><strong>Investigating Officer:</strong> <span class="sa-pii-field${blurPii ? ' sa-pii-blurred' : ''}" data-pii-cat="personal">${escapeHtml(inv.investigating_officer || 'Not recorded')}</span></div>
      <div><strong>Redaction Profile:</strong> ${escapeHtml(clean.redaction.name)}</div>
      <div><strong>Generated (UTC):</strong> <span class="mono">${escapeHtml(clean.generatedAt)}</span></div>
      <div><strong>Prepared By:</strong> <span class="sa-pii-field${blurPii ? ' sa-pii-blurred' : ''}" data-pii-cat="personal">${escapeHtml(clean.investigatorName)}</span></div>
      <div><strong>Four-Eyes Reviewer Approval:</strong> ${escapeHtml(clean.reviewerName || 'PENDING INDEPENDENT APPROVAL')}</div>
    </div>
  </div>

  <div class="notice">
    <strong>EVIDENTIARY &amp; LEGAL NOTICE:</strong> This report was prepared by SA Shield Investigator using persisted case records and POPIA redaction profile "${escapeHtml(clean.redaction.name)}". It is <strong>NOT</strong> an official South African Police Service (SAPS) form, does not constitute a sworn affidavit, and does not guarantee legal admissibility. Technical indicators, shared infrastructure, or financial accounts do not independently prove common ownership or criminal liability.
  </div>

  <div class="toc">
    <strong>Table of Contents</strong>
    <ol>${tocItems}</ol>
  </div>

  <h2 id="sec-1">1. Executive Summary &amp; Case Overview</h2>
  <p>${escapeHtml(inv.summary || 'No executive summary recorded.')}</p>
  <p><strong>Suspected Offence (Working Classification):</strong> ${escapeHtml(inv.suspected_offence || 'Pending formal determination')}</p>
  <p><strong>Incident Description:</strong> ${escapeHtml(inv.incident_description || 'Not recorded.')}</p>
  <p><strong>Victim / Reporting Account:</strong> <span class="sa-pii-field${blurPii ? ' sa-pii-blurred' : ''}" data-pii-cat="personal">${escapeHtml(inv.victim_statement || 'Not recorded.')}</span></p>

  <div class="kpi-row">
    <div class="kpi"><div class="kpi-lbl">Reported Loss (ZAR)</div><div class="kpi-val mono sa-pii-field${clean.redaction.mask_financial_amounts ? ' sa-pii-blurred' : ''}" data-pii-cat="financial">${inv._financial_redacted ? '[REDACTED ZAR]' : `R ${Number(inv.reported_loss_zar || 0).toLocaleString('en-ZA', { minimumFractionDigits: 2 })}`}</div></div>
    <div class="kpi"><div class="kpi-lbl">Verified Loss (ZAR)</div><div class="kpi-val mono sa-pii-field${clean.redaction.mask_financial_amounts ? ' sa-pii-blurred' : ''}" data-pii-cat="financial">${inv._financial_redacted ? '[REDACTED ZAR]' : `R ${Number(inv.verified_loss_zar || 0).toLocaleString('en-ZA', { minimumFractionDigits: 2 })}`}</div></div>
    <div class="kpi"><div class="kpi-lbl">Confirmed Recovered (ZAR)</div><div class="kpi-val mono sa-pii-field${clean.redaction.mask_financial_amounts ? ' sa-pii-blurred' : ''}" data-pii-cat="financial">${inv._financial_redacted ? '[REDACTED ZAR]' : `R ${Number(inv.recovered_funds_zar || 0).toLocaleString('en-ZA', { minimumFractionDigits: 2 })}`}</div></div>
  </div>

  <h2 id="sec-2">2. Structured Investigation Findings (${clean.findings.length})</h2>
  ${
    clean.findings.length > 0
      ? `<table><thead><tr><th style="width:14%">Ref</th><th style="width:22%">Category</th><th>Finding &amp; Analytical Detail</th><th style="width:12%">Confidence</th></tr></thead><tbody>${findingsRows}</tbody></table>`
      : '<p class="sub">No formal investigation findings recorded yet.</p>'
  }

  <h2 id="sec-3">3. Indicators of Compromise &amp; Entities (${clean.entities.filter((e) => e.entity_type !== 'investigation').length})</h2>
  ${
    iocRows
      ? `<table><thead><tr><th style="width:16%">Type</th><th style="width:24%">Label</th><th>Value (Sanitised)</th><th style="width:14%">Status</th><th style="width:12%">Confidence</th></tr></thead><tbody>${iocRows}</tbody></table>`
      : '<p class="sub">No indicators recorded.</p>'
  }

  ${
    emailAnalyses.length > 0 || msgAnalyses.length > 0 || enrichments.length > 0
      ? `<h2 id="sec-4">4. Technical, Email &amp; Messaging Intelligence Summary</h2>
      ${
        emailAnalyses.length > 0
          ? `<p><strong>Email Analyses (${emailAnalyses.length}):</strong> ${emailAnalyses
              .map(
                (em) =>
                  `Subject "${escapeHtml(em.subject || 'N/A')}" — Recorded headers: SPF=${escapeHtml(em.auth_results?.spf?.recorded_value || 'N/A')}, DKIM=${escapeHtml(em.auth_results?.dkim?.recorded_value || 'N/A')}, DMARC=${escapeHtml(em.auth_results?.dmarc?.recorded_value || 'N/A')} (header assertions only; not independently verified); ${em.extracted_urls.length} URL(s); ${em.sending_ips.length} sending IP(s).`
              )
              .join(' | ')}</p>`
          : ''
      }
      ${
        msgAnalyses.length > 0
          ? `<p><strong>SMS / Messaging Analyses (${msgAnalyses.length}):</strong> ${msgAnalyses
              .map(
                (m) =>
                  `${escapeHtml(m.channel)} impersonating "${escapeHtml(m.claimed_org || 'Unspecified')}" (${m.extracted_urls.length} URL(s), actions: ${escapeHtml(m.requested_actions.join(', ') || 'None')}).`
              )
              .join(' | ')}</p>`
          : ''
      }
      ${
        enrichments.length > 0
          ? `<p><strong>Passive Intelligence Enrichment Runs (${enrichments.length}):</strong> ${enrichments
              .map((r) => `${escapeHtml(r.provider.toUpperCase())} on ${escapeHtml(r.query)} (${escapeHtml(r.status)}, ${r.extracted.length} extracted)`)
              .join(' · ')}</p>`
          : ''
      }`
      : ''
  }

  ${
    svgMap
      ? `<h2 id="sec-5">5. Visual Investigation Relationship Map</h2>
      <div class="map-wrap">${svgMap}</div>`
      : ''
  }

  <h2 id="sec-6">6. Chronological Investigation Timeline (${clean.timeline.length})</h2>
  ${
    clean.timeline.length > 0
      ? `<table><thead><tr><th style="width:18%">Timestamp (UTC)</th><th style="width:15%">Lane</th><th>Event</th><th style="width:14%">Verification</th></tr></thead><tbody>${timelineRows}</tbody></table>`
      : '<p class="sub">No timeline events recorded.</p>'
  }

  <h2 id="sec-7">7. Evidence Register &amp; SHA-256 Chain of Custody (${clean.evidence.length})</h2>
  ${
    clean.evidence.length > 0
      ? `<table><thead><tr><th style="width:16%">Evidence Ref</th><th style="width:28%">Artifact</th><th>SHA-256 Cryptographic Digest</th><th style="width:16%">Collected</th></tr></thead><tbody>${evidenceRows}</tbody></table>`
      : '<p class="sub">No evidence items approved for this disclosure profile.</p>'
  }

  ${
    embeddedImages.length > 0
      ? `<h2 id="sec-8">8. Embedded Evidence Exhibits (${embeddedImages.length})</h2>
      <div class="ev-img-grid">
        ${embeddedImages
          .map(
            (img) => `<div class="ev-img-card">
              <div class="mono"><strong>${escapeHtml(img.ref)}</strong> — ${escapeHtml(img.title)}</div>
              <img src="${img.dataUri}" alt="${escapeHtml(img.title)}"/>
              <div class="mono sub" style="word-break:break-all;">SHA-256: ${escapeHtml(img.sha256)}</div>
            </div>`
          )
          .join('')}
      </div>`
      : ''
  }

  <h2 id="sec-9">9. Actions Taken, Limitations &amp; Approvals</h2>
  <p><strong>Actions Taken:</strong> ${escapeHtml(inv.actions_taken || 'None recorded.')}</p>
  <p><strong>Outstanding Questions:</strong> ${escapeHtml(inv.outstanding_questions || 'None recorded.')}</p>
  <p><strong>Limitations:</strong> ${escapeHtml(inv.limitations || 'Standard investigative limitations apply.')}</p>
  <table>
    <thead><tr><th>Role</th><th>Name</th><th>Status / Timestamp</th></tr></thead>
    <tbody>
      <tr><td>Preparing Investigator</td><td>${escapeHtml(clean.investigatorName)}</td><td class="mono">${escapeHtml(clean.generatedAt)}</td></tr>
      <tr><td>Independent Reviewer (Four-Eyes)</td><td>${escapeHtml(clean.reviewerName || 'Pending Reviewer Sign-Off')}</td><td class="mono">${clean.reviewerName ? 'APPROVED' : 'DRAFT / UNAPPROVED'}</td></tr>
    </tbody>
  </table>

  <footer>
    <span>SA SHIELD INVESTIGATOR · ${escapeHtml(inv.case_ref)} · ${escapeHtml(params.reportRef)}</span>
    <span>Classification: ${escapeHtml(inv.confidentiality)} · Version ${params.versionNumber}.0</span>
  </footer>
</div>
</body>
</html>`;
}

export function generateReportStudioPdf(params: {
  ctx: ExportContext;
  template: ReportTemplateDef;
  reportRef: string;
  versionNumber: number;
  title: string;
  blurPersonalInfo?: boolean;
}): Buffer {
  const blurPii = Boolean(params.blurPersonalInfo || params.ctx.redaction.blur_personal_info);
  const clean = applyServerRedaction(params.ctx, blurPii);
  const inv = clean.investigation;
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 16;
  const maxWidth = pageWidth - margin * 2;
  let y = 18;

  const ensureSpace = (needed = 16) => {
    if (y > pageHeight - needed - 12) {
      doc.addPage();
      y = 20;
    }
  };

  // Cover Header Banner (White printable page with Midnight Navy institutional header bar)
  doc.setFillColor(11, 25, 44);
  doc.rect(0, 0, pageWidth, 38, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(16);
  doc.text('SA SHIELD INVESTIGATOR', margin, 16);
  doc.setFontSize(10);
  doc.setTextColor(56, 189, 248);
  doc.text(
    `${params.template.name.toUpperCase()}${blurPii ? '  [PII OBSCURED]' : ''}`,
    margin,
    23
  );
  doc.setTextColor(226, 232, 240);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  doc.text(
    `Case: ${inv.case_ref}  |  Report Ref: ${params.reportRef}  |  v${params.versionNumber}.0  |  ${inv.confidentiality}`,
    margin,
    31
  );

  y = 48;
  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(14);
  const titleLines = doc.splitTextToSize(params.title, maxWidth);
  doc.text(titleLines, margin, y);
  y += titleLines.length * 6 + 4;

  // Document control box
  doc.setDrawColor(203, 213, 225);
  doc.setFillColor(248, 250, 252);
  doc.rect(margin, y, maxWidth, 26, 'FD');
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  doc.setTextColor(30, 41, 59);
  doc.text(`Investigation: ${inv.title} (${inv.classification || 'PHISHING'} / ${inv.severity || 'HIGH'})`, margin + 3, y + 6);
  doc.text(
    `SAPS CAS: ${blurPii && inv.saps_cas_number ? '[PII OBSCURED]' : inv.saps_cas_number || 'Not recorded'}  |  Investigating Officer: ${blurPii ? '[PII OBSCURED]' : inv.investigating_officer || 'Not recorded'}`,
    margin + 3,
    y + 12
  );
  doc.text(
    `Redaction Profile: ${clean.redaction.name}${blurPii ? ' (Blur PII Active)' : ''}  |  Generated: ${clean.generatedAt}`,
    margin + 3,
    y + 18
  );
  doc.text(
    `Prepared By: ${blurPii ? '[PII OBSCURED]' : clean.investigatorName}  |  Reviewer Approval: ${clean.reviewerName || 'PENDING INDEPENDENT APPROVAL'}`,
    margin + 3,
    y + 23.5
  );
  y += 32;

  // Evidentiary notice
  doc.setFillColor(255, 251, 235);
  doc.setDrawColor(245, 158, 11);
  doc.rect(margin, y, maxWidth, 18, 'FD');
  doc.setFontSize(7.8);
  doc.setTextColor(120, 53, 15);
  const noticeLines = doc.splitTextToSize(
    `LEGAL & EVIDENTIARY NOTICE: Prepared by SA Shield Investigator using profile "${clean.redaction.name}"${blurPii ? ' with Personal Information obscured for privacy/recording compliance' : ''}. Not an official SAPS form and not a sworn affidavit.`,
    maxWidth - 6
  );
  doc.text(noticeLines, margin + 3, y + 5.5);
  y += 23;

  // Table of Contents
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10);
  doc.setTextColor(11, 25, 44);
  doc.text('TABLE OF CONTENTS', margin, y);
  y += 5;
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  doc.setTextColor(51, 65, 85);
  params.template.sections.forEach((sec, idx) => {
    ensureSpace(8);
    doc.text(`${idx + 1}. ${sec}`, margin + 2, y);
    y += 4.5;
  });
  y += 4;

  const writeSection = (heading: string, paragraphs: string[]) => {
    ensureSpace(18);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10.5);
    doc.setTextColor(11, 25, 44);
    doc.text(heading, margin, y);
    doc.setDrawColor(203, 213, 225);
    doc.line(margin, y + 1.5, pageWidth - margin, y + 1.5);
    y += 6.5;

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8.8);
    doc.setTextColor(30, 41, 59);
    for (const p of paragraphs) {
      const wrapped = doc.splitTextToSize(p || 'Not recorded.', maxWidth);
      for (const line of wrapped) {
        ensureSpace(8);
        // Visually highlight redacted/obscured PII blocks with subtle frosted slate tint bars
        if (blurPii && /\[(?:REDACTED|PII OBSCURED)[^\]]*\]|\*{3,}/.test(line)) {
          doc.setFillColor(226, 232, 240);
          doc.rect(margin - 1, y - 3.3, maxWidth + 2, 4.4, 'F');
        }
        doc.text(line, margin, y);
        y += 4.4;
      }
      y += 1.5;
    }
    y += 2.5;
  };

  writeSection('1. Executive Summary & Incident Overview', [
    inv.summary || 'No summary recorded.',
    `Suspected Offence: ${inv.suspected_offence || 'Pending formal legal classification.'}`,
    `Incident Description: ${inv.incident_description || 'Not recorded.'}`,
    `Victim Statement: ${inv.victim_statement || 'Not recorded.'}`,
    inv._financial_redacted
      ? 'Financial Impact: [REDACTED PER PROFILE]'
      : `Financial Impact: Reported Loss R ${Number(inv.reported_loss_zar || 0).toLocaleString('en-ZA')} | Verified Loss R ${Number(inv.verified_loss_zar || 0).toLocaleString('en-ZA')} | Recovered R ${Number(inv.recovered_funds_zar || 0).toLocaleString('en-ZA')}`,
  ]);

  writeSection(
    `2. Structured Findings (${clean.findings.length})`,
    clean.findings.length > 0
      ? clean.findings.map((f) => `[${f.finding_ref} · ${f.classification} · ${f.confidence_level}] ${f.title}: ${f.description}`)
      : ['No formal findings recorded.']
  );

  writeSection(
    `3. Indicators of Compromise (${clean.entities.filter((e) => e.entity_type !== 'investigation').length})`,
    clean.entities.filter((e) => e.entity_type !== 'investigation').length > 0
      ? clean.entities
          .filter((e) => e.entity_type !== 'investigation')
          .map((e) => `[${e.entity_type}] ${e.label}: ${e.value} (${e.verification_status}, Confidence: ${e.confidence_level})`)
      : ['No indicators recorded.']
  );

  writeSection(
    `4. Chronological Timeline (${clean.timeline.length})`,
    clean.timeline.length > 0
      ? clean.timeline.map((t) => `[${String(t.event_timestamp).slice(0, 19)}] (${t.lane}/${t.verification_status}) ${t.title}: ${t.description}`)
      : ['No timeline events recorded.']
  );

  writeSection(
    `5. Evidence Register & SHA-256 Chain of Custody (${clean.evidence.length})`,
    clean.evidence.length > 0
      ? clean.evidence.map((ev) => `${ev.evidence_ref} | ${ev.title} (${ev.file_name}) | ${ev.is_redacted_derivative ? 'REDACTED DERIVATIVE' : 'ORIGINAL'} | SHA-256: ${ev.sha256_hash}`)
      : ['No evidence items approved for this disclosure profile.']
  );

  writeSection('6. Actions Taken, Limitations & Sign-Off', [
    `Actions Taken: ${inv.actions_taken || 'None recorded.'}`,
    `Outstanding Questions: ${inv.outstanding_questions || 'None recorded.'}`,
    `Limitations: ${inv.limitations || 'Standard investigative limitations apply.'}`,
    `Prepared By: ${clean.investigatorName} | Independent Four-Eyes Approval: ${clean.reviewerName || 'PENDING APPROVAL'}`,
  ]);

  // Add page numbers on every page
  const totalPages = doc.getNumberOfPages();
  for (let i = 1; i <= totalPages; i++) {
    doc.setPage(i);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.5);
    doc.setTextColor(100, 116, 139);
    doc.text(`SA Shield Investigator · ${inv.case_ref} · ${params.reportRef} · ${inv.confidentiality}`, margin, pageHeight - 8);
    doc.text(`Page ${i} of ${totalPages}`, pageWidth - margin - 20, pageHeight - 8);
  }

  return Buffer.from(doc.output('arraybuffer'));
}

export async function generateReportStudioDocx(params: {
  ctx: ExportContext;
  template: ReportTemplateDef;
  reportRef: string;
  versionNumber: number;
  title: string;
}): Promise<Buffer> {
  const clean = applyServerRedaction(params.ctx);
  const inv = clean.investigation;
  const doc = new Document({
    sections: [
      {
        children: [
          new Paragraph({ text: `SA SHIELD INVESTIGATOR — ${params.template.name.toUpperCase()}`, heading: HeadingLevel.TITLE }),
          new Paragraph({
            children: [
              new TextRun({
                text: `Title: ${params.title} | Case: ${inv.case_ref} | Report Ref: ${params.reportRef} | v${params.versionNumber}.0 | ${inv.confidentiality}`,
                bold: true,
              }),
            ],
          }),
          new Paragraph({
            text: `NOTICE: Prepared by SA Shield Investigator using redaction profile "${clean.redaction.name}". Not an official SAPS form, not a sworn affidavit, and does not guarantee admissibility.`,
          }),
          new Paragraph({ text: '1. Executive Summary', heading: HeadingLevel.HEADING_1 }),
          new Paragraph({ text: inv.summary || 'No executive summary recorded.' }),
          new Paragraph({ text: `Reported Loss: R ${Number(inv.reported_loss_zar || 0).toLocaleString('en-ZA')} | Verified Loss: R ${Number(inv.verified_loss_zar || 0).toLocaleString('en-ZA')} | Recovered: R ${Number(inv.recovered_funds_zar || 0).toLocaleString('en-ZA')}` }),
          new Paragraph({ text: '2. Structured Findings', heading: HeadingLevel.HEADING_1 }),
          ...(clean.findings.length > 0
            ? clean.findings.map((f) => new Paragraph({ text: `[${f.finding_ref} | ${f.classification} | ${f.confidence_level}] ${f.title}: ${f.description}` }))
            : [new Paragraph({ text: 'No formal findings recorded.' })]),
          new Paragraph({ text: '3. Indicators of Compromise', heading: HeadingLevel.HEADING_1 }),
          ...clean.entities
            .filter((e) => e.entity_type !== 'investigation')
            .map((e) => new Paragraph({ text: `[${e.entity_type}] ${e.label}: ${e.value} (${e.verification_status} / ${e.confidence_level})` })),
          new Paragraph({ text: '4. Evidence Register (SHA-256 Sealed)', heading: HeadingLevel.HEADING_1 }),
          ...clean.evidence.map((ev) => new Paragraph({ text: `${ev.evidence_ref} | ${ev.title} (${ev.file_name}) | SHA-256: ${ev.sha256_hash}` })),
          new Paragraph({ text: '5. Governance & Approval', heading: HeadingLevel.HEADING_1 }),
          new Paragraph({ text: `Prepared By: ${clean.investigatorName} | Independent Reviewer Approval: ${clean.reviewerName || 'PENDING APPROVAL'}` }),
        ],
      },
    ],
  });
  return Buffer.from(await Packer.toBuffer(doc));
}

export function buildTakedownPlainTextEmail(td: any, inv: any, evidence: any[]): string {
  const evLines =
    evidence.length > 0
      ? evidence.map((ev) => `  - ${ev.evidence_ref}: ${ev.title} (${ev.file_name}, SHA-256: ${ev.sha256_hash})`).join('\n')
      : '  - Supporting technical evidence available upon authorised provider request.';
  return `Subject: [SA Shield Abuse Report ${td.request_ref}] ${td.request_type.replace(/_/g, ' ')} — ${td.reported_indicator}

To: ${td.provider_name}
Classification: ${td.classification}
SA Shield Case Reference: ${inv.case_ref}
Takedown Request Reference: ${td.request_ref}
Observed Timestamp (UTC): ${td.observed_at}
Impersonated Organisation: ${td.impersonated_org || 'Not specified'}

1. REPORTED INDICATOR & MALICIOUS URL(S)
Primary Indicator: ${td.reported_indicator}
Associated URLs:
${td.malicious_urls || td.reported_indicator}

2. OBSERVED DECEPTIVE / MALICIOUS ACTIVITY
${td.activity_description}

3. TECHNICAL ANALYSIS
${td.technical_analysis || 'Verified technical observations preserved in SA Shield Investigator.'}

4. REQUESTED MITIGATION
${td.requested_mitigation}

5. APPROVED NON-PII SUPPORTING EVIDENCE (POPIA MINIMISED)
${evLines}

NOTICE:
This abuse report was prepared by SA Shield Investigator using POPIA data minimisation (all unrelated victim personal details excluded). This document is not officially endorsed by the recipient provider, and all mitigation determinations rest solely with your abuse/compliance team under your Acceptable Use Policy.
`;
}

export async function generateTakedownArtifact(takedownId: string, format: 'txt' | 'html' | 'pdf' | 'docx' | 'zip') {
  const td = db.prepare('SELECT * FROM takedown_requests WHERE id = ?').get(takedownId) as any;
  if (!td) throw new Error('Takedown request not found.');
  const inv = db.prepare('SELECT * FROM investigations WHERE id = ?').get(td.investigation_id) as any;
  const approvedIds = safeJsonParse<string[]>(td.approved_evidence_ids, []);
  const allEv = db.prepare('SELECT * FROM evidence_items WHERE investigation_id = ?').all(inv.id) as any[];
  const approvedEv =
    approvedIds.length > 0
      ? allEv.filter((ev) => approvedIds.includes(ev.id) && !ev.is_sensitive)
      : allEv.filter((ev) => Boolean(ev.approved_for_takedown) && !ev.is_sensitive);

  const plainText = buildTakedownPlainTextEmail(td, inv, approvedEv);

  if (format === 'txt') {
    return {
      buffer: Buffer.from(plainText, 'utf-8'),
      contentType: 'text/plain; charset=utf-8',
      fileName: `${td.request_ref}_abuse_email.txt`,
    };
  }

  const html = `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"/><title>${escapeHtml(td.request_ref)} — Takedown Request</title>
<style>body{font-family:Inter,system-ui,sans-serif;max-width:820px;margin:28px auto;padding:0 24px;color:#0F172A;font-size:13px;line-height:1.6;}header{border-bottom:3px solid #0B192C;padding-bottom:14px;margin-bottom:18px;display:flex;justify-content:space-between;align-items:center;}pre{background:#F8FAFC;border:1px solid #E2E8F0;padding:16px;white-space:pre-wrap;font-family:ui-monospace,monospace;font-size:12px;}</style>
</head><body>
<header><div style="display:flex;align-items:center;gap:12px;">${SA_SHIELD_SVG_CREST}<div><strong style="font-size:16px;color:#0B192C;">SA SHIELD INVESTIGATOR — ABUSE &amp; TAKEDOWN REQUEST</strong><div style="font-family:monospace;font-size:11px;color:#0891B2;">${escapeHtml(td.request_ref)} · ${escapeHtml(inv.case_ref)}</div></div></div><div style="font-family:monospace;font-size:11px;border:1px solid #0B192C;padding:4px 8px;">${escapeHtml(td.status)}</div></header>
<pre>${escapeHtml(plainText)}</pre>
</body></html>`;

  if (format === 'html') {
    return {
      buffer: Buffer.from(html, 'utf-8'),
      contentType: 'text/html; charset=utf-8',
      fileName: `${td.request_ref}_takedown.html`,
    };
  }

  if (format === 'pdf') {
    const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
    doc.setFillColor(11, 25, 44);
    doc.rect(0, 0, 210, 28, 'F');
    doc.setTextColor(255, 255, 255);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(13);
    doc.text(`SA SHIELD ABUSE & TAKEDOWN REQUEST — ${td.request_ref}`, 14, 13);
    doc.setFontSize(8.5);
    doc.setFont('helvetica', 'normal');
    doc.text(`Case: ${inv.case_ref} | Provider: ${td.provider_name} | Status: ${td.status}`, 14, 21);
    doc.setTextColor(15, 23, 42);
    doc.setFontSize(9.2);
    const lines = doc.splitTextToSize(plainText, 182);
    let y = 38;
    for (const line of lines) {
      if (y > 282) {
        doc.addPage();
        y = 18;
      }
      doc.text(line, 14, y);
      y += 4.6;
    }
    return {
      buffer: Buffer.from(doc.output('arraybuffer')),
      contentType: 'application/pdf',
      fileName: `${td.request_ref}_takedown.pdf`,
    };
  }

  if (format === 'docx') {
    const doc = new Document({
      sections: [
        {
          children: [
            new Paragraph({ text: `SA SHIELD ABUSE & TAKEDOWN REQUEST (${td.request_ref})`, heading: HeadingLevel.TITLE }),
            ...plainText.split('\n').map((line) => new Paragraph({ text: line })),
          ],
        },
      ],
    });
    return {
      buffer: Buffer.from(await Packer.toBuffer(doc)),
      contentType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      fileName: `${td.request_ref}_takedown.docx`,
    };
  }

  // Supporting Evidence ZIP
  const zip = new JSZip();
  const hashes: string[] = [];
  const add = (p: string, data: Buffer | string) => {
    const b = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf-8');
    const h = crypto.createHash('sha256').update(b).digest('hex');
    zip.file(p, b);
    hashes.push(`${h}  ${p}`);
  };
  add(`${td.request_ref}_abuse_email.txt`, plainText);
  add(`${td.request_ref}_takedown.html`, html);
  const pdfObj = await generateTakedownArtifact(takedownId, 'pdf');
  add(`${td.request_ref}_takedown.pdf`, pdfObj.buffer);
  for (const ev of approvedEv) {
    if (ev.storage_path && fs.existsSync(ev.storage_path)) {
      add(`evidence/${ev.evidence_ref}_${ev.file_name}`, fs.readFileSync(ev.storage_path));
    }
  }
  zip.file('SHA256SUMS.txt', hashes.join('\n') + '\n');
  const buf = await zip.generateAsync({ type: 'nodebuffer' });
  return {
    buffer: buf,
    contentType: 'application/zip',
    fileName: `${td.request_ref}_evidence_bundle.zip`,
  };
}

export async function createAndPersistReportSnapshot(params: {
  investigationId: string;
  templateCode: string;
  title?: string;
  redactionProfileId?: string;
  includeEvidenceImages?: boolean;
  includeRelationshipMap?: boolean;
  blurPersonalInfo?: boolean;
  selectedEvidenceIds?: string[];
  selectedFindingIds?: string[];
  investigatorId: string;
  investigatorName: string;
}) {
  const template = REPORT_STUDIO_TEMPLATES.find((t) => t.code === params.templateCode) || REPORT_STUDIO_TEMPLATES[0];
  const inv = db.prepare('SELECT * FROM investigations WHERE id = ?').get(params.investigationId) as any;
  if (!inv) throw new Error('Investigation not found.');

  const versionNum =
    (db.prepare('SELECT COUNT(*) as c FROM report_snapshots WHERE investigation_id = ?').get(inv.id) as { c: number }).c + 1;
  const reportRef = `RPT-${inv.case_ref.slice(-6)}-V${versionNum}`;
  const redactionProfileId = params.redactionProfileId || template.defaultRedactionProfileId;
  const title = params.title?.trim() || `${template.name} — ${inv.title}`;

  const ctx = buildExportContextFromDb({
    investigationId: inv.id,
    exportRef: reportRef,
    recipientName: template.audience,
    recipientCategory: redactionProfileId === 'red-saps' ? 'SAPS_HAWKS' : redactionProfileId === 'red-provider' ? 'ABUSE_PROVIDER' : 'INTERNAL_REVIEW',
    disclosurePurpose: template.name,
    redactionProfileId,
    investigatorName: params.investigatorName,
    reviewerName: null,
    selectedEvidenceIds: params.selectedEvidenceIds,
    selectedFindingIds: params.selectedFindingIds,
  });

  const blurPersonalInfo = Boolean(params.blurPersonalInfo || ctx.redaction.blur_personal_info);

  const html = generateReportStudioHtml({
    ctx,
    template,
    reportRef,
    versionNumber: versionNum,
    title,
    includeEvidenceImages: params.includeEvidenceImages,
    includeRelationshipMap: params.includeRelationshipMap,
    blurPersonalInfo,
  });
  const pdfBuf = generateReportStudioPdf({
    ctx,
    template,
    reportRef,
    versionNumber: versionNum,
    title,
    blurPersonalInfo,
  });
  const docxBuf = await generateReportStudioDocx({ ctx, template, reportRef, versionNumber: versionNum, title });

  const pdfPath = path.join(EXPORT_STORAGE_DIR, `${reportRef}.pdf`);
  const docxPath = path.join(EXPORT_STORAGE_DIR, `${reportRef}.docx`);
  fs.writeFileSync(pdfPath, pdfBuf);
  fs.writeFileSync(docxPath, docxBuf);

  const sha256 = crypto.createHash('sha256').update(pdfBuf).digest('hex');
  const id = `rsnap-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();

  db.prepare(
    `INSERT INTO report_snapshots (
      id, report_ref, investigation_id, template_code, template_name, title, confidentiality,
      version_number, status, redaction_profile_id, config_json, html_content, pdf_path, docx_path,
      sha256_hash, created_by, approved_by, approved_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'DRAFT', ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)`
  ).run(
    id,
    reportRef,
    inv.id,
    template.code,
    template.name,
    title,
    inv.confidentiality,
    versionNum,
    redactionProfileId,
    JSON.stringify({
      includeEvidenceImages: params.includeEvidenceImages !== false,
      includeRelationshipMap: params.includeRelationshipMap !== false,
      blurPersonalInfo,
      selectedEvidenceIds: params.selectedEvidenceIds || [],
      selectedFindingIds: params.selectedFindingIds || [],
    }),
    html,
    pdfPath,
    docxPath,
    sha256,
    params.investigatorId,
    now
  );

  return {
    id,
    report_ref: reportRef,
    template_code: template.code,
    template_name: template.name,
    title,
    version_number: versionNum,
    status: 'DRAFT',
    sha256_hash: sha256,
    created_at: now,
  };
}

/**
 * Dynamically renders a recording-safe PII-obscured HTML or PDF view of an existing
 * report snapshot using an active Redaction Profile and/or Blur Personal Info flag
 * without mutating the immutable sealed snapshot on disk.
 */
export function renderDynamicReportSnapshotArtifact(params: {
  snapshot: any;
  format: 'html' | 'pdf';
  blurPersonalInfo: boolean;
  redactionProfileId?: string;
}): Buffer | string {
  const snap = params.snapshot;
  const template = REPORT_STUDIO_TEMPLATES.find((t) => t.code === snap.template_code) || REPORT_STUDIO_TEMPLATES[0];
  const cfg = safeJsonParse<any>(snap.config_json, {});
  const creator = db.prepare('SELECT full_name FROM users WHERE id = ?').get(snap.created_by) as { full_name: string } | undefined;
  const reviewer = snap.approved_by
    ? (db.prepare('SELECT full_name FROM users WHERE id = ?').get(snap.approved_by) as { full_name: string } | undefined)
    : undefined;
  const profileId = params.redactionProfileId || snap.redaction_profile_id || template.defaultRedactionProfileId;

  const ctx = buildExportContextFromDb({
    investigationId: snap.investigation_id,
    exportRef: snap.report_ref,
    recipientName: template.audience,
    recipientCategory: profileId === 'red-saps' ? 'SAPS_HAWKS' : profileId === 'red-provider' ? 'ABUSE_PROVIDER' : 'INTERNAL_REVIEW',
    disclosurePurpose: template.name,
    redactionProfileId: profileId,
    investigatorName: creator?.full_name || snap.created_by,
    reviewerName: reviewer?.full_name || null,
    selectedEvidenceIds: Array.isArray(cfg.selectedEvidenceIds) && cfg.selectedEvidenceIds.length > 0 ? cfg.selectedEvidenceIds : undefined,
    selectedFindingIds: Array.isArray(cfg.selectedFindingIds) && cfg.selectedFindingIds.length > 0 ? cfg.selectedFindingIds : undefined,
  });

  if (params.format === 'pdf') {
    return generateReportStudioPdf({
      ctx,
      template,
      reportRef: snap.report_ref,
      versionNumber: snap.version_number,
      title: snap.title,
      blurPersonalInfo: params.blurPersonalInfo,
    });
  }

  return generateReportStudioHtml({
    ctx,
    template,
    reportRef: snap.report_ref,
    versionNumber: snap.version_number,
    title: snap.title,
    includeEvidenceImages: cfg.includeEvidenceImages !== false,
    includeRelationshipMap: cfg.includeRelationshipMap !== false,
    blurPersonalInfo: params.blurPersonalInfo,
  });
}

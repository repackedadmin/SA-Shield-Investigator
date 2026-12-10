import crypto from 'crypto';
import { Document, HeadingLevel, Packer, Paragraph, TextRun } from 'docx';
import fs from 'fs';
import { jsPDF } from 'jspdf';
import JSZip from 'jszip';
import path from 'path';
import { ENTITY_TYPE_CATALOG, RELATIONSHIP_TYPE_LABELS } from '../src/types/investigation';
import { db, EXPORT_STORAGE_DIR } from './db';
import { maskSensitiveValue, safeJsonParse } from './security';

export interface RedactionSettings {
  id: string;
  name: string;
  recipient_category: string;
  redaction_mode: 'FULL_REDACTION' | 'PARTIAL_MASKING' | 'PII_ONLY';
  mask_victim_identity: boolean;
  mask_victim_contact: boolean;
  mask_bank_accounts: boolean;
  mask_ip_addresses: boolean;
  mask_domains: boolean;
  mask_financial_amounts: boolean;
  strip_unrelated_victims: boolean;
  strip_internal_notes: boolean;
  blur_personal_info: boolean;
}

export interface ExportContext {
  exportRef: string;
  recipientName: string;
  recipientCategory: string;
  disclosurePurpose: string;
  templateName?: string;
  generatedAt: string;
  investigatorName: string;
  reviewerName: string | null;
  redaction: RedactionSettings;
  investigation: any;
  entities: any[];
  relationships: any[];
  findings: any[];
  evidence: any[];
  timeline: any[];
  takedowns: any[];
  relatedCases: any[];
  auditLogs: any[];
  selectedEntityIds?: string[];
  selectedEvidenceIds?: string[];
  selectedFindingIds?: string[];
  includeGraph?: boolean;
  includeTimeline?: boolean;
}

function escapeXml(str: string): string {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function csvEscape(val: unknown): string {
  const s = String(val ?? '');
  if (s.includes(',') || s.includes('"') || s.includes('\n')) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function partialMaskToken(value: string, kind: 'email' | 'phone' | 'ip' | 'bank' | 'domain' | 'zar' | 'id'): string {
  const v = value.trim();
  if (kind === 'email') {
    const [u, d] = v.split('@');
    if (!d) return '***@***';
    const dParts = d.split('.');
    const tld = dParts.length > 1 ? '.' + dParts[dParts.length - 1] : '';
    return `${u.slice(0, 1)}***@${d[0] || '*'}***${tld}`;
  }
  if (kind === 'phone') {
    if (v.length <= 5) return '******';
    return `${v.slice(0, 3)} *** ${v.slice(-3)}`;
  }
  if (kind === 'ip') {
    const oct = v.split('.');
    if (oct.length === 4) return `${oct[0]}.${oct[1]}.***.***`;
    return 'IP-MASKED';
  }
  if (kind === 'bank') {
    return v.length > 4 ? `****${v.slice(-4)}` : '****';
  }
  if (kind === 'domain') {
    const parts = v.split('.');
    if (parts.length >= 2) return `${parts[0].slice(0, 2)}***.${parts.slice(1).join('.')}`;
    return 'domain-***';
  }
  if (kind === 'zar') {
    return 'R ***,***';
  }
  return '******';
}

export function scrubNarrativeByProfile(text: string, r: RedactionSettings, forcePiiObscure = false): string {
  if (!text) return text;
  let out = String(text);
  const partial = r.redaction_mode === 'PARTIAL_MASKING';
  const maskContact = r.mask_victim_contact || forcePiiObscure;
  const maskIp = r.mask_ip_addresses || (forcePiiObscure && r.redaction_mode === 'FULL_REDACTION');
  const maskFin = r.mask_financial_amounts;
  const maskDom = r.mask_domains;

  if (maskContact) {
    // Email addresses
    out = out.replace(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g, (m) =>
      partial ? partialMaskToken(m, 'email') : '[REDACTED EMAIL]'
    );
    // Phone numbers (+27... or 0XX XXX XXXX)
    out = out.replace(/(?:\+\d{1,3}[\s.-]?(?:\(?\d{1,4}\)?[\s.-]?){2,4}\d{2,4}|\b0[1-9]\d[\s.-]?\d{3}[\s.-]?\d{4}\b)/g, (m) =>
      partial ? partialMaskToken(m, 'phone') : '[REDACTED PHONE]'
    );
    // 13-digit SA ID numbers
    out = out.replace(/\b\d{13}\b/g, (m) => (partial ? `${m.slice(0, 2)}*********${m.slice(-2)}` : '[REDACTED ID]'));
  }
  if (maskIp) {
    out = out.replace(/\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g, (m) =>
      partial ? partialMaskToken(m, 'ip') : '[REDACTED IP]'
    );
  }
  if (maskFin) {
    out = out.replace(/R\s?\d[\d,\s]*(?:\.\d{2})?/g, (m) => (partial ? partialMaskToken(m, 'zar') : '[REDACTED ZAR]'));
  }
  if (maskDom) {
    out = out.replace(/https?:\/\/[^\s<>")']+/gi, (m) => (partial ? 'https://[masked-url]' : '[REDACTED URL]'));
  }
  return out;
}

/**
 * Strips or masks sensitive fields from underlying export data according to the active
 * Redaction Profile (never merely visually hidden).
 */
export function applyServerRedaction(ctx: ExportContext, forcePiiObscure = false): ExportContext {
  const r = ctx.redaction;
  const partial = r.redaction_mode === 'PARTIAL_MASKING';
  const obscurePii = forcePiiObscure || Boolean(r.blur_personal_info);
  const inv = { ...ctx.investigation };

  if (r.mask_victim_identity || obscurePii) {
    inv.victim_name = partial && inv.victim_name ? `${String(inv.victim_name).slice(0, 1)}*** [MASKED]` : '[REDACTED PER POPIA DISCLOSURE PROFILE]';
    inv.victim_statement = partial
      ? scrubNarrativeByProfile(inv.victim_statement || '', r, true)
      : '[REDACTED PER POPIA DISCLOSURE PROFILE — NOT AUTHORISED FOR THIS RECIPIENT]';
    if (inv.investigating_officer && obscurePii) {
      inv.investigating_officer = partial ? `${String(inv.investigating_officer).slice(0, 4)}***` : '[PII OBSCURED]';
    }
  }
  if (r.mask_victim_contact || obscurePii) {
    inv.victim_contact = partial && inv.victim_contact ? partialMaskToken(String(inv.victim_contact), 'phone') : '[REDACTED]';
  }
  if (r.mask_financial_amounts) {
    inv.reported_loss_zar = 0;
    inv.verified_loss_zar = 0;
    inv.recovered_funds_zar = 0;
    inv._financial_redacted = true;
  }

  inv.summary = scrubNarrativeByProfile(inv.summary || '', r, obscurePii);
  inv.incident_description = scrubNarrativeByProfile(inv.incident_description || '', r, obscurePii);

  let entities = ctx.entities.map((e) => {
    const copy = { ...e };
    const isVictim = copy.entity_type === 'victim';
    const isBank = copy.entity_type === 'bank_account' || copy.entity_type === 'financial_transaction';
    const isContact =
      copy.entity_type === 'telephone_number' ||
      copy.entity_type === 'email_address' ||
      copy.entity_type === 'whatsapp_account' ||
      copy.entity_type === 'telegram_account' ||
      copy.entity_type === 'social_media_account';
    const isIp = copy.entity_type === 'ip_address';
    const isDomain = copy.entity_type === 'domain_name' || copy.entity_type === 'subdomain' || copy.entity_type === 'url';

    if (r.strip_internal_notes) {
      copy.notes = '';
    }
    if (isVictim && (r.mask_victim_identity || obscurePii)) {
      copy.label = 'Reporting Person [REDACTED]';
      copy.value = partial ? `${String(copy.value).slice(0, 1)}***` : '[REDACTED PII]';
      copy.metadata = {};
      copy._redacted_pii = true;
    } else if (isBank && (r.mask_bank_accounts || (obscurePii && r.redaction_mode !== 'PII_ONLY'))) {
      copy.label = partial ? copy.label : 'Financial Account [REDACTED]';
      copy.value = partial ? partialMaskToken(String(copy.value), 'bank') : maskSensitiveValue(copy.value, 'bank_account');
      copy.metadata = {};
      copy._redacted_pii = true;
    } else if (isContact && (r.mask_victim_contact || obscurePii)) {
      copy.value = partial
        ? partialMaskToken(String(copy.value), copy.entity_type === 'email_address' ? 'email' : 'phone')
        : '[REDACTED CONTACT]';
      copy.metadata = {};
      copy._redacted_pii = true;
    } else if (isIp && r.mask_ip_addresses) {
      copy.value = partial ? partialMaskToken(String(copy.value), 'ip') : '[REDACTED IP]';
      copy._redacted_pii = true;
    } else if (isDomain && r.mask_domains) {
      copy.value = partial ? partialMaskToken(String(copy.value), 'domain') : '[REDACTED DOMAIN]';
      copy._redacted_pii = true;
    }
    return copy;
  });

  if (ctx.selectedEntityIds && ctx.selectedEntityIds.length > 0) {
    const allow = new Set(ctx.selectedEntityIds);
    entities = entities.filter((e) => allow.has(e.id));
  }

  const keptEntityIds = new Set(entities.map((e) => e.id));
  const relationships = ctx.relationships.filter(
    (rel) => keptEntityIds.has(rel.source_entity_id) && keptEntityIds.has(rel.target_entity_id)
  );

  let evidence = ctx.evidence;
  if (ctx.selectedEvidenceIds && ctx.selectedEvidenceIds.length > 0) {
    const allowEv = new Set(ctx.selectedEvidenceIds);
    evidence = evidence.filter((ev) => allowEv.has(ev.id));
  } else if (r.recipient_category === 'ABUSE_PROVIDER') {
    evidence = evidence.filter((ev) => Boolean(ev.approved_for_takedown) && !Boolean(ev.is_sensitive));
  } else if (r.recipient_category === 'SAPS_HAWKS') {
    evidence = evidence.filter((ev) => Boolean(ev.approved_for_le));
  }

  let findings = ctx.findings.map((f) => ({
    ...f,
    description: scrubNarrativeByProfile(f.description || '', r, obscurePii),
  }));
  if (ctx.selectedFindingIds && ctx.selectedFindingIds.length > 0) {
    const allowF = new Set(ctx.selectedFindingIds);
    findings = findings.filter((f) => allowF.has(f.id));
  }

  const timeline = ctx.timeline.map((t) => ({
    ...t,
    description: scrubNarrativeByProfile(t.description || '', r, obscurePii),
  }));

  return {
    ...ctx,
    investigation: inv,
    entities,
    relationships,
    evidence,
    findings,
    timeline,
  };
}

export function generateGraphML(ctx: ExportContext): string {
  const clean = applyServerRedaction(ctx);
  const nodesXml = clean.entities
    .map(
      (e) => `    <node id="${escapeXml(e.id)}">
      <data key="d_label">${escapeXml(e.label)}</data>
      <data key="d_type">${escapeXml(e.entity_type)}</data>
      <data key="d_value">${escapeXml(e.value)}</data>
      <data key="d_confidence">${escapeXml(e.confidence_level)}</data>
      <data key="d_status">${escapeXml(e.verification_status)}</data>
      <data key="d_branch">${escapeXml(e.tree_branch)}</data>
    </node>`
    )
    .join('\n');

  const edgesXml = clean.relationships
    .map(
      (r) => `    <edge id="${escapeXml(r.id)}" source="${escapeXml(r.source_entity_id)}" target="${escapeXml(r.target_entity_id)}">
      <data key="e_type">${escapeXml(r.relationship_type)}</data>
      <data key="e_confidence">${escapeXml(r.confidence_level)}</data>
      <data key="e_status">${escapeXml(r.verification_status)}</data>
      <data key="e_explanation">${escapeXml(r.explanation)}</data>
    </edge>`
    )
    .join('\n');

  return `<?xml version="1.0" encoding="UTF-8"?>
<graphml xmlns="http://graphml.graphdrawing.org/xmlns">
  <!-- SA Shield Investigator Export | Case: ${escapeXml(clean.investigation.case_ref)} | Export Ref: ${escapeXml(clean.exportRef)} | Generated: ${escapeXml(clean.generatedAt)} -->
  <key id="d_label" for="node" attr.name="label" attr.type="string"/>
  <key id="d_type" for="node" attr.name="entity_type" attr.type="string"/>
  <key id="d_value" for="node" attr.name="value" attr.type="string"/>
  <key id="d_confidence" for="node" attr.name="confidence" attr.type="string"/>
  <key id="d_status" for="node" attr.name="verification_status" attr.type="string"/>
  <key id="d_branch" for="node" attr.name="tree_branch" attr.type="string"/>
  <key id="e_type" for="edge" attr.name="relationship_type" attr.type="string"/>
  <key id="e_confidence" for="edge" attr.name="confidence" attr.type="string"/>
  <key id="e_status" for="edge" attr.name="verification_status" attr.type="string"/>
  <key id="e_explanation" for="edge" attr.name="explanation" attr.type="string"/>
  <graph id="${escapeXml(clean.investigation.case_ref)}" edgedefault="directed">
${nodesXml}
${edgesXml}
  </graph>
</graphml>`;
}

export function generateStix21Bundle(ctx: ExportContext) {
  const clean = applyServerRedaction(ctx);
  const objects: any[] = [];
  const idMap = new Map<string, string>();

  const stixTypeFor = (t: string): string => {
    switch (t) {
      case 'domain':
      case 'subdomain':
        return 'domain-name';
      case 'url':
        return 'url';
      case 'ip_address':
        return 'ipv4-addr';
      case 'email_address':
        return 'email-addr';
      case 'autonomous_system':
        return 'autonomous-system';
      case 'threat_actor':
        return 'threat-actor';
      case 'scam_campaign':
        return 'campaign';
      case 'organisation':
      case 'victim':
        return 'identity';
      default:
        return 'x-sa-shield-entity';
    }
  };

  for (const e of clean.entities) {
    const stixType = stixTypeFor(e.entity_type);
    const stixId = `${stixType}--${crypto.createHash('md5').update(e.id).digest('hex').replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5')}`;
    idMap.set(e.id, stixId);
    objects.push({
      type: stixType,
      spec_version: '2.1',
      id: stixId,
      created: e.created_at,
      modified: clean.generatedAt,
      name: e.label,
      value: e.value,
      x_sa_shield_entity_type: e.entity_type,
      x_sa_shield_confidence: e.confidence_level,
      x_sa_shield_verification: e.verification_status,
      x_sa_shield_case_ref: clean.investigation.case_ref,
    });
  }

  for (const r of clean.relationships) {
    const src = idMap.get(r.source_entity_id);
    const tgt = idMap.get(r.target_entity_id);
    if (!src || !tgt) continue;
    const relId = `relationship--${crypto.createHash('md5').update(r.id).digest('hex').replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5')}`;
    objects.push({
      type: 'relationship',
      spec_version: '2.1',
      id: relId,
      created: r.discovered_at,
      modified: r.last_verified_at || r.discovered_at,
      relationship_type: r.relationship_type.toLowerCase().replace(/_/g, '-'),
      source_ref: src,
      target_ref: tgt,
      description: r.explanation,
      confidence: r.confidence_level === 'HIGH' ? 85 : r.confidence_level === 'MEDIUM' ? 55 : 25,
      x_sa_shield_verification: r.verification_status,
    });
  }

  return {
    type: 'bundle',
    id: `bundle--${crypto.randomUUID()}`,
    x_sa_shield_export_ref: clean.exportRef,
    x_sa_shield_case_ref: clean.investigation.case_ref,
    x_sa_shield_generated_at: clean.generatedAt,
    x_sa_shield_notice: 'Shared technical indicators do not constitute conclusive proof of common ownership or criminal attribution.',
    objects,
  };
}

export function generateNodesCsv(ctx: ExportContext): string {
  const clean = applyServerRedaction(ctx);
  const headers = ['Entity ID', 'Case Ref', 'Entity Type', 'Label', 'Value', 'Confidence', 'Verification Status', 'Tree Branch', 'Tags', 'Created At'];
  const lines = [headers.join(',')];
  for (const e of clean.entities) {
    lines.push(
      [
        e.id,
        clean.investigation.case_ref,
        e.entity_type,
        e.label,
        e.value,
        e.confidence_level,
        e.verification_status,
        e.tree_branch,
        (e.tags || []).join('; '),
        e.created_at,
      ]
        .map(csvEscape)
        .join(',')
    );
  }
  return lines.join('\n');
}

export function generateRelationshipsCsv(ctx: ExportContext): string {
  const clean = applyServerRedaction(ctx);
  const entById = new Map(clean.entities.map((e) => [e.id, e]));
  const headers = ['Relationship ID', 'Case Ref', 'Source Label', 'Relationship Type', 'Target Label', 'Confidence', 'Verification Status', 'Discovered At', 'Last Verified', 'Explanation', 'Evidence IDs'];
  const lines = [headers.join(',')];
  for (const r of clean.relationships) {
    lines.push(
      [
        r.id,
        clean.investigation.case_ref,
        entById.get(r.source_entity_id)?.label ?? r.source_entity_id,
        r.relationship_type,
        entById.get(r.target_entity_id)?.label ?? r.target_entity_id,
        r.confidence_level,
        r.verification_status,
        r.discovered_at,
        r.last_verified_at || 'Unverified',
        r.explanation,
        (r.evidence_ids || []).join('; '),
      ]
        .map(csvEscape)
        .join(',')
    );
  }
  return lines.join('\n');
}

export function generateEvidenceRegisterCsv(ctx: ExportContext): string {
  const clean = applyServerRedaction(ctx);
  const headers = ['Evidence Ref', 'Title', 'Category', 'File Name', 'Size (Bytes)', 'SHA-256 Digest', 'Derivative/Redacted', 'Collected At', 'Custody Notes'];
  const lines = [headers.join(',')];
  for (const ev of clean.evidence) {
    lines.push(
      [
        ev.evidence_ref,
        ev.title,
        ev.category,
        ev.file_name,
        ev.file_size,
        ev.sha256_hash,
        ev.is_redacted_derivative ? 'REDACTED_DERIVATIVE' : 'ORIGINAL',
        ev.collected_at,
        ev.custody_notes,
      ]
        .map(csvEscape)
        .join(',')
    );
  }
  return lines.join('\n');
}

export function generateIocCsv(ctx: ExportContext): string {
  const clean = applyServerRedaction(ctx);
  const iocTypes = new Set(['domain', 'subdomain', 'url', 'ip_address', 'autonomous_system', 'nameserver', 'tls_certificate', 'email_address', 'telephone_number', 'whatsapp_account', 'crypto_wallet']);
  const headers = ['Indicator Type', 'Indicator Value', 'Confidence', 'Verification Status', 'Case Ref', 'Analytical Notice'];
  const lines = [headers.join(',')];
  for (const e of clean.entities.filter((x) => iocTypes.has(x.entity_type))) {
    lines.push(
      [
        e.entity_type,
        e.value,
        e.confidence_level,
        e.verification_status,
        clean.investigation.case_ref,
        'Technical indicator; shared infrastructure is not conclusive proof of common ownership',
      ]
        .map(csvEscape)
        .join(',')
    );
  }
  return lines.join('\n');
}

export function generateFinancialCsv(ctx: ExportContext): string {
  const clean = applyServerRedaction(ctx);
  const finTypes = new Set(['bank_account', 'crypto_wallet', 'financial_transaction']);
  const headers = ['Entity Ref', 'Type', 'Label', 'Identifier / Value', 'Confidence', 'Verification Status', 'Reported Case Loss (ZAR)', 'Verified Case Loss (ZAR)', 'Recovered (ZAR)'];
  const lines = [headers.join(',')];
  for (const e of clean.entities.filter((x) => finTypes.has(x.entity_type))) {
    lines.push(
      [
        e.id,
        e.entity_type,
        e.label,
        e.value,
        e.confidence_level,
        e.verification_status,
        clean.investigation.reported_loss_zar,
        clean.investigation.verified_loss_zar,
        clean.investigation.recovered_funds_zar,
      ]
        .map(csvEscape)
        .join(',')
    );
  }
  return lines.join('\n');
}

/**
 * Generates an inline SVG diagram of the sanitized graph for embedding in HTML / PDF / ZIP.
 */
export function generateSanitizedGraphSvg(ctx: ExportContext): string {
  const clean = applyServerRedaction(ctx);
  const width = 1120;
  const cols = 4;
  const rows = Math.max(2, Math.ceil(clean.entities.length / cols));
  const height = Math.max(520, rows * 115 + 140);
  const positions = new Map<string, { x: number; y: number }>();

  clean.entities.forEach((e, idx) => {
    const col = idx % cols;
    const row = Math.floor(idx / cols);
    positions.set(e.id, { x: 80 + col * 255, y: 105 + row * 108 });
  });

  const edgesSvg = clean.relationships
    .map((r) => {
      const a = positions.get(r.source_entity_id);
      const b = positions.get(r.target_entity_id);
      if (!a || !b) return '';
      const confirmed = r.verification_status === 'CONFIRMED' || r.verification_status === 'VERIFIED';
      const stroke = confirmed ? '#1D4ED8' : r.verification_status === 'SUSPECTED' ? '#D97706' : '#64748B';
      const dash = confirmed ? '' : r.verification_status === 'SUSPECTED' ? 'stroke-dasharray="6 4"' : 'stroke-dasharray="2 4"';
      const mx = (a.x + b.x) / 2 + 100;
      const my = (a.y + b.y) / 2 + 24;
      const lbl = RELATIONSHIP_TYPE_LABELS[r.relationship_type as keyof typeof RELATIONSHIP_TYPE_LABELS] || r.relationship_type;
      return `<line x1="${a.x + 105}" y1="${a.y + 28}" x2="${b.x + 105}" y2="${b.y + 28}" stroke="${stroke}" stroke-width="1.6" ${dash} />
<text x="${mx}" y="${my}" font-size="9" fill="${stroke}" font-family="sans-serif">${escapeXml(lbl)}</text>`;
    })
    .join('\n');

  const nodesSvg = clean.entities
    .map((e) => {
      const pos = positions.get(e.id)!;
      const meta = ENTITY_TYPE_CATALOG[e.entity_type as keyof typeof ENTITY_TYPE_CATALOG];
      const color = meta?.color || '#334155';
      const typeLabel = meta?.label || e.entity_type;
      return `<g transform="translate(${pos.x},${pos.y})">
  <rect width="210" height="58" rx="6" fill="#FFFFFF" stroke="${color}" stroke-width="1.5"/>
  <text x="10" y="18" font-size="9" font-weight="600" fill="${color}" font-family="sans-serif">${escapeXml(typeLabel)} · ${escapeXml(e.confidence_level)}</text>
  <text x="10" y="34" font-size="11" font-weight="600" fill="#0F172A" font-family="sans-serif">${escapeXml(String(e.label).slice(0, 28))}</text>
  <text x="10" y="49" font-size="9" fill="#475569" font-family="monospace">${escapeXml(String(e.value).slice(0, 30))}</text>
</g>`;
    })
    .join('\n');

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">
  <rect width="100%" height="100%" fill="#F8FAFC"/>
  <rect x="0" y="0" width="${width}" height="68" fill="#0F2942"/>
  <text x="24" y="28" font-size="15" font-weight="700" fill="#FFFFFF" font-family="sans-serif">SA SHIELD INVESTIGATOR — RELATIONSHIP MAP (${escapeXml(clean.investigation.case_ref)})</text>
  <text x="24" y="48" font-size="10" fill="#CBD5E1" font-family="monospace">Export Ref: ${escapeXml(clean.exportRef)} | Profile: ${escapeXml(clean.redaction.name)} | Generated: ${escapeXml(clean.generatedAt)}</text>
  ${edgesSvg}
  ${nodesSvg}
  <rect x="24" y="${height - 46}" width="${width - 48}" height="32" rx="4" fill="#FFFFFF" stroke="#CBD5E1"/>
  <text x="36" y="${height - 26}" font-size="10" fill="#334155" font-family="sans-serif">Legend: Solid Blue = Confirmed/Verified | Dashed Amber = Suspected | Dotted Gray = Unverified. Notice: Shared infrastructure is not conclusive proof of common ownership.</text>
</svg>`;
}

export function generateSanitizedInteractiveHtml(ctx: ExportContext): string {
  const clean = applyServerRedaction(ctx);
  const svg = generateSanitizedGraphSvg(clean);
  const safeNodesJson = JSON.stringify(
    clean.entities.map((e) => ({
      id: e.id,
      type: e.entity_type,
      label: e.label,
      value: e.value,
      confidence: e.confidence_level,
      status: e.verification_status,
      branch: e.tree_branch,
    }))
  );
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<title>SA Shield — ${escapeXml(clean.investigation.case_ref)} (${escapeXml(clean.exportRef)})</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; margin: 0; background: #f8fafc; color: #0f172a; }
  header { background: #0f2942; color: #fff; padding: 20px 32px; }
  main { max-width: 1180px; margin: 24px auto; padding: 0 24px 48px; }
  .panel { background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 20px; margin-bottom: 20px; }
  .disclaimer { background: #fffbeb; border: 1px solid #fde68a; padding: 12px 16px; border-radius: 6px; font-size: 13px; color: #78350f; margin-bottom: 20px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; }
  th { background: #f8fafc; font-weight: 600; color: #334155; }
  input { padding: 8px 12px; border: 1px solid #cbd5e1; border-radius: 6px; width: 320px; margin-bottom: 12px; }
  .mono { font-family: monospace; font-size: 12px; }
</style>
</head>
<body>
<header>
  <h1 style="margin:0 0 6px;font-size:20px;">SA Shield Investigator — Sanitised Case &amp; Relationship Report</h1>
  <div class="mono" style="opacity:0.85;">Case: ${escapeXml(clean.investigation.case_ref)} | Export Ref: ${escapeXml(clean.exportRef)} | Recipient: ${escapeXml(clean.recipientName)} | Profile: ${escapeXml(clean.redaction.name)} | Generated: ${escapeXml(clean.generatedAt)}</div>
</header>
<main>
  <div class="disclaimer">
    <strong>Analytical &amp; Evidentiary Notice:</strong> This report is generated by SA Shield Investigator for authorised review. It is not an official South African Police Service (SAPS) form and does not guarantee legal admissibility. Shared infrastructure, phone numbers, or financial accounts are technical correlations and do not constitute conclusive proof of common ownership or criminal liability. Sensitive data has been removed from the underlying export dataset according to POPIA redaction profile "${escapeXml(clean.redaction.name)}".
  </div>
  <div class="panel">
    <h2 style="margin-top:0;">Case Summary</h2>
    <p><strong>Title:</strong> ${escapeXml(clean.investigation.title)}</p>
    <p><strong>Suspected Nature of Offence:</strong> ${escapeXml(clean.investigation.suspected_offence)}</p>
    <p><strong>Executive Summary:</strong> ${escapeXml(clean.investigation.summary)}</p>
    <p><strong>Reported Loss:</strong> ZAR ${Number(clean.investigation.reported_loss_zar).toLocaleString()} | <strong>Verified Loss:</strong> ZAR ${Number(clean.investigation.verified_loss_zar).toLocaleString()} | <strong>Recovered:</strong> ZAR ${Number(clean.investigation.recovered_funds_zar).toLocaleString()}</p>
  </div>
  <div class="panel" style="overflow-x:auto;">
    <h2 style="margin-top:0;">Investigation Relationship Diagram</h2>
    ${svg}
  </div>
  <div class="panel">
    <h2 style="margin-top:0;">Interactive Entity Register (Sanitised)</h2>
    <input id="filter" type="text" placeholder="Filter entities by label, type, or indicator..." oninput="renderTable(this.value)"/>
    <table>
      <thead><tr><th>Type</th><th>Label</th><th>Value</th><th>Confidence</th><th>Status</th><th>Branch</th></tr></thead>
      <tbody id="tbody"></tbody>
    </table>
  </div>
</main>
<script>
const NODES = ${safeNodesJson};
function renderTable(q) {
  const term = (q || '').toLowerCase();
  const tbody = document.getElementById('tbody');
  tbody.innerHTML = NODES.filter(n => !term || JSON.stringify(n).toLowerCase().includes(term)).map(n =>
    '<tr><td>' + n.type + '</td><td>' + n.label + '</td><td class="mono">' + n.value + '</td><td>' + n.confidence + '</td><td>' + n.status + '</td><td>' + n.branch + '</td></tr>'
  ).join('');
}
renderTable('');
</script>
</body>
</html>`;
}

function addWrappedPdfSection(doc: jsPDF, yRef: { y: number }, heading: string, bodyLines: string[]) {
  const pageHeight = doc.internal.pageSize.getHeight();
  const maxWidth = doc.internal.pageSize.getWidth() - 32;
  if (yRef.y > pageHeight - 30) {
    doc.addPage();
    yRef.y = 20;
  }
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 41, 66);
  doc.text(heading, 16, yRef.y);
  yRef.y += 6;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.2);
  doc.setTextColor(30, 41, 59);

  for (const rawLine of bodyLines) {
    const wrapped = doc.splitTextToSize(rawLine || 'Not recorded / Unknown.', maxWidth);
    for (const line of wrapped) {
      if (yRef.y > pageHeight - 16) {
        doc.addPage();
        yRef.y = 20;
      }
      doc.text(line, 16, yRef.y);
      yRef.y += 4.6;
    }
    yRef.y += 1.5;
  }
  yRef.y += 3;
}

/**
 * Generates the full 27-Section SAPS / Hawks Evidence Referral PDF using jsPDF.
 */
export function generateLawEnforcementReportPdf(ctx: ExportContext, orientation: 'portrait' | 'landscape' = 'portrait'): Buffer {
  const clean = applyServerRedaction(ctx);
  const doc = new jsPDF({ orientation, unit: 'mm', format: 'a4' });
  const inv = clean.investigation;
  const yRef = { y: 20 };

  const isSaps205SubpoenaTemplate = Boolean(
    clean.templateName && /205|subpoena/i.test(clean.templateName)
  );

  // 1. SA Shield Branded Cover Page
  doc.setFillColor(15, 41, 66);
  doc.rect(0, 0, doc.internal.pageSize.getWidth(), 48, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(18);
  doc.text('SA SHIELD INVESTIGATOR', 16, 20);
  doc.setFontSize(11);
  doc.setFont('helvetica', 'normal');
  doc.text(
    isSaps205SubpoenaTemplate
      ? 'SAPS SECTION 205 CPA SUBPOENA APPLICATION — TECHNICAL SUPPORT SCHEDULE'
      : 'DIGITAL FRAUD EVIDENCE REFERRAL & TECHNICAL DOSSIER',
    16,
    29
  );
  doc.setFontSize(9);
  doc.text(`Case Reference: ${inv.case_ref}   |   Export Reference: ${clean.exportRef}   |   Classification: ${inv.confidentiality}`, 16, 40);

  yRef.y = 60;
  doc.setTextColor(120, 53, 15);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9);
  const disclaimer =
    'IMPORTANT LEGAL NOTICE: This dossier is an independent technical evidence referral prepared by SA Shield Investigator for consideration by South African law enforcement (SAPS / Hawks DPCI). It is NOT an official SAPS form, does NOT constitute a sworn affidavit, makes NO legal conclusions or attributions of criminal guilt, and does NOT guarantee evidentiary admissibility. Shared infrastructure, telephone numbers, or financial accounts are correlation indicators and not conclusive proof of common ownership.';
  const discLines = doc.splitTextToSize(disclaimer, doc.internal.pageSize.getWidth() - 32);
  doc.text(discLines, 16, yRef.y);
  yRef.y += discLines.length * 4.8 + 8;

  if (isSaps205SubpoenaTemplate) {
    const bankEntities = clean.entities.filter((e) => e.entity_type === 'bank_account' || e.entity_type === 'financial_transaction');
    const telcoEntities = clean.entities.filter((e) => e.entity_type === 'telephone_number' || e.entity_type === 'whatsapp_account' || e.entity_type === 'sms_message');
    const infraEntities = clean.entities.filter((e) => ['domain', 'ip_address', 'hosting_provider', 'registrar', 'email_address'].includes(e.entity_type));
    addWrappedPdfSection(
      doc,
      yRef,
      'SECTION 205 CRIMINAL PROCEDURE ACT 51 OF 1977 — SUBPOENA APPLICATION TECHNICAL ANNEXURE (CONFIGURABLE REFERENCE)',
      [
        `Template Applied: ${clean.templateName}`,
        `Statutory Reference (Not Legal Advice): Section 205 CPA read with Section 15 of the Electronic Communications and Transactions Act (ECTA), Section 29/38 FICA (Bank KYC & Statement Production), and Section 39 RICA (MSISDN Subscriber & CDR Production).`,
        `SAPS CAS Reference: ${inv.saps_cas_number || 'Pending CAS Allocation'} | Investigating Officer: ${inv.investigating_officer || 'To be completed by SAPS IO'}`,
        `Recorded Disclosure / Subpoena Purpose: ${clean.disclosurePurpose}`,
        `--- SCHEDULE A: FINANCIAL / BANK RESPONDENT RECORDS SOUGHT (FICA KYC, 90-DAY LEDGER, ATM/IP LOGS) (${bankEntities.length}) ---`,
        ...(bankEntities.length > 0
          ? bankEntities.map((b) => `• [${b.label}] Indicator: ${b.value} (${b.verification_status}) — Request FICA ID, beneficial owner, account opening IP, 90-day statement, onward EFT beneficiaries.`)
          : ['• No local bank account indicators selected in current scope.']),
        `--- SCHEDULE B: TELECOMMUNICATIONS / MNO RESPONDENT RECORDS SOUGHT (RICA SUBSCRIBER, IMEI, CELL-ID) (${telcoEntities.length}) ---`,
        ...(telcoEntities.length > 0
          ? telcoEntities.map((t) => `• [${t.label}] MSISDN/Handle: ${t.value} (${t.verification_status}) — Request RICA registration, ID number, SIM swap history, IMEI binding, tower Cell-ID logs.`)
          : ['• No MSISDN or telecom indicators selected in current scope.']),
        `--- SCHEDULE C: HOSTING / REGISTRAR / EMAIL INFRASTRUCTURE CORROBORATION (${infraEntities.length}) ---`,
        ...(infraEntities.length > 0
          ? infraEntities.map((i) => `• [${i.entity_type}] ${i.label}: ${i.value} (${i.verification_status})`)
          : ['• No infrastructure indicators selected in current scope.']),
        `Obtainability Boundary Marker: Public OSINT (T0/T1) ends at the provider boundary; compulsory production of the above records requires an authorised SAPS Investigating Officer and Magistrate subpoena under Section 205 CPA.`,
      ]
    );
  }

  const allegations = clean.findings.filter((f) => f.classification === 'ALLEGATION');
  const verifiedObs = clean.findings.filter((f) => f.classification === 'VERIFIED_OBSERVATION');
  const techAssess = clean.findings.filter((f) => f.classification === 'TECHNICAL_ASSESSMENT');
  const unknowns = clean.findings.filter((f) => f.classification === 'UNKNOWN_GAP');

  // Sections 2 - 27
  addWrappedPdfSection(doc, yRef, '2. Confidentiality Classification & Disclosure Control', [
    `Classification: ${inv.confidentiality} | Redaction Profile: ${clean.redaction.name}`,
    `Recipient: ${clean.recipientName} (${clean.recipientCategory}) | Purpose: ${clean.disclosurePurpose}`,
    `Generated Timestamp: ${clean.generatedAt}`,
  ]);
  addWrappedPdfSection(doc, yRef, '3. Investigation Reference', [`SA Shield Reference: ${inv.case_ref}`, `Case Title: ${inv.title}`, `Status: ${inv.status}`]);
  addWrappedPdfSection(doc, yRef, '4. SAPS CAS Number (If Available)', [inv.saps_cas_number || 'Not yet recorded / Not available.']);
  addWrappedPdfSection(doc, yRef, '5. Investigating Officer Details (If Available)', [inv.investigating_officer || 'Not yet assigned / Not available.']);
  addWrappedPdfSection(doc, yRef, '6. Reporting Person Details (Where Authorised)', [`Name: ${inv.victim_name || 'Redacted / Not authorised'}`, `Contact: ${inv.victim_contact || 'Redacted / Not authorised'}`]);
  addWrappedPdfSection(doc, yRef, '7. Executive Case Summary', [inv.summary]);
  addWrappedPdfSection(doc, yRef, '8. Suspected Nature of the Offence (Non-Conclusive Working Classification)', [inv.suspected_offence || 'Pending formal legal classification by SAPS/NPA.']);
  addWrappedPdfSection(doc, yRef, '9. Incident Description', [inv.incident_description]);
  addWrappedPdfSection(doc, yRef, '10. Reporting Person Account (Unverified Victim Statement — Not a Sworn Affidavit)', [inv.victim_statement]);
  addWrappedPdfSection(
    doc,
    yRef,
    '11. Chronological Incident Timeline',
    clean.timeline.length > 0
      ? clean.timeline.map((t) => `[${t.event_timestamp}] (${t.lane} / ${t.verification_status}) ${t.title}: ${t.description}`)
      : ['No timeline events recorded.']
  );
  addWrappedPdfSection(doc, yRef, '12. Reported and Verified Financial Losses', [
    `Reported Financial Loss: ZAR ${Number(inv.reported_loss_zar).toLocaleString()}`,
    `Verified Financial Loss (Substantiated by Proof of Payment): ZAR ${Number(inv.verified_loss_zar).toLocaleString()}`,
    `Confirmed Recovered Funds: ZAR ${Number(inv.recovered_funds_zar).toLocaleString()}`,
  ]);
  addWrappedPdfSection(doc, yRef, '13. Technical Investigation Findings (Distinguished by Evidentiary Category)', [
    `--- VERIFIED OBSERVATIONS (${verifiedObs.length}) ---`,
    ...verifiedObs.map((f) => `[${f.finding_ref} | ${f.confidence_level}] ${f.title}: ${f.description}`),
    `--- TECHNICAL ASSESSMENTS (${techAssess.length}) ---`,
    ...techAssess.map((f) => `[${f.finding_ref} | ${f.confidence_level}] ${f.title}: ${f.description}`),
    `--- ALLEGATIONS (${allegations.length}) ---`,
    ...allegations.map((f) => `[${f.finding_ref} | ${f.confidence_level}] ${f.title}: ${f.description}`),
    `--- UNKNOWN INFORMATION / GAPS (${unknowns.length}) ---`,
    ...unknowns.map((f) => `[${f.finding_ref}] ${f.title}: ${f.description}`),
  ]);

  const infra = clean.entities.filter((e) => ['domain', 'subdomain', 'url', 'ip_address', 'autonomous_system', 'hosting_provider', 'registrar', 'dns_record', 'nameserver', 'tls_certificate'].includes(e.entity_type));
  addWrappedPdfSection(
    doc,
    yRef,
    '14. Associated Digital Infrastructure',
    infra.length > 0 ? infra.map((e) => `[${e.entity_type}] ${e.label}: ${e.value} (${e.verification_status}, Confidence: ${e.confidence_level})`) : ['None recorded.']
  );

  const comms = clean.entities.filter((e) => ['email_address', 'telephone_number', 'sms_message', 'whatsapp_account', 'telegram_account', 'social_media_account'].includes(e.entity_type));
  addWrappedPdfSection(
    doc,
    yRef,
    '15. Communication Records',
    comms.length > 0 ? comms.map((e) => `[${e.entity_type}] ${e.label}: ${e.value} (${e.verification_status})`) : ['None recorded.']
  );

  const fin = clean.entities.filter((e) => ['bank_account', 'crypto_wallet', 'financial_transaction'].includes(e.entity_type));
  addWrappedPdfSection(
    doc,
    yRef,
    '16. Financial Transaction Records',
    fin.length > 0 ? fin.map((e) => `[${e.entity_type}] ${e.label}: ${e.value} (${e.verification_status})`) : ['None recorded.']
  );

  const entMap = new Map(clean.entities.map((e) => [e.id, e.label]));
  addWrappedPdfSection(
    doc,
    yRef,
    '17. Relationship Mapping Summary (See Landscape Appendix for Full Visual Map)',
    clean.relationships.map(
      (r) => `${entMap.get(r.source_entity_id) || r.source_entity_id} —[${r.relationship_type} | ${r.verification_status} | ${r.confidence_level}]→ ${entMap.get(r.target_entity_id) || r.target_entity_id} (${r.explanation})`
    )
  );

  addWrappedPdfSection(
    doc,
    yRef,
    '18. Related Investigations (Authorised Cross-Case Correlations)',
    clean.relatedCases.length > 0
      ? clean.relatedCases.map((c) => `${c.case_ref} — ${c.title} (Match: ${c.indicator_type} = ${c.indicator_value}; Status: ${c.status})`)
      : ['No authorised cross-case correlations approved for disclosure.']
  );

  addWrappedPdfSection(
    doc,
    yRef,
    '19. Evidence Register (Approved for This Recipient)',
    clean.evidence.length > 0
      ? clean.evidence.map((ev) => `${ev.evidence_ref} | ${ev.title} | File: ${ev.file_name} | ${ev.is_redacted_derivative ? 'REDACTED DERIVATIVE' : 'ORIGINAL'} | SHA-256: ${ev.sha256_hash}`)
      : ['No evidence items approved for this export.']
  );

  addWrappedPdfSection(
    doc,
    yRef,
    '20. Chain-of-Custody Records',
    clean.evidence.map((ev) => `${ev.evidence_ref}: Collected ${ev.collected_at} — ${ev.custody_notes}`)
  );

  addWrappedPdfSection(doc, yRef, '21. Evidence Integrity Verification', [
    'Every original evidence artifact is sealed using SHA-256 cryptographic hashing upon ingest and re-hashed at package generation.',
    'Full digests are listed in SHA256SUMS.txt and manifest.json inside the Law Enforcement ZIP package.',
  ]);
  addWrappedPdfSection(doc, yRef, '22. Actions Already Taken', [inv.actions_taken]);
  addWrappedPdfSection(doc, yRef, '23. Outstanding Investigative Questions', [inv.outstanding_questions]);
  addWrappedPdfSection(doc, yRef, '24. Investigation Limitations', [inv.limitations]);
  addWrappedPdfSection(doc, yRef, '25. Investigator Declaration (Draft — Requires Manual Signature by Preparing Investigator)', [
    `Prepared by: ${clean.investigatorName} | Date: ${clean.generatedAt}`,
    'Declaration: The technical observations recorded in this document reflect the records preserved in SA Shield Investigator as of the generation timestamp. This is not a sworn affidavit and has NOT been signed on behalf of any third party.',
    'Signature: ______________________________________   Date: ___________________',
  ]);
  addWrappedPdfSection(doc, yRef, '26. Reviewer Approval (Four-Eyes Control)', [
    clean.reviewerName
      ? `Approved by Reviewer: ${clean.reviewerName} (Independent Four-Eyes Review Recorded)`
      : 'PENDING INDEPENDENT REVIEWER APPROVAL — DO NOT DISCLOSE EXTERNALLY UNTIL APPROVED.',
  ]);
  addWrappedPdfSection(doc, yRef, '27. Appendices', [
    'Appendix A: Landscape Investigation Relationship Map (see next page / 07-Relationship-Map.pdf)',
    'Appendix B: Machine-Readable Indicators of Compromise (06-Indicators-of-Compromise.csv)',
    'Appendix C: Tamper-Evident Audit Excerpt & Cryptographic Verification Manifest (SHA256SUMS.txt / manifest.json)',
  ]);

  // Landscape Appendix Page for Large Relationship Graph
  doc.addPage('a4', 'landscape');
  doc.setFillColor(15, 41, 66);
  doc.rect(0, 0, 297, 22, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.text(`APPENDIX A — INVESTIGATION RELATIONSHIP MAP (${inv.case_ref})`, 14, 14);
  doc.setTextColor(15, 23, 42);
  doc.setFontSize(8);
  doc.setFont('helvetica', 'normal');
  doc.text(`Export Ref: ${clean.exportRef} | Legend: [C]=Confirmed/Verified, [S]=Suspected, [U]=Unverified | Generated: ${clean.generatedAt}`, 14, 29);

  // Draw schematic node grid + relationship arrows directly onto landscape page
  const posMap = new Map<string, { x: number; y: number }>();
  const cols = 5;
  clean.entities.slice(0, 25).forEach((e, i) => {
    const col = i % cols;
    const row = Math.floor(i / cols);
    const x = 14 + col * 55;
    const y = 36 + row * 31;
    posMap.set(e.id, { x, y });
  });

  // Edges first
  for (const r of clean.relationships) {
    const a = posMap.get(r.source_entity_id);
    const b = posMap.get(r.target_entity_id);
    if (!a || !b) continue;
    const confirmed = r.verification_status === 'CONFIRMED' || r.verification_status === 'VERIFIED';
    doc.setDrawColor(confirmed ? 29 : 217, confirmed ? 78 : 119, confirmed ? 216 : 6);
    doc.setLineWidth(0.35);
    doc.line(a.x + 24, a.y + 10, b.x + 24, b.y + 10);
  }

  // Nodes on top
  for (const e of clean.entities.slice(0, 25)) {
    const p = posMap.get(e.id);
    if (!p) continue;
    doc.setFillColor(255, 255, 255);
    doc.setDrawColor(51, 65, 85);
    doc.setLineWidth(0.3);
    doc.roundedRect(p.x, p.y, 49, 20, 1.5, 1.5, 'FD');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(6.5);
    doc.setTextColor(29, 78, 216);
    doc.text(`${e.entity_type.toUpperCase().slice(0, 16)} [${e.confidence_level[0]}]`, p.x + 2, p.y + 5.5);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(6.8);
    doc.setTextColor(15, 23, 42);
    doc.text(String(e.label).slice(0, 22), p.x + 2, p.y + 11.5);
    doc.setTextColor(71, 85, 105);
    doc.setFontSize(5.8);
    doc.text(String(e.value).slice(0, 24), p.x + 2, p.y + 16.8);
  }

  return Buffer.from(doc.output('arraybuffer'));
}

function generateSimpleSubPdf(title: string, subtitle: string, lines: string[], landscape = false): Buffer {
  const doc = new jsPDF({ orientation: landscape ? 'landscape' : 'portrait', unit: 'mm', format: 'a4' });
  const yRef = { y: 20 };
  doc.setFillColor(15, 41, 66);
  doc.rect(0, 0, doc.internal.pageSize.getWidth(), 28, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(13);
  doc.text(title, 16, 13);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  doc.text(subtitle, 16, 21);
  yRef.y = 38;
  addWrappedPdfSection(doc, yRef, title, lines);
  return Buffer.from(doc.output('arraybuffer'));
}

export async function generateReportDocx(ctx: ExportContext): Promise<Buffer> {
  const clean = applyServerRedaction(ctx);
  const inv = clean.investigation;
  const doc = new Document({
    sections: [
      {
        children: [
          new Paragraph({ text: 'SA SHIELD INVESTIGATOR — EVIDENCE REFERRAL REPORT', heading: HeadingLevel.TITLE }),
          new Paragraph({
            children: [
              new TextRun({ text: `Case Reference: ${inv.case_ref} | Export Ref: ${clean.exportRef} | Generated: ${clean.generatedAt}`, bold: true }),
            ],
          }),
          new Paragraph({
            text: 'NOTICE: Independent technical referral prepared by SA Shield Investigator. Not an official SAPS form, not a sworn affidavit, and does not guarantee admissibility.',
          }),
          new Paragraph({ text: 'Executive Summary', heading: HeadingLevel.HEADING_1 }),
          new Paragraph({ text: inv.summary }),
          new Paragraph({ text: 'Suspected Nature of Offence', heading: HeadingLevel.HEADING_1 }),
          new Paragraph({ text: inv.suspected_offence }),
          new Paragraph({ text: 'Financial Impact', heading: HeadingLevel.HEADING_1 }),
          new Paragraph({
            text: `Reported Loss: ZAR ${Number(inv.reported_loss_zar).toLocaleString()} | Verified Loss: ZAR ${Number(inv.verified_loss_zar).toLocaleString()} | Recovered: ZAR ${Number(inv.recovered_funds_zar).toLocaleString()}`,
          }),
          new Paragraph({ text: 'Findings (Categorised)', heading: HeadingLevel.HEADING_1 }),
          ...clean.findings.map(
            (f) =>
              new Paragraph({
                text: `[${f.classification} | ${f.confidence_level}] ${f.finding_ref} — ${f.title}: ${f.description}`,
              })
          ),
          new Paragraph({ text: 'Evidence Register (Approved & SHA-256 Sealed)', heading: HeadingLevel.HEADING_1 }),
          ...clean.evidence.map(
            (ev) =>
              new Paragraph({
                text: `${ev.evidence_ref} | ${ev.title} (${ev.file_name}) | SHA-256: ${ev.sha256_hash}`,
              })
          ),
          new Paragraph({ text: 'Reviewer Approval & Investigator Declaration', heading: HeadingLevel.HEADING_1 }),
          new Paragraph({ text: `Prepared by: ${clean.investigatorName} | Reviewer Approval: ${clean.reviewerName || 'PENDING REVIEWER APPROVAL'}` }),
        ],
      },
    ],
  });

  return Buffer.from(await Packer.toBuffer(doc));
}

/**
 * Builds the complete structured Law Enforcement ZIP Package (Section 8) with SHA256SUMS.txt & manifest.json.
 * Optionally encrypts the ZIP archive with AES-256-GCM using a separate-channel passphrase.
 */
export async function generateLawEnforcementZipPackage(
  ctx: ExportContext,
  encryptionPassword?: string
): Promise<{
  buffer: Buffer;
  packageSha256: string;
  manifestJson: string;
  sha256SumsText: string;
  isEncrypted: boolean;
  filePath: string;
}> {
  const clean = applyServerRedaction(ctx);
  const inv = clean.investigation;
  const zip = new JSZip();
  const fileHashes: { path: string; sha256: string; size: number; category: string }[] = [];

  const addFile = (zipPath: string, data: Buffer | string, category: string) => {
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf-8');
    const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
    zip.file(zipPath, buf);
    fileHashes.push({ path: zipPath, sha256, size: buf.length, category });
  };

  // 00-READ-ME.pdf
  addFile(
    '00-READ-ME.pdf',
    generateSimpleSubPdf(
      '00 — READ ME: SA SHIELD EVIDENCE REFERRAL PACKAGE',
      `Case: ${inv.case_ref} | Export Ref: ${clean.exportRef} | Generated: ${clean.generatedAt}`,
      [
        'PACKAGE PURPOSE: Structured digital fraud evidence referral prepared by SA Shield Investigator for consideration by South African law enforcement.',
        'LEGAL NOTICE: These documents are NOT official SAPS forms, do NOT contain auto-generated sworn affidavits, and make NO legal conclusions regarding guilt or evidentiary admissibility.',
        `REDACTION PROFILE APPLIED: ${clean.redaction.name} (${clean.redaction.recipient_category}). Sensitive data not authorised for this recipient has been stripped from the underlying files.`,
        'INTEGRITY VERIFICATION: Verify every file hash against SHA256SUMS.txt and manifest.json using any standard SHA-256 tool or the SA Shield Package Verifier.',
        'ENCRYPTION NOTE: If delivered as .zip.enc (AES-256-GCM), obtain the decryption passphrase via an independent out-of-band approved channel.',
      ]
    ),
    'DOCUMENTATION'
  );

  // 01-Investigation-Report.pdf (27-section report)
  addFile('01-Investigation-Report.pdf', generateLawEnforcementReportPdf(clean, 'portrait'), 'REPORT');

  // 02-Executive-Summary.pdf
  addFile(
    '02-Executive-Summary.pdf',
    generateSimpleSubPdf(
      '02 — EXECUTIVE CASE SUMMARY',
      `Case: ${inv.case_ref} | CAS: ${inv.saps_cas_number || 'N/A'}`,
      [
        `Title: ${inv.title}`,
        `Suspected Offence: ${inv.suspected_offence}`,
        inv.summary,
        `Reported Loss: ZAR ${Number(inv.reported_loss_zar).toLocaleString()} | Verified Loss: ZAR ${Number(inv.verified_loss_zar).toLocaleString()} | Recovered: ZAR ${Number(inv.recovered_funds_zar).toLocaleString()}`,
        `Actions Taken: ${inv.actions_taken}`,
      ]
    ),
    'REPORT'
  );

  // 03-Incident-Timeline.pdf
  addFile(
    '03-Incident-Timeline.pdf',
    generateSimpleSubPdf(
      '03 — CHRONOLOGICAL INCIDENT TIMELINE',
      `Case: ${inv.case_ref} | Events: ${clean.timeline.length}`,
      clean.timeline.length > 0
        ? clean.timeline.map((t) => `[${t.event_timestamp}] (${t.lane} / ${t.verification_status}) ${t.title} — ${t.description}`)
        : ['No chronological timeline events recorded.']
    ),
    'TIMELINE'
  );

  // 04-Evidence-Register.csv
  addFile('04-Evidence-Register.csv', generateEvidenceRegisterCsv(clean), 'REGISTER');

  // 05-Chain-of-Custody.pdf
  addFile(
    '05-Chain-of-Custody.pdf',
    generateSimpleSubPdf(
      '05 — CHAIN OF CUSTODY & TAMPER-EVIDENT AUDIT LOG',
      `Case: ${inv.case_ref} | Evidence Items: ${clean.evidence.length}`,
      [
        ...clean.evidence.map(
          (ev) => `${ev.evidence_ref} (${ev.file_name}) | Collected: ${ev.collected_at} | SHA-256: ${ev.sha256_hash} | Custody: ${ev.custody_notes}`
        ),
        '--- TAMPER-EVIDENT AUDIT TRAIL EXCERPT ---',
        ...clean.auditLogs.slice(0, 20).map((a) => `[${a.timestamp}] ${a.actor_name}: ${a.action} (${a.target_type}:${a.target_id}) — ${a.details}`),
      ]
    ),
    'CUSTODY'
  );

  // 06-Indicators-of-Compromise.csv
  addFile('06-Indicators-of-Compromise.csv', generateIocCsv(clean), 'IOC');

  // 07-Relationship-Map.pdf (Landscape)
  addFile('07-Relationship-Map.pdf', generateLawEnforcementReportPdf(clean, 'landscape'), 'GRAPH');

  // 08-Financial-Transactions.csv
  addFile('08-Financial-Transactions.csv', generateFinancialCsv(clean), 'FINANCIAL');

  // 09-Victim-Statement.pdf
  addFile(
    '09-Victim-Statement.pdf',
    generateSimpleSubPdf(
      '09 — REPORTING PERSON STATEMENT (NON-SWORN ACCOUNT)',
      `Case: ${inv.case_ref} | Authorisation Profile: ${clean.redaction.name}`,
      [
        'DISCLAIMER: This document records the reporting person account provided to SA Shield Investigator. It is NOT a sworn SAPS affidavit and has NOT been signed on behalf of the reporting person.',
        `Reporting Person: ${inv.victim_name}`,
        `Contact: ${inv.victim_contact}`,
        'Recorded Statement:',
        inv.victim_statement,
      ]
    ),
    'STATEMENT'
  );

  // 10-External-Correspondence/
  if (clean.takedowns.length > 0) {
    for (const td of clean.takedowns) {
      addFile(
        `10-External-Correspondence/${td.request_ref}_${td.status}.txt`,
        `SA SHIELD EXTERNAL TAKEDOWN CORRESPONDENCE RECORD\nRequest Ref: ${td.request_ref}\nProvider: ${td.provider_name}\nIndicator: ${td.reported_indicator}\nStatus: ${td.status}\nTicket: ${td.ticket_reference || 'N/A'}\nSubmitted: ${td.submitted_at || 'Not submitted'}\nMitigation Evidence: ${td.mitigation_evidence || 'None confirmed'}\n`,
        'CORRESPONDENCE'
      );
    }
  } else {
    addFile('10-External-Correspondence/INDEX.txt', 'No external provider correspondence approved for this package.\n', 'CORRESPONDENCE');
  }

  // 11-Digital-Evidence/ (Separates Originals vs REDACTED-DERIVATIVES)
  if (clean.evidence.length > 0) {
    for (const ev of clean.evidence) {
      const folder = ev.is_redacted_derivative ? '11-Digital-Evidence/REDACTED-DERIVATIVES' : '11-Digital-Evidence/ORIGINALS';
      let contentBuf: Buffer;
      if (ev.storage_path && fs.existsSync(ev.storage_path)) {
        contentBuf = fs.readFileSync(ev.storage_path);
      } else {
        contentBuf = Buffer.from(`Evidence placeholder for ${ev.evidence_ref} (${ev.file_name})`, 'utf-8');
      }
      addFile(`${folder}/${ev.evidence_ref}_${ev.file_name}`, contentBuf, ev.is_redacted_derivative ? 'EVIDENCE_DERIVATIVE' : 'EVIDENCE_ORIGINAL');
    }
  } else {
    addFile('11-Digital-Evidence/INDEX.txt', 'No digital evidence items selected for inclusion in this export.\n', 'EVIDENCE_ORIGINAL');
  }

  // 12-Technical-Analysis/
  addFile(
    '12-Technical-Analysis/technical-findings.json',
    JSON.stringify(
      {
        case_ref: inv.case_ref,
        export_ref: clean.exportRef,
        generated_at: clean.generatedAt,
        findings: clean.findings,
        analytical_caution: 'Shared infrastructure, phone numbers, or accounts are not conclusive proof of common ownership.',
      },
      null,
      2
    ),
    'TECHNICAL'
  );

  // 13-Investigation-Graphs/
  addFile('13-Investigation-Graphs/graph.json', JSON.stringify({ case_ref: inv.case_ref, entities: clean.entities, relationships: clean.relationships }, null, 2), 'GRAPH');
  addFile('13-Investigation-Graphs/graph.graphml', generateGraphML(clean), 'GRAPH');
  addFile('13-Investigation-Graphs/stix-2.1-bundle.json', JSON.stringify(generateStix21Bundle(clean), null, 2), 'GRAPH');
  addFile('13-Investigation-Graphs/relationship-map.svg', generateSanitizedGraphSvg(clean), 'GRAPH');
  addFile('13-Investigation-Graphs/nodes-register.csv', generateNodesCsv(clean), 'GRAPH');
  addFile('13-Investigation-Graphs/relationships-register.csv', generateRelationshipsCsv(clean), 'GRAPH');
  addFile('13-Investigation-Graphs/interactive-sanitised-report.html', generateSanitizedInteractiveHtml(clean), 'GRAPH');

  // 14-Integrity-Verification/
  addFile(
    '14-Integrity-Verification/verification-instructions.txt',
    `SA SHIELD PACKAGE INTEGRITY VERIFICATION\nExport Reference: ${clean.exportRef}\nCase Reference: ${inv.case_ref}\nGenerated: ${clean.generatedAt}\n\nTo verify integrity:\n1. Run sha256sum -c SHA256SUMS.txt on Linux/macOS, or upload this archive to the SA Shield Package Verifier.\n2. Confirm that every listed file matches its exact SHA-256 digest in manifest.json.\n`,
    'INTEGRITY'
  );

  // Build SHA256SUMS.txt and manifest.json (covering all packaged artifacts)
  const sha256SumsText = fileHashes.map((f) => `${f.sha256}  ${f.path}`).join('\n') + '\n';
  const manifestObj = {
    schema: 'sa-shield-le-package/v1',
    export_ref: clean.exportRef,
    case_ref: inv.case_ref,
    recipient_name: clean.recipientName,
    recipient_category: clean.recipientCategory,
    disclosure_purpose: clean.disclosurePurpose,
    redaction_profile: clean.redaction.name,
    prepared_by: clean.investigatorName,
    approved_by: clean.reviewerName,
    generated_at: clean.generatedAt,
    file_count: fileHashes.length,
    files: fileHashes,
  };
  const manifestJson = JSON.stringify(manifestObj, null, 2);

  zip.file('SHA256SUMS.txt', sha256SumsText);
  zip.file('manifest.json', manifestJson);

  const rawZipBuffer = await zip.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE', compressionOptions: { level: 6 } });

  let finalBuffer: Buffer = rawZipBuffer;
  let isEncrypted = false;

  if (encryptionPassword && encryptionPassword.trim().length > 0) {
    // AES-256-GCM authenticated encryption envelope:
    // Magic header "SASHIELDENC1" (12B) + salt (16B) + iv (12B) + authTag (16B) + ciphertext
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const key = crypto.pbkdf2Sync(encryptionPassword.trim(), salt, 120000, 32, 'sha256');
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const encrypted = Buffer.concat([cipher.update(rawZipBuffer), cipher.final()]);
    const authTag = cipher.getAuthTag();
    finalBuffer = Buffer.concat([Buffer.from('SASHIELDENC1', 'utf-8'), salt, iv, authTag, encrypted]);
    isEncrypted = true;
  }

  const packageSha256 = crypto.createHash('sha256').update(finalBuffer).digest('hex');
  const ext = isEncrypted ? 'zip.enc' : 'zip';
  const filePath = path.join(EXPORT_STORAGE_DIR, `${clean.exportRef}.${ext}`);
  fs.writeFileSync(filePath, finalBuffer);

  return {
    buffer: finalBuffer,
    packageSha256,
    manifestJson,
    sha256SumsText,
    isEncrypted,
    filePath,
  };
}

/**
 * Verifies an uploaded or stored Law Enforcement ZIP (or AES-256-GCM encrypted .zip.enc)
 * against its internal manifest.json and SHA256SUMS.txt.
 */
export async function verifyExportPackage(
  rawBuffer: Buffer,
  decryptionPassword?: string
): Promise<{
  valid: boolean;
  isEncrypted: boolean;
  exportRef: string | null;
  caseRef: string | null;
  packageSha256: string;
  totalFilesChecked: number;
  passedFiles: number;
  failedFiles: { path: string; reason: string }[];
  error?: string;
}> {
  const packageSha256 = crypto.createHash('sha256').update(rawBuffer).digest('hex');
  let zipBuffer = rawBuffer;
  let isEncrypted = false;

  if (rawBuffer.subarray(0, 12).toString('utf-8') === 'SASHIELDENC1') {
    isEncrypted = true;
    if (!decryptionPassword || !decryptionPassword.trim()) {
      return {
        valid: false,
        isEncrypted: true,
        exportRef: null,
        caseRef: null,
        packageSha256,
        totalFilesChecked: 0,
        passedFiles: 0,
        failedFiles: [],
        error: 'This package is AES-256-GCM encrypted. Provide the out-of-band decryption passphrase to verify contents.',
      };
    }
    try {
      const salt = rawBuffer.subarray(12, 28);
      const iv = rawBuffer.subarray(28, 40);
      const authTag = rawBuffer.subarray(40, 56);
      const ciphertext = rawBuffer.subarray(56);
      const key = crypto.pbkdf2Sync(decryptionPassword.trim(), salt, 120000, 32, 'sha256');
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
      decipher.setAuthTag(authTag);
      zipBuffer = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    } catch {
      return {
        valid: false,
        isEncrypted: true,
        exportRef: null,
        caseRef: null,
        packageSha256,
        totalFilesChecked: 0,
        passedFiles: 0,
        failedFiles: [],
        error: 'Decryption failed: invalid passphrase or tampered ciphertext (GCM authentication tag mismatch).',
      };
    }
  }

  try {
    const zip = await JSZip.loadAsync(zipBuffer);
    const manifestEntry = zip.file('manifest.json');
    if (!manifestEntry) {
      return {
        valid: false,
        isEncrypted,
        exportRef: null,
        caseRef: null,
        packageSha256,
        totalFilesChecked: 0,
        passedFiles: 0,
        failedFiles: [{ path: 'manifest.json', reason: 'Missing manifest.json inside archive' }],
      };
    }

    const manifest = JSON.parse(await manifestEntry.async('text'));
    const failedFiles: { path: string; reason: string }[] = [];
    let passedFiles = 0;

    for (const item of manifest.files || []) {
      const entry = zip.file(item.path);
      if (!entry) {
        failedFiles.push({ path: item.path, reason: 'Missing file from package' });
        continue;
      }
      const content = await entry.async('nodebuffer');
      const actualHash = crypto.createHash('sha256').update(content).digest('hex');
      if (actualHash !== item.sha256) {
        failedFiles.push({
          path: item.path,
          reason: `SHA-256 mismatch (expected ${item.sha256.slice(0, 12)}..., got ${actualHash.slice(0, 12)}...)`,
        });
      } else {
        passedFiles++;
      }
    }

    return {
      valid: failedFiles.length === 0 && passedFiles > 0,
      isEncrypted,
      exportRef: manifest.export_ref ?? null,
      caseRef: manifest.case_ref ?? null,
      packageSha256,
      totalFilesChecked: (manifest.files || []).length,
      passedFiles,
      failedFiles,
    };
  } catch (err: any) {
    return {
      valid: false,
      isEncrypted,
      exportRef: null,
      caseRef: null,
      packageSha256,
      totalFilesChecked: 0,
      passedFiles: 0,
      failedFiles: [],
      error: `Archive parsing failed: ${err?.message || 'Invalid ZIP structure'}`,
    };
  }
}

export function buildExportContextFromDb(params: {
  investigationId: string;
  exportRef: string;
  recipientName: string;
  recipientCategory: string;
  disclosurePurpose: string;
  templateName?: string;
  redactionProfileId: string;
  investigatorName: string;
  reviewerName: string | null;
  selectedEntityIds?: string[];
  selectedEvidenceIds?: string[];
  selectedFindingIds?: string[];
}): ExportContext {
  const investigation = db.prepare('SELECT * FROM investigations WHERE id = ?').get(params.investigationId) as any;
  const redRow =
    (db.prepare('SELECT * FROM redaction_profiles WHERE id = ?').get(params.redactionProfileId) as any) ||
    (db.prepare("SELECT * FROM redaction_profiles WHERE id = 'red-saps'").get() as any);
  const entitiesRaw = db.prepare('SELECT * FROM investigation_entities WHERE investigation_id = ?').all(params.investigationId) as any[];
  const entities = entitiesRaw.map((e) => ({
    ...e,
    is_sensitive: Boolean(e.is_sensitive),
    tags: safeJsonParse(e.tags_json, []),
    metadata: safeJsonParse(e.metadata_json, {}),
  }));
  const relRaw = db.prepare('SELECT * FROM entity_relationships WHERE investigation_id = ?').all(params.investigationId) as any[];
  const relEvRows = db.prepare('SELECT relationship_id, evidence_id FROM relationship_evidence').all() as { relationship_id: string; evidence_id: string }[];
  const relEvMap = new Map<string, string[]>();
  for (const r of relEvRows) {
    const arr = relEvMap.get(r.relationship_id) ?? [];
    arr.push(r.evidence_id);
    relEvMap.set(r.relationship_id, arr);
  }
  const relationships = relRaw.map((r) => ({ ...r, evidence_ids: relEvMap.get(r.id) ?? [] }));
  const findings = (db.prepare('SELECT * FROM investigation_findings WHERE investigation_id = ?').all(params.investigationId) as any[]).map((f) => ({
    ...f,
    supporting_evidence_ids: safeJsonParse(f.supporting_evidence_ids, []),
  }));
  const evidence = db.prepare('SELECT * FROM evidence_items WHERE investigation_id = ?').all(params.investigationId) as any[];
  const timeline = db.prepare('SELECT * FROM timeline_events WHERE investigation_id = ? ORDER BY event_timestamp ASC').all(params.investigationId) as any[];
  const takedowns = db.prepare('SELECT * FROM takedown_requests WHERE investigation_id = ?').all(params.investigationId) as any[];
  const auditLogs = db.prepare('SELECT * FROM audit_logs WHERE investigation_id = ? ORDER BY id DESC LIMIT 30').all(params.investigationId) as any[];
  const relatedCases = db
    .prepare(
      `SELECT cm.indicator_type, cm.indicator_value, cm.status,
              CASE WHEN cm.source_investigation_id = ? THEN i2.case_ref ELSE i1.case_ref END AS case_ref,
              CASE WHEN cm.source_investigation_id = ? THEN i2.title ELSE i1.title END AS title
       FROM correlation_matches cm
       JOIN investigations i1 ON i1.id = cm.source_investigation_id
       JOIN investigations i2 ON i2.id = cm.target_investigation_id
       WHERE (cm.source_investigation_id = ? OR cm.target_investigation_id = ?)
         AND cm.status = 'APPROVED'`
    )
    .all(params.investigationId, params.investigationId, params.investigationId, params.investigationId) as any[];

  return {
    exportRef: params.exportRef,
    recipientName: params.recipientName,
    recipientCategory: params.recipientCategory,
    disclosurePurpose: params.disclosurePurpose,
    templateName: params.templateName,
    generatedAt: new Date().toISOString(),
    investigatorName: params.investigatorName,
    reviewerName: params.reviewerName,
    redaction: {
      id: redRow.id,
      name: redRow.name,
      recipient_category: redRow.recipient_category,
      redaction_mode: redRow.redaction_mode || 'FULL_REDACTION',
      mask_victim_identity: Boolean(redRow.mask_victim_identity),
      mask_victim_contact: Boolean(redRow.mask_victim_contact),
      mask_bank_accounts: Boolean(redRow.mask_bank_accounts),
      mask_ip_addresses: Boolean(redRow.mask_ip_addresses),
      mask_domains: Boolean(redRow.mask_domains),
      mask_financial_amounts: Boolean(redRow.mask_financial_amounts),
      strip_unrelated_victims: Boolean(redRow.strip_unrelated_victims),
      strip_internal_notes: Boolean(redRow.strip_internal_notes),
      blur_personal_info: Boolean(redRow.blur_personal_info),
    },
    investigation,
    entities,
    relationships,
    findings,
    evidence,
    timeline,
    takedowns,
    relatedCases,
    auditLogs,
    selectedEntityIds: params.selectedEntityIds,
    selectedEvidenceIds: params.selectedEvidenceIds,
    selectedFindingIds: params.selectedFindingIds,
  };
}

export interface BulkSapsCaseEntry {
  investigation: any;
  leadInvestigatorName: string;
  entities: any[];
  findings: any[];
  evidence: any[];
  timeline: any[];
  takedowns: any[];
  referrals: any[];
}

export interface BulkSapsSharedIndicator {
  entity_type: string;
  value: string;
  case_refs: string[];
}

export interface BulkSapsReferralInput {
  packageRef: string;
  generatedAt: string;
  preparerName: string;
  preparerEmail?: string;
  preparerMobile?: string;
  preparerBadge?: string;
  sapsStation: string;
  recipientUnit: string;
  disclosurePurpose: string;
  redaction: RedactionSettings;
  blurPersonalInfo: boolean;
  cases: BulkSapsCaseEntry[];
  sharedIndicators: BulkSapsSharedIndicator[];
}

/**
 * Generates a single comprehensive, multi-case SAPS Law Enforcement Referral PDF Evidence Package
 * combining executive financial totals, cross-case shared indicators, per-case dossiers,
 * verified findings, POPIA-redacted indicators, SHA-256 evidence registers, and timeline excerpts.
 */
export function generateBulkSapsReferralPdf(input: BulkSapsReferralInput): {
  buffer: Buffer;
  sha256: string;
  filename: string;
} {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const marginX = 16;
  const contentWidth = pageWidth - marginX * 2;
  const bottomLimit = pageHeight - 20;

  const cleanCases = input.cases.map((entry) => {
    const cleanCtx = applyServerRedaction(
      {
        exportRef: input.packageRef,
        recipientName: input.recipientUnit || 'South African Police Service (SAPS)',
        recipientCategory: 'SAPS_HAWKS',
        disclosurePurpose: input.disclosurePurpose,
        generatedAt: input.generatedAt,
        investigatorName: input.preparerName,
        reviewerName: null,
        redaction: {
          ...input.redaction,
          recipient_category: 'SAPS_HAWKS',
          blur_personal_info: input.blurPersonalInfo || input.redaction.blur_personal_info,
        },
        investigation: entry.investigation,
        entities: entry.entities,
        relationships: [],
        findings: entry.findings,
        evidence: entry.evidence,
        timeline: entry.timeline,
        takedowns: entry.takedowns,
        relatedCases: [],
        auditLogs: [],
      },
      input.blurPersonalInfo
    );
    return {
      ...entry,
      investigation: cleanCtx.investigation,
      entities: cleanCtx.entities,
      findings: cleanCtx.findings,
      evidence: cleanCtx.evidence,
      timeline: cleanCtx.timeline,
    };
  });

  // Helpers
  const drawSaStripe = (yPos: number) => {
    const segW = pageWidth / 5;
    doc.setFillColor(0, 122, 77); // SA Green
    doc.rect(0, yPos, segW, 1.5, 'F');
    doc.setFillColor(255, 182, 18); // SA Gold
    doc.rect(segW, yPos, segW, 1.5, 'F');
    doc.setFillColor(222, 56, 49); // SA Red
    doc.rect(segW * 2, yPos, segW, 1.5, 'F');
    doc.setFillColor(0, 35, 149); // SA Blue
    doc.rect(segW * 3, yPos, segW, 1.5, 'F');
    doc.setFillColor(15, 23, 42); // Slate/Black
    doc.rect(segW * 4, yPos, segW, 1.5, 'F');
  };

  let cursorY = 20;
  const ensureSpace = (neededMm: number) => {
    if (cursorY + neededMm > bottomLimit) {
      doc.addPage();
      drawSaStripe(0);
      cursorY = 14;
    }
  };

  const drawSectionHeading = (title: string) => {
    ensureSpace(14);
    doc.setFillColor(241, 245, 249);
    doc.rect(marginX, cursorY, contentWidth, 7.5, 'F');
    doc.setFillColor(11, 25, 44);
    doc.rect(marginX, cursorY, 2.5, 7.5, 'F');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(9.5);
    doc.setTextColor(11, 25, 44);
    doc.text(title.toUpperCase(), marginX + 5.5, cursorY + 5.2);
    cursorY += 10.5;
  };

  const drawWrappedText = (text: string, fontSize = 8.5, color: [number, number, number] = [30, 41, 59], bold = false) => {
    const safeText = String(text || '').trim();
    if (!safeText) return;
    doc.setFont('helvetica', bold ? 'bold' : 'normal');
    doc.setFontSize(fontSize);
    doc.setTextColor(color[0], color[1], color[2]);
    const lines = doc.splitTextToSize(safeText, contentWidth);
    const lineHeight = fontSize * 0.44 + 0.8;
    for (const line of lines) {
      ensureSpace(lineHeight + 1);
      doc.text(line, marginX, cursorY);
      cursorY += lineHeight;
    }
    cursorY += 1.5;
  };

  // =========================================================================
  // PAGE 1: COVER & CONSOLIDATED MULTI-CASE SAPS REFERRAL SUMMARY
  // =========================================================================
  doc.setFillColor(11, 25, 44);
  doc.rect(0, 0, pageWidth, 42, 'F');
  drawSaStripe(42);

  doc.setTextColor(34, 211, 238);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.5);
  doc.text('SA SHIELD NPO  |  STAND TOGETHER AGAINST CYBERCRIME', marginX, 13);

  doc.setTextColor(255, 255, 255);
  doc.setFontSize(16);
  doc.text('CONSOLIDATED SAPS REFERRAL EVIDENCE PACKAGE', marginX, 23);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  doc.setTextColor(203, 213, 225);
  doc.text(
    `Package Ref: ${input.packageRef}   |   Generated (UTC): ${input.generatedAt}   |   Cases Bundled: ${cleanCases.length}`,
    marginX,
    31.5
  );
  doc.text(
    `Redaction Profile: ${input.redaction.name} (${input.redaction.redaction_mode})${input.blurPersonalInfo ? ' — POPIA PII Obscured' : ''}`,
    marginX,
    37.5
  );

  cursorY = 51;

  // Legal & Governance Notice Box
  doc.setFillColor(254, 252, 232);
  doc.setDrawColor(234, 179, 8);
  doc.setLineWidth(0.3);
  doc.roundedRect(marginX, cursorY, contentWidth, 21, 1.5, 1.5, 'FD');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8);
  doc.setTextColor(113, 63, 18);
  doc.text('LEGAL & POPIA DISCLOSURE NOTICE (SOUTH AFRICA)', marginX + 3.5, cursorY + 5.5);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7.6);
  doc.setTextColor(120, 53, 15);
  const noticeLines = doc.splitTextToSize(
    'This consolidated technical referral dossier was prepared by SA Shield NPO Investigator to assist South African Police Service (SAPS) / DPCI (Hawks) investigators. It is NOT an official SAPS form, does NOT constitute a sworn Section 212 affidavit, and distinguishes verified observations from unverified allegations. Only Law-Enforcement-approved evidence artifacts and SHA-256 cryptographic digests are included.',
    contentWidth - 7
  );
  doc.text(noticeLines, marginX + 3.5, cursorY + 10);
  cursorY += 26;

  // Referral Metadata Grid
  drawSectionHeading('1. Referral Metadata & Submitting Investigator');
  const metaRows: [string, string][] = [
    ['SAPS Station / Unit', input.sapsStation || 'SAPS Commercial Crime / Cybercrime Unit'],
    ['Recipient Authority', input.recipientUnit || 'South African Police Service (SAPS) / DPCI (Hawks)'],
    ['Disclosure Purpose', input.disclosurePurpose || 'Consolidated multi-case criminal investigation referral'],
    ['Prepared By', `${input.preparerName}${input.preparerBadge ? ` (${input.preparerBadge})` : ''}`],
    ...(input.preparerEmail || input.preparerMobile
      ? [['Submitter Contact', [input.preparerEmail, input.preparerMobile].filter(Boolean).join('  |  ')] as [string, string]]
      : []),
    ['POPIA Profile', `${input.redaction.name} (${input.blurPersonalInfo ? 'PII Obscured' : 'Authorised LE Disclosure'})`],
  ];

  for (const [k, v] of metaRows) {
    ensureSpace(6);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8.2);
    doc.setTextColor(71, 85, 105);
    doc.text(`${k}:`, marginX, cursorY);
    doc.setFont('helvetica', 'normal');
    doc.setTextColor(15, 23, 42);
    const wrappedVal = doc.splitTextToSize(String(v), contentWidth - 44);
    doc.text(wrappedVal, marginX + 44, cursorY);
    cursorY += Math.max(5.2, wrappedVal.length * 4.2);
  }
  cursorY += 4;

  // Consolidated Financial & Scope Totals
  const financialRedacted = cleanCases.some((c) => Boolean(c.investigation._financial_redacted));
  const totalReportedZar = cleanCases.reduce((sum, c) => sum + Number(c.investigation.reported_loss_zar || 0), 0);
  const totalVerifiedZar = cleanCases.reduce((sum, c) => sum + Number(c.investigation.verified_loss_zar || 0), 0);
  const totalRecoveredZar = cleanCases.reduce((sum, c) => sum + Number(c.investigation.recovered_funds_zar || 0), 0);
  const totalEvidenceCount = cleanCases.reduce((sum, c) => sum + c.evidence.length, 0);
  const totalEntityCount = cleanCases.reduce((sum, c) => sum + c.entities.filter((e) => e.entity_type !== 'investigation').length, 0);
  const totalFindingsCount = cleanCases.reduce((sum, c) => sum + c.findings.length, 0);

  drawSectionHeading('2. Consolidated Package Scope & Financial Summary');
  ensureSpace(22);
  const kpiCards = [
    { label: 'BUNDLED CASES', value: String(cleanCases.length) },
    { label: 'APPROVED EVIDENCE', value: String(totalEvidenceCount) },
    { label: 'INDICATORS (IOCs)', value: String(totalEntityCount) },
    { label: 'VERIFIED LOSS (ZAR)', value: financialRedacted ? '[REDACTED]' : `R ${totalVerifiedZar.toLocaleString('en-ZA')}` },
  ];
  const cardW = (contentWidth - 9) / 4;
  kpiCards.forEach((card, i) => {
    const x = marginX + i * (cardW + 3);
    doc.setFillColor(248, 250, 252);
    doc.setDrawColor(203, 213, 225);
    doc.setLineWidth(0.25);
    doc.roundedRect(x, cursorY, cardW, 16, 1.5, 1.5, 'FD');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(6.8);
    doc.setTextColor(100, 116, 139);
    doc.text(card.label, x + 3, cursorY + 5.5);
    doc.setFontSize(10.5);
    doc.setTextColor(11, 25, 44);
    doc.text(card.value.slice(0, 18), x + 3, cursorY + 12.5);
  });
  cursorY += 20;

  drawWrappedText(
    financialRedacted
      ? `Total Findings: ${totalFindingsCount} | Financial amounts redacted per active disclosure profile.`
      : `Total Reported Loss: ZAR ${totalReportedZar.toLocaleString('en-ZA')}  |  Total Verified Loss: ZAR ${totalVerifiedZar.toLocaleString('en-ZA')}  |  Total Recovered: ZAR ${totalRecoveredZar.toLocaleString('en-ZA')}  |  Total Documented Findings: ${totalFindingsCount}`,
    8.2,
    [51, 65, 85]
  );

  // Index of Bundled Investigations
  drawSectionHeading('3. Index of Bundled Investigations');
  ensureSpace(10);
  doc.setFillColor(11, 25, 44);
  doc.rect(marginX, cursorY, contentWidth, 6.5, 'F');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(7.4);
  doc.setTextColor(255, 255, 255);
  doc.text('CASE REF', marginX + 2, cursorY + 4.5);
  doc.text('INVESTIGATION TITLE', marginX + 38, cursorY + 4.5);
  doc.text('SEV / STAGE', marginX + 105, cursorY + 4.5);
  doc.text('SAPS CAS', marginX + 135, cursorY + 4.5);
  doc.text('EV / IOC', marginX + 162, cursorY + 4.5);
  cursorY += 6.5;

  cleanCases.forEach((entry, idx) => {
    ensureSpace(8);
    if (idx % 2 === 1) {
      doc.setFillColor(248, 250, 252);
      doc.rect(marginX, cursorY, contentWidth, 7, 'F');
    }
    doc.setDrawColor(226, 232, 240);
    doc.line(marginX, cursorY + 7, marginX + contentWidth, cursorY + 7);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.3);
    doc.setTextColor(8, 145, 178);
    doc.text(String(entry.investigation.case_ref || '').slice(0, 22), marginX + 2, cursorY + 4.7);
    doc.setFont('helvetica', 'normal');
    doc.setTextColor(15, 23, 42);
    doc.text(String(entry.investigation.title || '').slice(0, 38), marginX + 38, cursorY + 4.7);
    doc.setTextColor(71, 85, 105);
    doc.text(
      `${entry.investigation.severity || 'MED'} / ${String(entry.investigation.status || '').slice(0, 10)}`,
      marginX + 105,
      cursorY + 4.7
    );
    doc.text(String(entry.investigation.saps_cas_number || 'Pending').slice(0, 16), marginX + 135, cursorY + 4.7);
    const iocCount = entry.entities.filter((e) => e.entity_type !== 'investigation').length;
    doc.text(`${entry.evidence.length} / ${iocCount}`, marginX + 162, cursorY + 4.7);
    cursorY += 7;
  });
  cursorY += 5;

  // Cross-Case Shared Indicators (Syndicate Overlap Matrix)
  if (input.sharedIndicators.length > 0) {
    drawSectionHeading('4. Cross-Case Shared Indicators (Overlap Matrix)');
    drawWrappedText(
      'The following indicators appear across multiple investigations bundled in this referral package. Overlap indicates shared technical or contact artifacts for SAPS corroboration and does not independently establish criminal attribution.',
      7.8,
      [71, 85, 85]
    );
    for (const sh of input.sharedIndicators.slice(0, 25)) {
      const displayVal =
        input.blurPersonalInfo || input.redaction.mask_victim_contact
          ? maskSensitiveValue(sh.value, sh.entity_type)
          : sh.value;
      drawWrappedText(
        `• [${sh.entity_type.toUpperCase()}] ${displayVal}  —  Linked Cases (${sh.case_refs.length}): ${sh.case_refs.join(', ')}`,
        8,
        [15, 23, 42]
      );
    }
  }

  // =========================================================================
  // INDIVIDUAL CASE DOSSIER SECTIONS (NEW PAGE PER INVESTIGATION)
  // =========================================================================
  cleanCases.forEach((entry, caseIndex) => {
    const inv = entry.investigation;
    doc.addPage();
    drawSaStripe(0);

    // Case Header Band
    doc.setFillColor(15, 41, 66);
    doc.rect(0, 1.5, pageWidth, 24, 'F');
    doc.setTextColor(34, 211, 238);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8);
    doc.text(
      `CASE DOSSIER ${caseIndex + 1} OF ${cleanCases.length}   |   ${inv.case_ref}   |   SEVERITY: ${inv.severity || 'MEDIUM'}`,
      marginX,
      10
    );
    doc.setTextColor(255, 255, 255);
    doc.setFontSize(12.5);
    doc.text(String(inv.title || inv.case_ref).slice(0, 74), marginX, 18.5);
    cursorY = 32;

    // Case Metadata & Executive Summary
    drawSectionHeading(`Case ${caseIndex + 1}.1 — Overview & Financial Impact`);
    const caseMeta = [
      `Case Reference: ${inv.case_ref}  |  Classification: ${inv.classification || 'OTHER'}  |  Status: ${inv.status}  |  Priority: ${inv.priority || 'P2'}`,
      `Lead Investigator: ${entry.leadInvestigatorName}  |  SAPS CAS: ${inv.saps_cas_number || 'Not Yet Registered'}  |  Created: ${String(inv.created_at || '').slice(0, 10)}`,
      inv._financial_redacted
        ? 'Financial Impact: [REDACTED PER DISCLOSURE PROFILE]'
        : `Financial Impact: Reported ZAR ${Number(inv.reported_loss_zar || 0).toLocaleString('en-ZA')}  |  Verified ZAR ${Number(inv.verified_loss_zar || 0).toLocaleString('en-ZA')}  |  Recovered ZAR ${Number(inv.recovered_funds_zar || 0).toLocaleString('en-ZA')}`,
      inv.suspected_offence ? `Suspected Offence: ${inv.suspected_offence}` : '',
    ].filter(Boolean);
    for (const line of caseMeta) {
      drawWrappedText(line, 8.2, [30, 41, 59]);
    }
    if (inv.summary) {
      drawWrappedText(`Executive Summary: ${inv.summary}`, 8.3, [15, 23, 42]);
    }
    if (inv.incident_description && inv.incident_description !== inv.summary) {
      drawWrappedText(`Incident Narrative: ${inv.incident_description}`, 8.1, [51, 65, 85]);
    }

    // Verified Findings
    drawSectionHeading(`Case ${caseIndex + 1}.2 — Documented Findings (${entry.findings.length})`);
    if (entry.findings.length === 0) {
      drawWrappedText('No formal investigative findings have been recorded for this case yet.', 8, [100, 116, 139]);
    } else {
      for (const f of entry.findings.slice(0, 20)) {
        drawWrappedText(
          `[${f.classification || 'OBSERVATION'} | ${f.confidence_level || 'MEDIUM'}] ${f.finding_ref || ''} — ${f.title}`,
          8.3,
          [11, 25, 44],
          true
        );
        if (f.description) {
          drawWrappedText(f.description, 8, [51, 65, 85]);
        }
      }
    }

    // Entities & Indicators of Compromise
    const iocs = entry.entities.filter((e) => e.entity_type !== 'investigation');
    drawSectionHeading(`Case ${caseIndex + 1}.3 — Entities & Indicators of Compromise (${iocs.length})`);
    if (iocs.length === 0) {
      drawWrappedText('No indicators recorded for this investigation.', 8, [100, 116, 139]);
    } else {
      for (const e of iocs.slice(0, 35)) {
        const typeLabel = ENTITY_TYPE_CATALOG[e.entity_type as keyof typeof ENTITY_TYPE_CATALOG]?.label || e.entity_type;
        drawWrappedText(
          `• [${typeLabel}] ${e.label}: ${e.value}  (Confidence: ${e.confidence_level || 'UNVERIFIED'}${e.verification_status ? `, ${e.verification_status}` : ''})`,
          8,
          [15, 23, 42]
        );
      }
      if (iocs.length > 35) {
        drawWrappedText(`... and ${iocs.length - 35} additional indicator(s) recorded in the case workspace.`, 7.8, [100, 116, 139]);
      }
    }

    // SHA-256 Approved Digital Evidence Register
    drawSectionHeading(`Case ${caseIndex + 1}.4 — Law-Enforcement Approved Evidence Register (${entry.evidence.length})`);
    if (entry.evidence.length === 0) {
      drawWrappedText('No evidence artifacts currently marked Approved for Law Enforcement disclosure.', 8, [100, 116, 139]);
    } else {
      for (const ev of entry.evidence.slice(0, 30)) {
        drawWrappedText(
          `${ev.evidence_ref || ev.id}  |  ${ev.title} (${ev.category || 'ARTIFACT'} · ${ev.file_name || 'N/A'})`,
          8.2,
          [11, 25, 44],
          true
        );
        drawWrappedText(
          `SHA-256: ${ev.sha256_hash || 'UNHASHED'}  |  Collected: ${String(ev.collected_at || '').slice(0, 19).replace('T', ' ')} UTC`,
          7.4,
          [71, 85, 105]
        );
      }
    }

    // Key Chronological Timeline Excerpt
    if (entry.timeline.length > 0) {
      drawSectionHeading(`Case ${caseIndex + 1}.5 — Chronological Investigation Timeline (${entry.timeline.length})`);
      for (const t of entry.timeline.slice(0, 15)) {
        drawWrappedText(
          `${String(t.event_timestamp || '').slice(0, 19).replace('T', ' ')} UTC  [${t.lane || 'EVENT'}]  ${t.title}${t.description ? ` — ${t.description}` : ''}`,
          7.8,
          [30, 41, 59]
        );
      }
    }

    // Existing SAPS Referrals & Takedowns
    if (entry.referrals.length > 0 || entry.takedowns.length > 0) {
      drawSectionHeading(`Case ${caseIndex + 1}.6 — Referrals & Takedown Actions`);
      for (const r of entry.referrals.slice(0, 10)) {
        drawWrappedText(
          `• Referral [${r.agency || 'SAPS'}]: ${r.station_or_unit || 'Unit pending'} | CAS: ${r.saps_cas_number || 'Pending'} | Status: ${r.status || 'DRAFT'}`,
          7.9,
          [15, 23, 42]
        );
      }
      for (const td of entry.takedowns.slice(0, 10)) {
        drawWrappedText(
          `• Takedown [${td.provider_name || td.recipient_category}]: ${td.target_indicator || ''} — Status: ${td.status || 'PENDING'}`,
          7.9,
          [51, 65, 85]
        );
      }
    }
  });

  // Stamp running institutional footer on every page
  const totalPages = doc.getNumberOfPages();
  for (let p = 1; p <= totalPages; p++) {
    doc.setPage(p);
    doc.setDrawColor(203, 213, 225);
    doc.setLineWidth(0.2);
    doc.line(marginX, pageHeight - 13, pageWidth - marginX, pageHeight - 13);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.2);
    doc.setTextColor(100, 116, 139);
    doc.text(
      `SA Shield NPO Investigator  |  SAPS Referral Package ${input.packageRef}  |  Confidential — POPIA Controlled`,
      marginX,
      pageHeight - 8.5
    );
    doc.text(`Page ${p} of ${totalPages}`, pageWidth - marginX, pageHeight - 8.5, { align: 'right' });
  }

  const buffer = Buffer.from(doc.output('arraybuffer'));
  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
  const stamp = input.generatedAt.slice(0, 10);
  const filename = `SA_Shield_SAPS_Referral_Package_${input.packageRef}_${stamp}.pdf`;

  return { buffer, sha256, filename };
}


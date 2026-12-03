import type { Request } from 'express';
import { db } from './db';

export interface ActiveUser {
  id: string;
  full_name: string;
  role: 'LEAD_INVESTIGATOR' | 'SENIOR_REVIEWER' | 'JUNIOR_ANALYST' | 'ADMIN';
  email: string;
  badge_number: string;
  can_view_sensitive: boolean;
  can_approve_disclosures: boolean;
  clearance_level: 'STANDARD' | 'RESTRICTED';
}

export function getActiveUser(req: Request): ActiveUser {
  const requestedId = (req.headers['x-investigator-id'] as string) || 'usr-lead';
  const row = db.prepare('SELECT * FROM users WHERE id = ?').get(requestedId) as
    | {
        id: string;
        full_name: string;
        role: ActiveUser['role'];
        email: string;
        badge_number: string;
        can_view_sensitive: number;
        can_approve_disclosures: number;
        clearance_level: ActiveUser['clearance_level'];
      }
    | undefined;

  const fallback =
    row ??
    (db.prepare('SELECT * FROM users WHERE id = ?').get('usr-lead') as {
      id: string;
      full_name: string;
      role: ActiveUser['role'];
      email: string;
      badge_number: string;
      can_view_sensitive: number;
      can_approve_disclosures: number;
      clearance_level: ActiveUser['clearance_level'];
    });

  return {
    ...fallback,
    can_view_sensitive: Boolean(fallback.can_view_sensitive),
    can_approve_disclosures: Boolean(fallback.can_approve_disclosures),
  };
}

export function shouldRevealSensitive(req: Request, user: ActiveUser): boolean {
  if (!user.can_view_sensitive) return false;
  return req.headers['x-reveal-sensitive'] === 'true' || req.query.reveal === 'true';
}

export function canAccessInvestigation(user: ActiveUser, inv: { access_level: string; authorized_user_ids: string }): boolean {
  if (user.role === 'ADMIN') return true;
  if (inv.access_level !== 'RESTRICTED') return true;
  if (user.clearance_level !== 'RESTRICTED') return false;
  try {
    const allowed: string[] = JSON.parse(inv.authorized_user_ids || '[]');
    return allowed.includes(user.id);
  } catch {
    return false;
  }
}

export function getAuthorizedInvestigationIds(user: ActiveUser): string[] {
  const rows = db
    .prepare('SELECT id, access_level, authorized_user_ids FROM investigations')
    .all() as { id: string; access_level: string; authorized_user_ids: string }[];
  return rows.filter((r) => canAccessInvestigation(user, r)).map((r) => r.id);
}

export function maskSensitiveValue(value: string, entityType: string): string {
  if (!value) return '[REDACTED]';
  if (entityType === 'victim') return '[REDACTED VICTIM IDENTITY — POPIA PROTECTED]';
  if (entityType === 'bank_account') {
    const digits = value.replace(/[^0-9]/g, '');
    const tail = digits.length >= 4 ? digits.slice(-4) : 'XXXX';
    return `[REDACTED ACCOUNT ••••${tail}]`;
  }
  if (entityType === 'telephone_number' || entityType === 'whatsapp_account' || entityType === 'telegram_account') {
    const cleaned = value.trim();
    if (cleaned.length > 6) {
      return `${cleaned.slice(0, 4)} •••• ${cleaned.slice(-2)}`;
    }
    return '[REDACTED NUMBER]';
  }
  if (entityType === 'email_address') {
    const parts = value.split('@');
    if (parts.length === 2) {
      return `${parts[0].slice(0, 2)}***@${parts[1]}`;
    }
    return '[REDACTED EMAIL]';
  }
  if (entityType === 'ip_address') {
    const cleaned = value.trim();
    if (cleaned.includes('.')) {
      const octets = cleaned.split('.');
      if (octets.length === 4) return `${octets[0]}.${octets[1]}.•••.•••`;
    }
    if (cleaned.includes(':')) {
      return `${cleaned.slice(0, 6)}:••••:••••`;
    }
    return '[REDACTED IP]';
  }
  if (entityType === 'crypto_wallet') {
    const cleaned = value.trim();
    if (cleaned.length > 10) {
      return `${cleaned.slice(0, 6)}••••${cleaned.slice(-4)}`;
    }
    return '[REDACTED WALLET]';
  }
  return '[REDACTED — AUTHORISED VIEW REQUIRED]';
}

export function normalizeIndicatorValue(value: string, entityType: string): string {
  const trimmed = String(value || '').trim();
  if (!trimmed) return '';
  if (entityType === 'domain' || entityType === 'subdomain' || entityType === 'nameserver' || entityType === 'email_address') {
    return trimmed.toLowerCase().replace(/\.$/, '');
  }
  if (entityType === 'url') {
    try {
      const u = new URL(trimmed);
      u.hostname = u.hostname.toLowerCase();
      return u.toString();
    } catch {
      return trimmed;
    }
  }
  if (entityType === 'telephone_number' || entityType === 'whatsapp_account') {
    const compact = trimmed.replace(/[\s()-]/g, '');
    if (/^0[1-9]\d{8}$/.test(compact)) {
      return `+27${compact.slice(1)}`;
    }
    return compact;
  }
  if (entityType === 'ip_address') {
    return trimmed.toLowerCase();
  }
  if (entityType === 'bank_account') {
    return trimmed.replace(/[\s-]/g, '');
  }
  return trimmed;
}

export function sanitizeInvestigationForUser<T extends Record<string, any>>(inv: T, revealSensitive: boolean): T {
  if (revealSensitive) return inv;
  return {
    ...inv,
    victim_name: inv.victim_name ? '[MASKED — POPIA PROTECTED]' : '',
    victim_contact: inv.victim_contact ? '[MASKED — POPIA PROTECTED]' : '',
    victim_statement: inv.victim_statement
      ? '[SENSITIVE VICTIM STATEMENT MASKED — ENABLE AUTHORISED REVEAL TO VIEW]'
      : '',
  };
}

export function sanitizeEntityForUser(entity: Record<string, any>, revealSensitive: boolean) {
  const isSensitive = Boolean(entity.is_sensitive);
  const masked = isSensitive && !revealSensitive;
  const rawNorm = entity.normalized_value || normalizeIndicatorValue(entity.value, entity.entity_type);
  return {
    id: entity.id,
    investigation_id: entity.investigation_id,
    entity_type: entity.entity_type,
    label: masked && entity.entity_type === 'victim' ? 'Victim [Protected]' : entity.label,
    value: masked ? maskSensitiveValue(entity.value, entity.entity_type) : entity.value,
    normalized_value: masked ? maskSensitiveValue(rawNorm, entity.entity_type) : rawNorm,
    is_sensitive: isSensitive,
    is_masked: masked,
    confidence_level: entity.confidence_level,
    verification_status: entity.verification_status,
    tree_branch: entity.tree_branch,
    cluster_group: entity.cluster_group,
    tags: safeJsonParse(entity.tags_json, []),
    notes: entity.notes,
    metadata: masked ? { redacted: true } : safeJsonParse(entity.metadata_json, {}),
    first_observed_at: entity.first_observed_at || entity.created_at,
    last_observed_at: entity.last_observed_at || entity.created_at,
    source: entity.source || 'Investigator entry',
    is_watchlisted: Boolean(entity.is_watchlisted),
    pos_x: entity.pos_x,
    pos_y: entity.pos_y,
    created_by: entity.created_by,
    created_at: entity.created_at,
  };
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const clean = ip.trim().toLowerCase();
  // IPv4 checks
  const ipv4Match = clean.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const [a, b, c, d] = ipv4Match.slice(1).map(Number);
    if ([a, b, c, d].some((n) => n < 0 || n > 255)) return true;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8 RFC1918
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF / TEST-NET-1
    if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
    if (a === 198 && (b === 18 || b === 19)) return true; // benchmark
    if (a >= 224) return true; // multicast & reserved
    return false;
  }
  // IPv6 checks
  if (clean.includes(':')) {
    if (clean === '::' || clean === '::1') return true;
    if (clean.startsWith('fc') || clean.startsWith('fd')) return true; // ULA fc00::/7
    if (clean.startsWith('fe8') || clean.startsWith('fe9') || clean.startsWith('fea') || clean.startsWith('feb')) return true; // link-local fe80::/10
    if (clean.startsWith('ff')) return true; // multicast
    if (clean.startsWith('::ffff:')) {
      return isPrivateOrReservedIp(clean.replace('::ffff:', ''));
    }
    return false;
  }
  return true;
}

export function validatePublicTarget(rawTarget: string, kind: 'domain' | 'ip' | 'url' | 'wallet'): { valid: boolean; normalized: string; reason?: string } {
  const trimmed = String(rawTarget || '').trim();
  if (!trimmed || trimmed.length > 512) {
    return { valid: false, normalized: '', reason: 'Target indicator is empty or exceeds length limits.' };
  }

  if (kind === 'wallet') {
    if (!/^[a-zA-Z0-9]{20,90}$/.test(trimmed)) {
      return { valid: false, normalized: '', reason: 'Invalid cryptocurrency wallet address syntax.' };
    }
    return { valid: true, normalized: trimmed };
  }

  if (kind === 'ip') {
    const isV4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(trimmed);
    const isV6 = /^[0-9a-fA-F:]+$/.test(trimmed) && trimmed.includes(':');
    if (!isV4 && !isV6) {
      return { valid: false, normalized: '', reason: 'Target is not a valid IPv4 or IPv6 address.' };
    }
    if (isPrivateOrReservedIp(trimmed)) {
      return { valid: false, normalized: '', reason: 'SSRF protection: Private, loopback, link-local, or cloud metadata IP addresses cannot be queried.' };
    }
    return { valid: true, normalized: trimmed.toLowerCase() };
  }

  let hostname = trimmed.toLowerCase();
  if (kind === 'url') {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return { valid: false, normalized: '', reason: 'Only http:// and https:// URLs are permitted.' };
      }
      hostname = parsed.hostname.toLowerCase();
    } catch {
      return { valid: false, normalized: '', reason: 'Malformed URL.' };
    }
  } else {
    hostname = hostname.replace(/^https?:\/\//, '').split('/')[0].split(':')[0].replace(/\.$/, '');
  }

  if (
    !hostname ||
    hostname === 'localhost' ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.arpa') ||
    hostname === 'metadata.google.internal'
  ) {
    return { valid: false, normalized: '', reason: 'SSRF protection: Internal, localhost, or reserved hostnames are blocked.' };
  }

  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(hostname) || hostname.includes(':')) {
    if (isPrivateOrReservedIp(hostname)) {
      return { valid: false, normalized: '', reason: 'SSRF protection: Private/reserved IP literal blocked.' };
    }
  } else if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/.test(hostname)) {
    return { valid: false, normalized: '', reason: 'Invalid public domain name format.' };
  }

  return { valid: true, normalized: kind === 'url' ? trimmed : hostname };
}

export function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}


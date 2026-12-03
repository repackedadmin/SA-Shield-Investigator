import crypto from 'crypto';
import dns from 'dns/promises';
import { appendAuditLog, db } from './db';
import { ActiveUser, isPrivateOrReservedIp, normalizeIndicatorValue, safeJsonParse, validatePublicTarget } from './security';

export type EnrichmentProviderCode =
  | 'dns'
  | 'rdap'
  | 'asn'
  | 'crt_sh'
  | 'blockchain'
  | 'virustotal'
  | 'urlscan'
  | 'abuseipdb'
  | 'shodan'
  | 'censys'
  | 'google_webrisk';

export interface ExtractedIndicatorCandidate {
  entity_type: string;
  label: string;
  value: string;
  relationship_type: string;
  tree_branch: string;
  confidence_level: 'HIGH' | 'MEDIUM' | 'LOW';
  notes: string;
}

export interface ProviderStatusInfo {
  code: EnrichmentProviderCode;
  name: string;
  category: 'Core Passive' | 'Threat Intelligence' | 'Blockchain';
  configured: boolean;
  requiresKey: boolean;
  envVars: string[];
  supportedEntityTypes: string[];
  description: string;
}

export function getEnrichmentProvidersStatus(): ProviderStatusInfo[] {
  return [
    {
      code: 'dns',
      name: 'Live DNS Records (A, AAAA, NS, MX, TXT, CNAME)',
      category: 'Core Passive',
      configured: true,
      requiresKey: false,
      envVars: [],
      supportedEntityTypes: ['domain', 'subdomain', 'url'],
      description: 'Resolves public authoritative DNS records directly from the server with SSRF/private-IP filtering.',
    },
    {
      code: 'rdap',
      name: 'RDAP Domain & IP Registration',
      category: 'Core Passive',
      configured: true,
      requiresKey: false,
      envVars: [],
      supportedEntityTypes: ['domain', 'subdomain', 'ip_address', 'url'],
      description: 'Queries IANA-bootstrapped RDAP (rdap.org) for registrar, registration/expiry dates, nameservers, and IP allocation.',
    },
    {
      code: 'asn',
      name: 'ASN & Hosting Network Intelligence',
      category: 'Core Passive',
      configured: true,
      requiresKey: false,
      envVars: [],
      supportedEntityTypes: ['ip_address', 'domain', 'subdomain'],
      description: 'Maps public IPv4/IPv6 addresses to Autonomous System Numbers (ASN), BGP prefixes, and hosting organisations via Team Cymru DNS & RDAP.',
    },
    {
      code: 'crt_sh',
      name: 'Certificate Transparency Logs (crt.sh)',
      category: 'Core Passive',
      configured: true,
      requiresKey: false,
      envVars: [],
      supportedEntityTypes: ['domain', 'subdomain'],
      description: 'Queries public Certificate Transparency logs for TLS certificates, issuers, validity windows, and associated SAN subdomains.',
    },
    {
      code: 'blockchain',
      name: 'Public Blockchain Explorer (BTC / ETH)',
      category: 'Blockchain',
      configured: true,
      requiresKey: false,
      envVars: ['ETHERSCAN_API_KEY'],
      supportedEntityTypes: ['crypto_wallet'],
      description: 'Queries Blockstream public API for Bitcoin addresses (no key needed) and Etherscan for Ethereum addresses when ETHERSCAN_API_KEY is configured.',
    },
    {
      code: 'virustotal',
      name: 'VirusTotal Intelligence (Passive Lookup)',
      category: 'Threat Intelligence',
      configured: Boolean(process.env.VIRUSTOTAL_API_KEY),
      requiresKey: true,
      envVars: ['VIRUSTOTAL_API_KEY'],
      supportedEntityTypes: ['domain', 'subdomain', 'ip_address', 'url'],
      description: 'Retrieves existing VirusTotal reputation and passive DNS metadata without uploading private evidence.',
    },
    {
      code: 'urlscan',
      name: 'URLScan.io Existing Scan Search (Read-Only)',
      category: 'Threat Intelligence',
      configured: Boolean(process.env.URLSCAN_API_KEY),
      requiresKey: true,
      envVars: ['URLSCAN_API_KEY'],
      supportedEntityTypes: ['domain', 'subdomain', 'ip_address', 'url'],
      description: 'Searches existing public URLScan.io records only; never automatically submits private or unapproved URLs.',
    },
    {
      code: 'abuseipdb',
      name: 'AbuseIPDB IP Reputation',
      category: 'Threat Intelligence',
      configured: Boolean(process.env.ABUSEIPDB_API_KEY),
      requiresKey: true,
      envVars: ['ABUSEIPDB_API_KEY'],
      supportedEntityTypes: ['ip_address'],
      description: 'Retrieves abuse confidence score, ISP, country, and report count for public IP addresses.',
    },
    {
      code: 'shodan',
      name: 'Shodan Host Intelligence',
      category: 'Threat Intelligence',
      configured: Boolean(process.env.SHODAN_API_KEY),
      requiresKey: true,
      envVars: ['SHODAN_API_KEY'],
      supportedEntityTypes: ['ip_address'],
      description: 'Retrieves passive host ports, organisation, ASN, and service banners indexed by Shodan.',
    },
    {
      code: 'censys',
      name: 'Censys Host & Certificate Search',
      category: 'Threat Intelligence',
      configured: Boolean(process.env.CENSYS_API_ID && process.env.CENSYS_API_SECRET),
      requiresKey: true,
      envVars: ['CENSYS_API_ID', 'CENSYS_API_SECRET'],
      supportedEntityTypes: ['ip_address', 'domain'],
      description: 'Queries Censys Search API v2 for host services, TLS certificates, and autonomous system details.',
    },
    {
      code: 'google_webrisk',
      name: 'Google Web Risk URI Lookup',
      category: 'Threat Intelligence',
      configured: Boolean(process.env.GOOGLE_WEBRISK_API_KEY),
      requiresKey: true,
      envVars: ['GOOGLE_WEBRISK_API_KEY'],
      supportedEntityTypes: ['url', 'domain', 'subdomain'],
      description: 'Checks URIs against Google Web Risk social engineering and malware threat lists.',
    },
  ];
}

function extractHostname(raw: string): string {
  const s = raw.trim();
  if (/^https?:\/\//i.test(s)) {
    try {
      return new URL(s).hostname.toLowerCase().replace(/\.$/, '');
    } catch {
      return s.toLowerCase();
    }
  }
  return s.split('/')[0].split(':')[0].toLowerCase().replace(/\.$/, '');
}

async function safeFetchJson(url: string, headers: Record<string, string> = {}, timeoutMs = 8500): Promise<{ ok: boolean; status: number; data: any; error?: string }> {
  try {
    const res = await fetch(url, {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        'User-Agent': 'SA-Shield-Investigator/1.0 (Passive-Intelligence-Lookup)',
        ...headers,
      },
      redirect: 'follow',
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    let data: any = null;
    try {
      data = JSON.parse(text);
    } catch {
      data = { raw_text: text.slice(0, 1200) };
    }
    if (!res.ok) {
      return { ok: false, status: res.status, data, error: `HTTP ${res.status} from upstream provider` };
    }
    return { ok: true, status: res.status, data };
  } catch (err: any) {
    return { ok: false, status: 0, data: null, error: err?.message || 'Upstream network request timed out or failed.' };
  }
}

export async function runPassiveEnrichment(params: {
  investigationId: string;
  entityId?: string | null;
  provider: EnrichmentProviderCode;
  query: string;
  user: ActiveUser;
}) {
  const { investigationId, entityId, provider, user } = params;
  const rawQuery = String(params.query || '').trim();
  const id = `enr-${crypto.randomUUID().slice(0, 8)}`;
  const retrievedAt = new Date().toISOString();

  const saveRecord = (rec: {
    status: 'COMPLETED' | 'NOT_CONFIGURED' | 'BLOCKED' | 'ERROR';
    normalizedQuery: string;
    rawSubset: any;
    extracted: ExtractedIndicatorCandidate[];
    confidence: 'HIGH' | 'MEDIUM' | 'LOW';
    sourceRef: string;
    errorMessage?: string | null;
  }) => {
    db.prepare(
      `INSERT INTO enrichment_records (
        id, investigation_id, entity_id, provider, query, status, retrieved_at,
        raw_subset_json, extracted_json, confidence_level, source_reference, investigator_id, error_message
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      id,
      investigationId,
      entityId || null,
      provider,
      rec.normalizedQuery || rawQuery,
      rec.status,
      retrievedAt,
      JSON.stringify(rec.rawSubset ?? {}),
      JSON.stringify(rec.extracted ?? []),
      rec.confidence,
      rec.sourceRef,
      user.id,
      rec.errorMessage || null
    );

    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'INTELLIGENCE_ENRICHMENT_EXECUTED',
      targetType: entityId ? 'ENTITY' : 'INVESTIGATION',
      targetId: entityId || investigationId,
      investigationId,
      details: `Passive ${provider.toUpperCase()} enrichment on "${rec.normalizedQuery || rawQuery}" -> ${rec.status} (${rec.extracted.length} extracted indicator(s)).`,
    });

    return {
      id,
      investigation_id: investigationId,
      entity_id: entityId || null,
      provider,
      query: rec.normalizedQuery || rawQuery,
      status: rec.status,
      retrieved_at: retrievedAt,
      raw_subset: rec.rawSubset ?? {},
      extracted: rec.extracted ?? [],
      confidence_level: rec.confidence,
      source_reference: rec.sourceRef,
      investigator_id: user.id,
      investigator_name: user.full_name,
      error_message: rec.errorMessage || null,
    };
  };

  // Validate target against SSRF / private IP / internal hostnames
  const isIpLiteral = /^(\d{1,3}\.){3}\d{1,3}$/.test(rawQuery) || (rawQuery.includes(':') && !rawQuery.includes('://'));
  const targetKind: 'domain' | 'ip' | 'url' | 'wallet' =
    provider === 'blockchain'
      ? 'wallet'
      : isIpLiteral || provider === 'abuseipdb' || provider === 'shodan'
      ? 'ip'
      : provider === 'google_webrisk' && /^https?:\/\//i.test(rawQuery)
      ? 'url'
      : 'domain';

  const check = validatePublicTarget(rawQuery, targetKind);
  if (!check.valid) {
    return saveRecord({
      status: 'BLOCKED',
      normalizedQuery: rawQuery,
      rawSubset: { blocked_reason: check.reason },
      extracted: [],
      confidence: 'LOW',
      sourceRef: 'SA Shield SSRF Guard',
      errorMessage: check.reason || 'Blocked target.',
    });
  }

  const target = check.normalized;

  // 1. LIVE DNS LOOKUP
  if (provider === 'dns') {
    const host = extractHostname(target);
    const [a, aaaa, ns, mx, txt, cname] = await Promise.all([
      dns.resolve4(host).catch(() => [] as string[]),
      dns.resolve6(host).catch(() => [] as string[]),
      dns.resolveNs(host).catch(() => [] as string[]),
      dns.resolveMx(host).catch(() => [] as { exchange: string; priority: number }[]),
      dns.resolveTxt(host).catch(() => [] as string[][]),
      dns.resolveCname(host).catch(() => [] as string[]),
    ]);

    const extracted: ExtractedIndicatorCandidate[] = [];
    for (const ip of [...a, ...aaaa]) {
      if (isPrivateOrReservedIp(ip)) continue;
      extracted.push({
        entity_type: 'ip_address',
        label: `Resolved IP (${ip})`,
        value: ip,
        relationship_type: 'RESOLVES_TO',
        tree_branch: 'Malicious Infrastructure',
        confidence_level: 'HIGH',
        notes: `Resolved via live DNS A/AAAA query for ${host} at ${retrievedAt}.`,
      });
    }
    for (const nameserver of ns) {
      extracted.push({
        entity_type: 'nameserver',
        label: nameserver.toLowerCase(),
        value: nameserver.toLowerCase(),
        relationship_type: 'ASSOCIATED_WITH',
        tree_branch: 'Malicious Infrastructure',
        confidence_level: 'HIGH',
        notes: `Authoritative NS record for ${host} retrieved at ${retrievedAt}.`,
      });
    }
    for (const m of mx) {
      extracted.push({
        entity_type: 'dns_record',
        label: `MX ${m.priority} ${m.exchange}`,
        value: `MX ${m.priority} ${m.exchange.toLowerCase()}`,
        relationship_type: 'ASSOCIATED_WITH',
        tree_branch: 'Malicious Infrastructure',
        confidence_level: 'HIGH',
        notes: `DNS MX record for ${host}.`,
      });
    }
    for (const t of txt.slice(0, 6)) {
      const joined = t.join('');
      if (joined.trim()) {
        extracted.push({
          entity_type: 'dns_record',
          label: `TXT (${joined.slice(0, 36)}${joined.length > 36 ? '...' : ''})`,
          value: `TXT: ${joined}`,
          relationship_type: 'ASSOCIATED_WITH',
          tree_branch: 'Malicious Infrastructure',
          confidence_level: 'HIGH',
          notes: `DNS TXT record for ${host}.`,
        });
      }
    }
    for (const c of cname) {
      extracted.push({
        entity_type: 'dns_record',
        label: `CNAME ${c.toLowerCase()}`,
        value: `CNAME: ${c.toLowerCase()}`,
        relationship_type: 'REDIRECTS_TO',
        tree_branch: 'Malicious Infrastructure',
        confidence_level: 'HIGH',
        notes: `DNS CNAME record for ${host}.`,
      });
    }

    const total = a.length + aaaa.length + ns.length + mx.length + txt.length + cname.length;
    return saveRecord({
      status: 'COMPLETED',
      normalizedQuery: host,
      rawSubset: { host, A: a, AAAA: aaaa, NS: ns, MX: mx, TXT: txt.map((x) => x.join('')), CNAME: cname },
      extracted,
      confidence: total > 0 ? 'HIGH' : 'LOW',
      sourceRef: `Live System DNS Resolver (${host})`,
      errorMessage: total === 0 ? 'No public DNS records returned (domain may be NXDOMAIN, suspended, or sinkholed).' : null,
    });
  }

  // 2. LIVE RDAP LOOKUP (Domain or IP)
  if (provider === 'rdap') {
    const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(target) || target.includes(':');
    const url = isIp
      ? `https://rdap.org/ip/${encodeURIComponent(target)}`
      : `https://rdap.org/domain/${encodeURIComponent(extractHostname(target))}`;

    const res = await safeFetchJson(url);
    if (!res.ok) {
      return saveRecord({
        status: 'ERROR',
        normalizedQuery: target,
        rawSubset: res.data || {},
        extracted: [],
        confidence: 'LOW',
        sourceRef: url,
        errorMessage: res.error || 'RDAP server returned an error or record was not found.',
      });
    }

    const d = res.data || {};
    const extracted: ExtractedIndicatorCandidate[] = [];
    const events: Record<string, string> = {};
    for (const ev of Array.isArray(d.events) ? d.events : []) {
      if (ev.eventAction && ev.eventDate) events[ev.eventAction] = ev.eventDate;
    }

    // Parse registrar / organisation entities
    let registrarName = '';
    for (const ent of Array.isArray(d.entities) ? d.entities : []) {
      const roles: string[] = Array.isArray(ent.roles) ? ent.roles : [];
      const vcard = Array.isArray(ent.vcardArray?.[1]) ? ent.vcardArray[1] : [];
      const fnEntry = vcard.find((row: any) => Array.isArray(row) && row[0] === 'fn');
      const orgName = fnEntry?.[3] || ent.handle || '';
      if (roles.includes('registrar') && orgName) {
        registrarName = String(orgName);
        extracted.push({
          entity_type: 'registrar',
          label: registrarName,
          value: registrarName,
          relationship_type: 'REGISTERED_THROUGH',
          tree_branch: 'Malicious Infrastructure',
          confidence_level: 'HIGH',
          notes: `RDAP registrar record retrieved at ${retrievedAt}. Registration: ${events.registration || 'N/A'}, Expiration: ${events.expiration || 'N/A'}.`,
        });
      } else if (isIp && orgName && (roles.includes('registrant') || roles.includes('technical') || roles.includes('abuse'))) {
        extracted.push({
          entity_type: 'hosting_provider',
          label: String(orgName),
          value: String(orgName),
          relationship_type: 'HOSTED_BY',
          tree_branch: 'Malicious Infrastructure',
          confidence_level: 'HIGH',
          notes: `RDAP IP allocation entity (${roles.join(', ')}) for ${target}.`,
        });
      }
    }

    if (isIp && d.name && !extracted.some((x) => x.entity_type === 'hosting_provider')) {
      extracted.push({
        entity_type: 'hosting_provider',
        label: String(d.name),
        value: `${d.name}${d.country ? ` (${d.country})` : ''}`,
        relationship_type: 'HOSTED_BY',
        tree_branch: 'Malicious Infrastructure',
        confidence_level: 'HIGH',
        notes: `RDAP IP network block ${d.handle || ''} (${d.startAddress || ''} - ${d.endAddress || ''}).`,
      });
    }

    for (const nsObj of Array.isArray(d.nameservers) ? d.nameservers : []) {
      if (nsObj.ldhName) {
        extracted.push({
          entity_type: 'nameserver',
          label: String(nsObj.ldhName).toLowerCase(),
          value: String(nsObj.ldhName).toLowerCase(),
          relationship_type: 'ASSOCIATED_WITH',
          tree_branch: 'Malicious Infrastructure',
          confidence_level: 'HIGH',
          notes: `Nameserver listed in RDAP registration record for ${target}.`,
        });
      }
    }

    const subset = {
      objectClassName: d.objectClassName,
      ldhName: d.ldhName,
      handle: d.handle,
      name: d.name,
      country: d.country,
      status: d.status || [],
      registrar: registrarName || null,
      events,
      nameservers: (d.nameservers || []).map((n: any) => n.ldhName).filter(Boolean),
    };

    return saveRecord({
      status: 'COMPLETED',
      normalizedQuery: target,
      rawSubset: subset,
      extracted,
      confidence: 'HIGH',
      sourceRef: url,
    });
  }

  // 3. LIVE ASN & HOSTING LOOKUP (Team Cymru DNS + RDAP IP)
  if (provider === 'asn') {
    let ipToLookup = target;
    if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(target) && !target.includes(':')) {
      const resolved = await dns.resolve4(extractHostname(target)).catch(() => [] as string[]);
      const pubIp = resolved.find((ip) => !isPrivateOrReservedIp(ip));
      if (!pubIp) {
        return saveRecord({
          status: 'ERROR',
          normalizedQuery: target,
          rawSubset: {},
          extracted: [],
          confidence: 'LOW',
          sourceRef: 'Team Cymru DNS / RDAP',
          errorMessage: `Unable to resolve a public IPv4 address for ${target} to perform ASN lookup.`,
        });
      }
      ipToLookup = pubIp;
    }

    const extracted: ExtractedIndicatorCandidate[] = [];
    const subset: Record<string, any> = { ip: ipToLookup };

    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(ipToLookup)) {
      const reversed = ipToLookup.split('.').reverse().join('.');
      const originTxt = await dns.resolveTxt(`${reversed}.origin.asn.cymru.com`).catch(() => [] as string[][]);
      if (originTxt.length > 0) {
        const line = originTxt[0].join('');
        // Format: "13335 | 104.16.0.0/13 | US | arin | 2014-03-28"
        const parts = line.split('|').map((s) => s.trim());
        const asnNum = parts[0]?.split(/\s+/)[0];
        const prefix = parts[1] || '';
        const cc = parts[2] || '';
        const registry = parts[3] || '';
        subset.cymru_origin = { asn: asnNum ? `AS${asnNum}` : null, prefix, country: cc, registry };

        if (asnNum) {
          let asName = `AS${asnNum}`;
          const asTxt = await dns.resolveTxt(`AS${asnNum}.asn.cymru.com`).catch(() => [] as string[][]);
          if (asTxt.length > 0) {
            const asParts = asTxt[0].join('').split('|').map((s) => s.trim());
            if (asParts[4]) asName = asParts[4];
            subset.cymru_as_info = { asn: `AS${asnNum}`, description: asName, country: asParts[1] || cc };
          }
          extracted.push({
            entity_type: 'autonomous_system',
            label: `AS${asnNum} (${asName.slice(0, 38)})`,
            value: `AS${asnNum}`,
            relationship_type: 'ASSOCIATED_WITH',
            tree_branch: 'Malicious Infrastructure',
            confidence_level: 'HIGH',
            notes: `BGP origin ASN for ${ipToLookup} (${prefix}, ${cc}, ${registry.toUpperCase()}): ${asName}.`,
          });
          extracted.push({
            entity_type: 'hosting_provider',
            label: asName,
            value: asName,
            relationship_type: 'HOSTED_BY',
            tree_branch: 'Malicious Infrastructure',
            confidence_level: 'HIGH',
            notes: `Network organisation associated with AS${asnNum} for IP ${ipToLookup}.`,
          });
        }
      }
    }

    return saveRecord({
      status: extracted.length > 0 ? 'COMPLETED' : 'ERROR',
      normalizedQuery: ipToLookup,
      rawSubset: subset,
      extracted,
      confidence: extracted.length > 0 ? 'HIGH' : 'LOW',
      sourceRef: `Team Cymru ASN DNS (${ipToLookup})`,
      errorMessage: extracted.length === 0 ? 'No public BGP ASN record returned for this IP address.' : null,
    });
  }

  // 4. CERTIFICATE TRANSPARENCY LOGS (crt.sh)
  if (provider === 'crt_sh') {
    const host = extractHostname(target);
    const url = `https://crt.sh/?q=${encodeURIComponent(host)}&output=json`;
    const res = await safeFetchJson(url, {}, 10000);
    if (!res.ok || !Array.isArray(res.data)) {
      return saveRecord({
        status: 'ERROR',
        normalizedQuery: host,
        rawSubset: res.data || {},
        extracted: [],
        confidence: 'LOW',
        sourceRef: url,
        errorMessage: res.error || 'crt.sh did not return a JSON certificate list (service may be rate-limiting).',
      });
    }

    const certs = res.data.slice(0, 12);
    const extracted: ExtractedIndicatorCandidate[] = [];
    const seenCerts = new Set<string>();
    const seenSubs = new Set<string>([host]);

    for (const c of certs) {
      const serial = String(c.serial_number || c.id || '');
      if (serial && !seenCerts.has(serial) && seenCerts.size < 4) {
        seenCerts.add(serial);
        extracted.push({
          entity_type: 'tls_certificate',
          label: `TLS Cert (${String(c.common_name || host).slice(0, 28)})`,
          value: `CT#${c.id} | CN=${c.common_name || host} | Issuer=${String(c.issuer_name || '').slice(0, 60)}`,
          relationship_type: 'ASSOCIATED_WITH',
          tree_branch: 'Malicious Infrastructure',
          confidence_level: 'HIGH',
          notes: `Certificate Transparency entry (not_before: ${c.not_before}, not_after: ${c.not_after}).`,
        });
      }
      const names = String(c.name_value || '')
        .split('\n')
        .map((n) => n.trim().toLowerCase().replace(/^\*\./, ''))
        .filter((n) => n && n.endsWith(host) && n !== host);
      for (const sub of names) {
        if (!seenSubs.has(sub) && seenSubs.size < 10) {
          seenSubs.add(sub);
          extracted.push({
            entity_type: 'subdomain',
            label: sub,
            value: sub,
            relationship_type: 'ASSOCIATED_WITH',
            tree_branch: 'Malicious Infrastructure',
            confidence_level: 'MEDIUM',
            notes: `Subdomain observed in Certificate Transparency SAN logs for ${host}.`,
          });
        }
      }
    }

    return saveRecord({
      status: 'COMPLETED',
      normalizedQuery: host,
      rawSubset: {
        total_returned: res.data.length,
        retained_sample: certs.slice(0, 8).map((c: any) => ({
          id: c.id,
          common_name: c.common_name,
          issuer_name: c.issuer_name,
          not_before: c.not_before,
          not_after: c.not_after,
          name_value: c.name_value,
        })),
      },
      extracted,
      confidence: certs.length > 0 ? 'HIGH' : 'LOW',
      sourceRef: url,
      errorMessage: certs.length === 0 ? 'No public Certificate Transparency entries found for this domain.' : null,
    });
  }

  // 5. PUBLIC BLOCKCHAIN EXPLORER (BTC Blockstream / ETH Etherscan)
  if (provider === 'blockchain') {
    if (/^0x[a-fA-F0-9]{40}$/.test(target)) {
      const ethKey = process.env.ETHERSCAN_API_KEY;
      if (!ethKey) {
        return saveRecord({
          status: 'NOT_CONFIGURED',
          normalizedQuery: target,
          rawSubset: { chain: 'Ethereum', required_env: 'ETHERSCAN_API_KEY' },
          extracted: [],
          confidence: 'LOW',
          sourceRef: 'Etherscan API',
          errorMessage: 'ETHERSCAN_API_KEY is not configured in server environment. Configure it in server environment variables to query Ethereum addresses.',
        });
      }
      const url = `https://api.etherscan.io/api?module=account&action=balance&address=${encodeURIComponent(target)}&tag=latest&apikey=${encodeURIComponent(ethKey)}`;
      const res = await safeFetchJson(url);
      if (!res.ok) {
        return saveRecord({ status: 'ERROR', normalizedQuery: target, rawSubset: res.data || {}, extracted: [], confidence: 'LOW', sourceRef: 'Etherscan API', errorMessage: res.error });
      }
      const balanceEth = res.data?.result ? Number(res.data.result) / 1e18 : 0;
      return saveRecord({
        status: 'COMPLETED',
        normalizedQuery: target,
        rawSubset: { chain: 'Ethereum', address: target, balance_eth: balanceEth, status: res.data?.status },
        extracted: [],
        confidence: 'HIGH',
        sourceRef: `https://etherscan.io/address/${target}`,
      });
    }

    // Default: Bitcoin public Blockstream API
    const url = `https://blockstream.info/api/address/${encodeURIComponent(target)}`;
    const res = await safeFetchJson(url);
    if (!res.ok) {
      return saveRecord({
        status: 'ERROR',
        normalizedQuery: target,
        rawSubset: res.data || {},
        extracted: [],
        confidence: 'LOW',
        sourceRef: url,
        errorMessage: res.error || 'Public Bitcoin explorer lookup failed or address format is not Bitcoin.',
      });
    }
    const stats = res.data?.chain_stats || {};
    const fundedBtc = (Number(stats.funded_txo_sum || 0) / 1e8).toFixed(8);
    const spentBtc = (Number(stats.spent_txo_sum || 0) / 1e8).toFixed(8);
    return saveRecord({
      status: 'COMPLETED',
      normalizedQuery: target,
      rawSubset: {
        chain: 'Bitcoin',
        address: target,
        tx_count: stats.tx_count ?? 0,
        total_received_btc: fundedBtc,
        total_spent_btc: spentBtc,
      },
      extracted: [],
      confidence: 'HIGH',
      sourceRef: `https://blockstream.info/address/${target}`,
    });
  }

  // 6. VIRUSTOTAL (Passive server-side API key)
  if (provider === 'virustotal') {
    const key = process.env.VIRUSTOTAL_API_KEY;
    if (!key) {
      return saveRecord({
        status: 'NOT_CONFIGURED',
        normalizedQuery: target,
        rawSubset: { required_env: 'VIRUSTOTAL_API_KEY' },
        extracted: [],
        confidence: 'LOW',
        sourceRef: 'VirusTotal API v3',
        errorMessage: 'VIRUSTOTAL_API_KEY is not configured in the server environment. No simulated results were fabricated.',
      });
    }
    const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(target);
    const endpoint = isIp
      ? `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(target)}`
      : `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(extractHostname(target))}`;
    const res = await safeFetchJson(endpoint, { 'x-apikey': key });
    if (!res.ok) {
      return saveRecord({ status: 'ERROR', normalizedQuery: target, rawSubset: res.data || {}, extracted: [], confidence: 'LOW', sourceRef: endpoint, errorMessage: res.error });
    }
    const attrs = res.data?.data?.attributes || {};
    return saveRecord({
      status: 'COMPLETED',
      normalizedQuery: target,
      rawSubset: {
        last_analysis_stats: attrs.last_analysis_stats || {},
        reputation: attrs.reputation ?? null,
        registrar: attrs.registrar || null,
        as_owner: attrs.as_owner || null,
        asn: attrs.asn || null,
        categories: attrs.categories || {},
      },
      extracted: [],
      confidence: 'HIGH',
      sourceRef: endpoint,
    });
  }

  // 7. URLSCAN.IO (Search existing scans ONLY — never submit private URLs)
  if (provider === 'urlscan') {
    const key = process.env.URLSCAN_API_KEY;
    if (!key) {
      return saveRecord({
        status: 'NOT_CONFIGURED',
        normalizedQuery: target,
        rawSubset: { required_env: 'URLSCAN_API_KEY' },
        extracted: [],
        confidence: 'LOW',
        sourceRef: 'URLScan.io Search API',
        errorMessage: 'URLSCAN_API_KEY is not configured in the server environment. Read-only search requires a configured server key.',
      });
    }
    const host = extractHostname(target);
    const endpoint = `https://urlscan.io/api/v1/search/?q=domain:${encodeURIComponent(host)}&size=5`;
    const res = await safeFetchJson(endpoint, { 'API-Key': key });
    if (!res.ok) {
      return saveRecord({ status: 'ERROR', normalizedQuery: host, rawSubset: res.data || {}, extracted: [], confidence: 'LOW', sourceRef: endpoint, errorMessage: res.error });
    }
    const results = (res.data?.results || []).slice(0, 5).map((r: any) => ({
      url: r.page?.url,
      ip: r.page?.ip,
      asn: r.page?.asn,
      asnname: r.page?.asnname,
      country: r.page?.country,
      result_url: r.result,
    }));
    return saveRecord({
      status: 'COMPLETED',
      normalizedQuery: host,
      rawSubset: { total: res.data?.total ?? 0, results },
      extracted: [],
      confidence: 'HIGH',
      sourceRef: endpoint,
    });
  }

  // 8. ABUSEIPDB
  if (provider === 'abuseipdb') {
    const key = process.env.ABUSEIPDB_API_KEY;
    if (!key) {
      return saveRecord({
        status: 'NOT_CONFIGURED',
        normalizedQuery: target,
        rawSubset: { required_env: 'ABUSEIPDB_API_KEY' },
        extracted: [],
        confidence: 'LOW',
        sourceRef: 'AbuseIPDB API v2',
        errorMessage: 'ABUSEIPDB_API_KEY is not configured in the server environment.',
      });
    }
    const endpoint = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(target)}&maxAgeInDays=90`;
    const res = await safeFetchJson(endpoint, { Key: key });
    if (!res.ok) {
      return saveRecord({ status: 'ERROR', normalizedQuery: target, rawSubset: res.data || {}, extracted: [], confidence: 'LOW', sourceRef: endpoint, errorMessage: res.error });
    }
    return saveRecord({
      status: 'COMPLETED',
      normalizedQuery: target,
      rawSubset: res.data?.data || {},
      extracted: [],
      confidence: 'HIGH',
      sourceRef: endpoint,
    });
  }

  // 9. SHODAN
  if (provider === 'shodan') {
    const key = process.env.SHODAN_API_KEY;
    if (!key) {
      return saveRecord({
        status: 'NOT_CONFIGURED',
        normalizedQuery: target,
        rawSubset: { required_env: 'SHODAN_API_KEY' },
        extracted: [],
        confidence: 'LOW',
        sourceRef: 'Shodan Host API',
        errorMessage: 'SHODAN_API_KEY is not configured in the server environment.',
      });
    }
    const endpoint = `https://api.shodan.io/shodan/host/${encodeURIComponent(target)}?key=${encodeURIComponent(key)}`;
    const res = await safeFetchJson(endpoint);
    if (!res.ok) {
      return saveRecord({ status: 'ERROR', normalizedQuery: target, rawSubset: res.data || {}, extracted: [], confidence: 'LOW', sourceRef: 'Shodan Host API', errorMessage: res.error });
    }
    return saveRecord({
      status: 'COMPLETED',
      normalizedQuery: target,
      rawSubset: {
        ip_str: res.data?.ip_str,
        org: res.data?.org,
        asn: res.data?.asn,
        isp: res.data?.isp,
        ports: res.data?.ports || [],
        hostnames: res.data?.hostnames || [],
      },
      extracted: [],
      confidence: 'HIGH',
      sourceRef: `https://www.shodan.io/host/${target}`,
    });
  }

  // 10. CENSYS
  if (provider === 'censys') {
    const idKey = process.env.CENSYS_API_ID;
    const secret = process.env.CENSYS_API_SECRET;
    if (!idKey || !secret) {
      return saveRecord({
        status: 'NOT_CONFIGURED',
        normalizedQuery: target,
        rawSubset: { required_env: ['CENSYS_API_ID', 'CENSYS_API_SECRET'] },
        extracted: [],
        confidence: 'LOW',
        sourceRef: 'Censys Search API v2',
        errorMessage: 'CENSYS_API_ID and CENSYS_API_SECRET are not configured in the server environment.',
      });
    }
    const authHeader = `Basic ${Buffer.from(`${idKey}:${secret}`).toString('base64')}`;
    const endpoint = `https://search.censys.io/api/v2/hosts/${encodeURIComponent(target)}`;
    const res = await safeFetchJson(endpoint, { Authorization: authHeader });
    if (!res.ok) {
      return saveRecord({ status: 'ERROR', normalizedQuery: target, rawSubset: res.data || {}, extracted: [], confidence: 'LOW', sourceRef: endpoint, errorMessage: res.error });
    }
    return saveRecord({
      status: 'COMPLETED',
      normalizedQuery: target,
      rawSubset: res.data?.result || {},
      extracted: [],
      confidence: 'HIGH',
      sourceRef: endpoint,
    });
  }

  // 11. GOOGLE WEB RISK
  if (provider === 'google_webrisk') {
    const key = process.env.GOOGLE_WEBRISK_API_KEY;
    if (!key) {
      return saveRecord({
        status: 'NOT_CONFIGURED',
        normalizedQuery: target,
        rawSubset: { required_env: 'GOOGLE_WEBRISK_API_KEY' },
        extracted: [],
        confidence: 'LOW',
        sourceRef: 'Google Web Risk API',
        errorMessage: 'GOOGLE_WEBRISK_API_KEY is not configured in the server environment.',
      });
    }
    const uri = /^https?:\/\//i.test(target) ? target : `https://${target}`;
    const endpoint = `https://webrisk.googleapis.com/v1/uris:search?threatTypes=SOCIAL_ENGINEERING&threatTypes=MALWARE&uri=${encodeURIComponent(uri)}&key=${encodeURIComponent(key)}`;
    const res = await safeFetchJson(endpoint);
    if (!res.ok) {
      return saveRecord({ status: 'ERROR', normalizedQuery: uri, rawSubset: res.data || {}, extracted: [], confidence: 'LOW', sourceRef: 'Google Web Risk API', errorMessage: res.error });
    }
    return saveRecord({
      status: 'COMPLETED',
      normalizedQuery: uri,
      rawSubset: res.data || { threat: null },
      extracted: [],
      confidence: 'HIGH',
      sourceRef: 'Google Web Risk Lookup API',
    });
  }

  return saveRecord({
    status: 'ERROR',
    normalizedQuery: rawQuery,
    rawSubset: {},
    extracted: [],
    confidence: 'LOW',
    sourceRef: 'Unknown Provider',
    errorMessage: `Unsupported enrichment provider: ${provider}`,
  });
}

export function promoteEnrichmentIndicators(params: {
  recordId: string;
  selectedIndices: number[];
  user: ActiveUser;
}): { createdEntityIds: string[]; createdRelationshipIds: string[] } {
  const rec = db.prepare('SELECT * FROM enrichment_records WHERE id = ?').get(params.recordId) as any;
  if (!rec) throw new Error('Enrichment record not found.');

  const extracted = safeJsonParse<ExtractedIndicatorCandidate[]>(rec.extracted_json, []);
  const chosen = params.selectedIndices
    .map((idx) => extracted[idx])
    .filter((item): item is ExtractedIndicatorCandidate => Boolean(item));

  const now = new Date().toISOString();
  const createdEntityIds: string[] = [];
  const createdRelationshipIds: string[] = [];

  // Fallback parent is root investigation entity if enrichment wasn't tied to a specific entity
  const parentEntityId =
    rec.entity_id ||
    (
      db
        .prepare("SELECT id FROM investigation_entities WHERE investigation_id = ? AND entity_type = 'investigation' LIMIT 1")
        .get(rec.investigation_id) as { id: string } | undefined
    )?.id ||
    null;

  for (const item of chosen) {
    const norm = normalizeIndicatorValue(item.value, item.entity_type);
    const existing = db
      .prepare('SELECT id FROM investigation_entities WHERE investigation_id = ? AND entity_type = ? AND LOWER(TRIM(value)) = LOWER(TRIM(?))')
      .get(rec.investigation_id, item.entity_type, item.value) as { id: string } | undefined;

    let entId = existing?.id;
    if (!entId) {
      entId = `ent-${crypto.randomUUID().slice(0, 8)}`;
      db.prepare(
        `INSERT INTO investigation_entities (
          id, investigation_id, entity_type, label, value, normalized_value, is_sensitive,
          confidence_level, verification_status, tree_branch, cluster_group, tags_json, notes,
          metadata_json, first_observed_at, last_observed_at, source, created_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'VERIFIED', ?, 'Enrichment', ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        entId,
        rec.investigation_id,
        item.entity_type,
        item.label,
        item.value,
        norm,
        item.entity_type === 'email_address' || item.entity_type === 'telephone_number' ? 1 : 0,
        item.confidence_level,
        item.tree_branch || 'Malicious Infrastructure',
        JSON.stringify([`enrichment:${rec.provider}`]),
        item.notes,
        JSON.stringify({ enrichment_record_id: rec.id, provider: rec.provider, source_reference: rec.source_reference }),
        rec.retrieved_at,
        rec.retrieved_at,
        `Passive Enrichment (${rec.provider.toUpperCase()})`,
        params.user.id,
        now
      );
      createdEntityIds.push(entId);
    }

    if (parentEntityId && parentEntityId !== entId) {
      const relExists = db
        .prepare('SELECT id FROM entity_relationships WHERE investigation_id = ? AND source_entity_id = ? AND target_entity_id = ? AND relationship_type = ?')
        .get(rec.investigation_id, parentEntityId, entId, item.relationship_type) as { id: string } | undefined;
      if (!relExists) {
        const relId = `rel-${crypto.randomUUID().slice(0, 8)}`;
        db.prepare(
          `INSERT INTO entity_relationships (
            id, investigation_id, source_entity_id, target_entity_id, relationship_type,
            investigator_id, discovered_at, last_verified_at, confidence_level, verification_status, explanation, annotation
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'VERIFIED', ?, ?)`
        ).run(
          relId,
          rec.investigation_id,
          parentEntityId,
          entId,
          item.relationship_type,
          params.user.id,
          rec.retrieved_at,
          now,
          item.confidence_level,
          `Investigator-approved passive ${rec.provider.toUpperCase()} enrichment result (${rec.source_reference}).`,
          `Enrichment: ${rec.provider.toUpperCase()}`
        );
        createdRelationshipIds.push(relId);
      }
    }
  }

  db.prepare('UPDATE investigations SET updated_at = ? WHERE id = ?').run(now, rec.investigation_id);
  appendAuditLog({
    actorId: params.user.id,
    actorName: params.user.full_name,
    action: 'ENRICHMENT_INDICATORS_PROMOTED',
    targetType: 'ENRICHMENT',
    targetId: rec.id,
    investigationId: rec.investigation_id,
    details: `Promoted ${createdEntityIds.length} entity(ies) and ${createdRelationshipIds.length} relationship(s) from ${rec.provider.toUpperCase()} enrichment ${rec.id}.`,
  });

  return { createdEntityIds, createdRelationshipIds };
}

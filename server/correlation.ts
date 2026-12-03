import crypto from 'crypto';
import { appendAuditLog, db } from './db';
import { ActiveUser, getAuthorizedInvestigationIds, maskSensitiveValue } from './security';

const CORRELATABLE_TYPES: Record<string, { label: string; confidence: 'HIGH' | 'MEDIUM' | 'LOW'; reason: string }> = {
  domain: { label: 'Matching Domain Name', confidence: 'HIGH', reason: 'Identical domain name observed across separate investigations (technical overlap; requires investigator verification).' },
  subdomain: { label: 'Matching Subdomain', confidence: 'HIGH', reason: 'Identical subdomain observed across investigations.' },
  url: { label: 'Shared Malicious URL', confidence: 'HIGH', reason: 'Identical URL string documented in multiple cases.' },
  telephone_number: { label: 'Recurring Telephone Number', confidence: 'HIGH', reason: 'Same telephone number observed across multiple victim reports (does not alone prove common subscriber control).' },
  whatsapp_account: { label: 'Recurring WhatsApp Account', confidence: 'HIGH', reason: 'Same WhatsApp identifier linked across separate reports.' },
  email_address: { label: 'Matching Email Address', confidence: 'HIGH', reason: 'Identical email address observed in multiple cases.' },
  crypto_wallet: { label: 'Matching Cryptocurrency Wallet', confidence: 'HIGH', reason: 'Identical cryptocurrency wallet address observed across separate cases.' },
  bank_account: { label: 'Matching Financial Account Identifier', confidence: 'HIGH', reason: 'Same financial account identifier documented across cases (mule reuse possible; requires bank/SAPS verification).' },
  ip_address: { label: 'Shared Hosting IP Address', confidence: 'MEDIUM', reason: 'Shared hosting IP address observed across cases. Shared hosting alone is not conclusive proof of common ownership.' },
  nameserver: { label: 'Shared DNS Infrastructure', confidence: 'MEDIUM', reason: 'Shared authoritative nameserver observed across domains in separate cases.' },
  autonomous_system: { label: 'Shared Autonomous System (ASN)', confidence: 'LOW', reason: 'Shared hosting ASN observed across investigations.' },
  registrar: { label: 'Shared Domain Registrar', confidence: 'LOW', reason: 'Same domain registrar observed across cases; low standalone attribution weight.' },
  organisation: { label: 'Similar Brand Impersonation Target', confidence: 'MEDIUM', reason: 'Both investigations target the same impersonated organisation.' },
};

function tokenizeText(text: string): Set<string> {
  const stop = new Set(['the', 'and', 'your', 'for', 'with', 'from', 'this', 'that', 'have', 'pending', 'https', 'http']);
  return new Set(
    text
      .toLowerCase()
      .replace(/[^a-z0-9\s]/g, ' ')
      .split(/\s+/)
      .filter((w) => w.length >= 4 && !stop.has(w))
  );
}

export function runCrossCaseCorrelationScan(user: ActiveUser) {
  const allowedIds = getAuthorizedInvestigationIds(user);
  if (allowedIds.length < 2) {
    return { discoveredCount: 0 };
  }

  const placeholders = allowedIds.map(() => '?').join(',');
  const entities = db
    .prepare(
      `SELECT id, investigation_id, entity_type, label, value, is_sensitive
       FROM investigation_entities
       WHERE investigation_id IN (${placeholders})`
    )
    .all(...allowedIds) as {
    id: string;
    investigation_id: string;
    entity_type: string;
    label: string;
    value: string;
    is_sensitive: number;
  }[];

  const insertMatch = db.prepare(`
    INSERT OR IGNORE INTO correlation_matches (
      id, indicator_type, indicator_value, source_investigation_id, target_investigation_id,
      source_entity_id, target_entity_id, match_reason, confidence_level, status, campaign_id, discovered_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PROPOSED', ?, ?)
  `);

  let discoveredCount = 0;
  const now = new Date().toISOString();

  // Group exact normalized entity values by entity_type
  const groups = new Map<string, typeof entities>();
  for (const e of entities) {
    if (!CORRELATABLE_TYPES[e.entity_type]) continue;
    const norm = e.value.trim().toLowerCase();
    if (!norm || norm.length < 4) continue;
    const key = `${e.entity_type}::${norm}`;
    const list = groups.get(key) ?? [];
    list.push(e);
    groups.set(key, list);
  }

  for (const [key, list] of groups.entries()) {
    // Pair entities from distinct investigations
    const byInv = new Map<string, (typeof entities)[number]>();
    for (const item of list) {
      if (!byInv.has(item.investigation_id)) byInv.set(item.investigation_id, item);
    }
    const distinct = Array.from(byInv.values());
    if (distinct.length < 2) continue;

    const entityType = key.split('::')[0];
    const meta = CORRELATABLE_TYPES[entityType];

    for (let i = 0; i < distinct.length; i++) {
      for (let j = i + 1; j < distinct.length; j++) {
        const [a, b] = distinct[i].investigation_id < distinct[j].investigation_id ? [distinct[i], distinct[j]] : [distinct[j], distinct[i]];
        // Check if either investigation belongs to an existing campaign
        const camp = db
          .prepare('SELECT campaign_id FROM campaign_investigations WHERE investigation_id IN (?, ?) LIMIT 1')
          .get(a.investigation_id, b.investigation_id) as { campaign_id: string } | undefined;

        const info = insertMatch.run(
          `corr-${crypto.randomUUID().slice(0, 8)}`,
          entityType,
          a.value,
          a.investigation_id,
          b.investigation_id,
          a.id,
          b.id,
          `${meta.label}: ${meta.reason}`,
          meta.confidence,
          camp?.campaign_id ?? null,
          now
        );
        if (info.changes > 0) discoveredCount++;
      }
    }
  }

  // 2. Matching Evidence File SHA-256 Hashes across investigations
  const evRows = db
    .prepare(
      `SELECT id, investigation_id, sha256_hash, file_name
       FROM evidence_items
       WHERE investigation_id IN (${placeholders})`
    )
    .all(...allowedIds) as { id: string; investigation_id: string; sha256_hash: string; file_name: string }[];

  const evByHash = new Map<string, typeof evRows>();
  for (const ev of evRows) {
    const arr = evByHash.get(ev.sha256_hash) ?? [];
    arr.push(ev);
    evByHash.set(ev.sha256_hash, arr);
  }
  for (const [hash, arr] of evByHash.entries()) {
    const distinct = Array.from(new Map(arr.map((x) => [x.investigation_id, x])).values());
    if (distinct.length < 2) continue;
    for (let i = 0; i < distinct.length; i++) {
      for (let j = i + 1; j < distinct.length; j++) {
        const [a, b] = distinct[i].investigation_id < distinct[j].investigation_id ? [distinct[i], distinct[j]] : [distinct[j], distinct[i]];
        const info = insertMatch.run(
          `corr-${crypto.randomUUID().slice(0, 8)}`,
          'file_hash',
          hash,
          a.investigation_id,
          b.investigation_id,
          null,
          null,
          'Matching Evidence File SHA-256 Hash observed across separate investigations.',
          'HIGH',
          null,
          now
        );
        if (info.changes > 0) discoveredCount++;
      }
    }
  }

  // 3. Similar SMS Scam Messages across investigations (Jaccard token similarity >= 0.25)
  const smsEntities = entities.filter((e) => e.entity_type === 'sms_message');
  for (let i = 0; i < smsEntities.length; i++) {
    for (let j = i + 1; j < smsEntities.length; j++) {
      const a = smsEntities[i];
      const b = smsEntities[j];
      if (a.investigation_id === b.investigation_id) continue;
      const setA = tokenizeText(a.value);
      const setB = tokenizeText(b.value);
      const shared = [...setA].filter((t) => setB.has(t));
      const unionSize = new Set([...setA, ...setB]).size;
      const score = unionSize > 0 ? shared.length / unionSize : 0;
      if (score >= 0.2 && shared.length >= 2) {
        const [first, second] = a.investigation_id < b.investigation_id ? [a, b] : [b, a];
        const info = insertMatch.run(
          `corr-${crypto.randomUUID().slice(0, 8)}`,
          'similar_sms_lure',
          `Shared lure tokens: ${shared.slice(0, 5).join(', ')}`,
          first.investigation_id,
          second.investigation_id,
          first.id,
          second.id,
          `Similar Scam Message Pattern (${Math.round(score * 100)}% lexical overlap on terms: ${shared.slice(0, 5).join(', ')}). Requires analyst review; similar templates may be used by unrelated actors.`,
          'LOW',
          null,
          now
        );
        if (info.changes > 0) discoveredCount++;
      }
    }
  }

  // 4. Matching Scam Message Template Fingerprints from SMS/WhatsApp Analyser
  const msgRows = db
    .prepare(
      `SELECT id, investigation_id, channel, message_fingerprint, claimed_org
       FROM messaging_analyses
       WHERE investigation_id IN (${placeholders}) AND message_fingerprint != ''`
    )
    .all(...allowedIds) as { id: string; investigation_id: string; channel: string; message_fingerprint: string; claimed_org: string }[];

  const msgByFp = new Map<string, typeof msgRows>();
  for (const m of msgRows) {
    const arr = msgByFp.get(m.message_fingerprint) ?? [];
    arr.push(m);
    msgByFp.set(m.message_fingerprint, arr);
  }
  for (const [fp, arr] of msgByFp.entries()) {
    const distinct = Array.from(new Map(arr.map((x) => [x.investigation_id, x])).values());
    if (distinct.length < 2) continue;
    for (let i = 0; i < distinct.length; i++) {
      for (let j = i + 1; j < distinct.length; j++) {
        const [a, b] = distinct[i].investigation_id < distinct[j].investigation_id ? [distinct[i], distinct[j]] : [distinct[j], distinct[i]];
        const info = insertMatch.run(
          `corr-${crypto.randomUUID().slice(0, 8)}`,
          'scam_message_fingerprint',
          `${a.channel} template #${fp}`,
          a.investigation_id,
          b.investigation_id,
          null,
          null,
          `Identical normalised ${a.channel} scam message template fingerprint (${fp}${a.claimed_org ? `, targeting ${a.claimed_org}` : ''}). Template reuse may occur across separate actors; requires analyst review.`,
          'MEDIUM',
          null,
          now
        );
        if (info.changes > 0) discoveredCount++;
      }
    }
  }

  if (discoveredCount > 0) {
    appendAuditLog({
      actorId: user.id,
      actorName: user.full_name,
      action: 'CORRELATION_SCAN_EXECUTED',
      targetType: 'CORRELATION',
      targetId: 'global-scan',
      details: `Cross-case correlation scan discovered ${discoveredCount} proposed link(s) across authorized investigations.`,
    });
  }

  return { discoveredCount };
}

export function getAuthorizedCorrelations(user: ActiveUser, revealSensitive: boolean) {
  const allowedIds = getAuthorizedInvestigationIds(user);
  if (allowedIds.length === 0) {
    return { matches: [], recurringIndicators: [], campaigns: [] };
  }

  const placeholders = allowedIds.map(() => '?').join(',');
  const rawMatches = db
    .prepare(
      `SELECT cm.*,
              i1.case_ref AS source_case_ref, i1.title AS source_case_title,
              i2.case_ref AS target_case_ref, i2.title AS target_case_title,
              sc.name AS campaign_name,
              cr.reviewer_id, cr.reviewed_at, cr.notes AS review_notes
       FROM correlation_matches cm
       JOIN investigations i1 ON i1.id = cm.source_investigation_id
       JOIN investigations i2 ON i2.id = cm.target_investigation_id
       LEFT JOIN scam_campaigns sc ON sc.id = cm.campaign_id
       LEFT JOIN correlation_reviews cr ON cr.correlation_match_id = cm.id
       WHERE cm.source_investigation_id IN (${placeholders})
         AND cm.target_investigation_id IN (${placeholders})
       ORDER BY
         CASE cm.status WHEN 'PROPOSED' THEN 0 WHEN 'APPROVED' THEN 1 ELSE 2 END,
         cm.discovered_at DESC`
    )
    .all(...allowedIds, ...allowedIds) as any[];

  const sensitiveTypes = new Set(['telephone_number', 'whatsapp_account', 'bank_account', 'email_address', 'victim']);
  const matches = rawMatches.map((m) => ({
    ...m,
    indicator_value:
      sensitiveTypes.has(m.indicator_type) && !revealSensitive
        ? maskSensitiveValue(m.indicator_value, m.indicator_type)
        : m.indicator_value,
  }));

  // Compute recurring indicators across multiple authorized investigations
  const recurringRaw = db
    .prepare(
      `SELECT entity_type, value, COUNT(DISTINCT investigation_id) AS case_count,
              GROUP_CONCAT(DISTINCT investigation_id) AS investigation_ids
       FROM investigation_entities
       WHERE investigation_id IN (${placeholders})
         AND entity_type IN ('domain','subdomain','ip_address','telephone_number','whatsapp_account','email_address','crypto_wallet','bank_account','nameserver')
       GROUP BY entity_type, LOWER(TRIM(value))
       HAVING COUNT(DISTINCT investigation_id) >= 2
       ORDER BY case_count DESC`
    )
    .all(...allowedIds) as { entity_type: string; value: string; case_count: number; investigation_ids: string }[];

  const invMap = new Map(
    (
      db
        .prepare(`SELECT id, case_ref, title FROM investigations WHERE id IN (${placeholders})`)
        .all(...allowedIds) as { id: string; case_ref: string; title: string }[]
    ).map((r) => [r.id, r])
  );

  const recurringIndicators = recurringRaw.map((r) => ({
    indicator_type: r.entity_type,
    indicator_value:
      sensitiveTypes.has(r.entity_type) && !revealSensitive
        ? maskSensitiveValue(r.value, r.entity_type)
        : r.value,
    case_count: r.case_count,
    cases: r.investigation_ids
      .split(',')
      .map((id) => invMap.get(id))
      .filter(Boolean),
  }));

  const campaigns = db
    .prepare(
      `SELECT sc.*,
              COUNT(DISTINCT ci.investigation_id) AS linked_case_count
       FROM scam_campaigns sc
       LEFT JOIN campaign_investigations ci
         ON ci.campaign_id = sc.id AND ci.investigation_id IN (${placeholders})
       GROUP BY sc.id
       ORDER BY sc.created_at DESC`
    )
    .all(...allowedIds);

  return { matches, recurringIndicators, campaigns };
}

function classifyNetworkEntityCategory(
  entityType: string
): 'PHONE_MESSAGING' | 'EMAIL' | 'CRYPTO_FINANCIAL' | 'INFRASTRUCTURE' | 'ACTOR_ORG' {
  switch (entityType) {
    case 'telephone_number':
    case 'whatsapp_account':
    case 'telegram_account':
    case 'social_media_account':
    case 'sms_message':
      return 'PHONE_MESSAGING';
    case 'email_address':
      return 'EMAIL';
    case 'crypto_wallet':
    case 'bank_account':
    case 'financial_transaction':
      return 'CRYPTO_FINANCIAL';
    case 'threat_actor':
    case 'organisation':
      return 'ACTOR_ORG';
    default:
      return 'INFRASTRUCTURE';
  }
}

export function getGlobalEntityNetwork(user: ActiveUser, revealSensitive: boolean) {
  const allowedIds = getAuthorizedInvestigationIds(user);
  if (allowedIds.length === 0) {
    return {
      nodes: [],
      edges: [],
      clusters: [],
      stats: {
        total_authorized_cases: 0,
        linked_case_count: 0,
        shared_entity_count: 0,
        cluster_count: 0,
        total_connections: 0,
      },
    };
  }

  const placeholders = allowedIds.map(() => '?').join(',');
  const invRows = db
    .prepare(
      `SELECT id, case_ref, title, classification, severity, status, workflow_stage, verified_loss_zar
       FROM investigations
       WHERE id IN (${placeholders})`
    )
    .all(...allowedIds) as {
    id: string;
    case_ref: string;
    title: string;
    classification: string;
    severity: string;
    status: string;
    workflow_stage: string | null;
    verified_loss_zar: number;
  }[];

  const invById = new Map(invRows.map((i) => [i.id, i]));

  const networkEntityTypes = [
    'telephone_number',
    'whatsapp_account',
    'telegram_account',
    'social_media_account',
    'email_address',
    'crypto_wallet',
    'bank_account',
    'domain',
    'subdomain',
    'url',
    'ip_address',
    'nameserver',
    'autonomous_system',
    'registrar',
    'hosting_provider',
    'organisation',
    'threat_actor',
  ];

  const typePlaceholders = networkEntityTypes.map(() => '?').join(',');
  const entityRows = db
    .prepare(
      `SELECT id, investigation_id, entity_type, label, value, is_sensitive, confidence_level, verification_status
       FROM investigation_entities
       WHERE investigation_id IN (${placeholders})
         AND entity_type IN (${typePlaceholders})`
    )
    .all(...allowedIds, ...networkEntityTypes) as {
    id: string;
    investigation_id: string;
    entity_type: string;
    label: string;
    value: string;
    is_sensitive: number;
    confidence_level: string;
    verification_status: string;
  }[];

  // Lookup approved/proposed/rejected correlation status by entity_type + normalized value
  const corrRows = db
    .prepare(
      `SELECT indicator_type, indicator_value, status
       FROM correlation_matches
       WHERE source_investigation_id IN (${placeholders})
         AND target_investigation_id IN (${placeholders})`
    )
    .all(...allowedIds, ...allowedIds) as {
    indicator_type: string;
    indicator_value: string;
    status: 'PROPOSED' | 'APPROVED' | 'REJECTED';
  }[];
  const corrStatusByKey = new Map<string, 'PROPOSED' | 'APPROVED' | 'REJECTED'>();
  for (const c of corrRows) {
    const k = `${c.indicator_type}::${c.indicator_value.trim().toLowerCase()}`;
    const existing = corrStatusByKey.get(k);
    if (!existing || c.status === 'APPROVED') {
      corrStatusByKey.set(k, c.status);
    }
  }

  // Group entities by (entity_type, normalized value) across distinct cases
  const groups = new Map<string, typeof entityRows>();
  for (const row of entityRows) {
    const norm = row.value.trim().toLowerCase();
    if (!norm || norm.length < 3) continue;
    const key = `${row.entity_type}::${norm}`;
    const arr = groups.get(key) ?? [];
    arr.push(row);
    groups.set(key, arr);
  }

  const sensitiveTypes = new Set([
    'telephone_number',
    'whatsapp_account',
    'telegram_account',
    'bank_account',
    'email_address',
    'victim',
  ]);

  const sharedEntries: {
    nodeId: string;
    key: string;
    entity_type: string;
    label: string;
    displayValue: string;
    is_sensitive: boolean;
    byCase: Map<string, (typeof entityRows)[number]>;
  }[] = [];

  for (const [key, rows] of groups.entries()) {
    const byCase = new Map<string, (typeof entityRows)[number]>();
    for (const r of rows) {
      if (!byCase.has(r.investigation_id)) {
        byCase.set(r.investigation_id, r);
      }
    }
    if (byCase.size < 2) continue;
    const sample = rows[0];
    const isSens = Boolean(sample.is_sensitive) || sensitiveTypes.has(sample.entity_type);
    const displayValue =
      isSens && !revealSensitive
        ? maskSensitiveValue(sample.value, sample.entity_type)
        : sample.value;
    const hashId = crypto.createHash('sha256').update(key).digest('hex').slice(0, 10);
    sharedEntries.push({
      nodeId: `ent-${hashId}`,
      key,
      entity_type: sample.entity_type,
      label: sample.label || displayValue,
      displayValue,
      is_sensitive: isSens,
      byCase,
    });
  }

  // Build adjacency graph for connected-component criminal network clustering
  const adjacency = new Map<string, Set<string>>();
  const linkedCaseIds = new Set<string>();
  const edges: {
    id: string;
    source: string;
    target: string;
    entity_type: string;
    confidence_level: string;
    verification_status: string;
    correlation_status: 'PROPOSED' | 'APPROVED' | 'REJECTED' | 'DISCOVERED';
  }[] = [];

  for (const entry of sharedEntries) {
    const corrStatus = corrStatusByKey.get(entry.key) ?? 'DISCOVERED';
    for (const [invId, row] of entry.byCase.entries()) {
      const caseNodeId = `case-${invId}`;
      linkedCaseIds.add(invId);
      if (!adjacency.has(entry.nodeId)) adjacency.set(entry.nodeId, new Set());
      if (!adjacency.has(caseNodeId)) adjacency.set(caseNodeId, new Set());
      adjacency.get(entry.nodeId)!.add(caseNodeId);
      adjacency.get(caseNodeId)!.add(entry.nodeId);

      edges.push({
        id: `edge-${entry.nodeId}-${invId}`,
        source: entry.nodeId,
        target: caseNodeId,
        entity_type: entry.entity_type,
        confidence_level: row.confidence_level || 'MEDIUM',
        verification_status: row.verification_status || 'SUSPECTED',
        correlation_status: corrStatus,
      });
    }
  }

  // Assign connected component cluster IDs via BFS
  const clusterByNode = new Map<string, number>();
  let nextClusterId = 1;
  for (const nodeId of adjacency.keys()) {
    if (clusterByNode.has(nodeId)) continue;
    const cid = nextClusterId++;
    const queue = [nodeId];
    clusterByNode.set(nodeId, cid);
    while (queue.length > 0) {
      const curr = queue.shift()!;
      for (const nxt of adjacency.get(curr) || []) {
        if (!clusterByNode.has(nxt)) {
          clusterByNode.set(nxt, cid);
          queue.push(nxt);
        }
      }
    }
  }

  const caseNodes = Array.from(linkedCaseIds).map((invId) => {
    const inv = invById.get(invId)!;
    const nodeId = `case-${invId}`;
    return {
      id: nodeId,
      kind: 'CASE' as const,
      investigation_id: inv.id,
      case_ref: inv.case_ref,
      title: inv.title,
      classification: inv.classification,
      severity: inv.severity,
      status: inv.status,
      workflow_stage:
        inv.workflow_stage ||
        (inv.status === 'CLOSED'
          ? 'CLOSED'
          : inv.status === 'REFERRED'
          ? 'LAW_ENFORCEMENT_REFERRAL'
          : inv.status === 'ACTIVE_ANALYSIS'
          ? 'EVIDENCE_COLLECTION'
          : 'INITIAL_ASSESSMENT'),
      verified_loss_zar: Number(inv.verified_loss_zar || 0),
      cluster_id: clusterByNode.get(nodeId) ?? 1,
      degree: adjacency.get(nodeId)?.size ?? 0,
    };
  });

  const entityNodes = sharedEntries.map((entry) => ({
    id: entry.nodeId,
    kind: 'ENTITY' as const,
    entity_type: entry.entity_type,
    category: classifyNetworkEntityCategory(entry.entity_type),
    label: entry.displayValue,
    value: entry.displayValue,
    is_sensitive: entry.is_sensitive,
    case_count: entry.byCase.size,
    case_refs: Array.from(entry.byCase.keys())
      .map((id) => invById.get(id)?.case_ref)
      .filter((x): x is string => Boolean(x)),
    cluster_id: clusterByNode.get(entry.nodeId) ?? 1,
    degree: entry.byCase.size,
  }));

  // Summarize clusters
  const clusterIds = Array.from(new Set(clusterByNode.values())).sort((a, b) => a - b);
  const clusters = clusterIds
    .map((cid) => {
      const cCases = caseNodes.filter((n) => n.cluster_id === cid);
      const cEnts = entityNodes.filter((n) => n.cluster_id === cid);
      const typeCounts = new Map<string, number>();
      for (const e of cEnts) {
        typeCounts.set(e.entity_type, (typeCounts.get(e.entity_type) ?? 0) + 1);
      }
      const topTypes = Array.from(typeCounts.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, 3)
        .map(([t]) => t);
      return {
        cluster_id: cid,
        case_count: cCases.length,
        shared_entity_count: cEnts.length,
        case_refs: cCases.map((c) => c.case_ref),
        top_entity_types: topTypes,
        total_verified_loss_zar: cCases.reduce((sum, c) => sum + c.verified_loss_zar, 0),
      };
    })
    .sort((a, b) => b.case_count - a.case_count || b.shared_entity_count - a.shared_entity_count);

  return {
    nodes: [...caseNodes, ...entityNodes],
    edges,
    clusters,
    stats: {
      total_authorized_cases: invRows.length,
      linked_case_count: caseNodes.length,
      shared_entity_count: entityNodes.length,
      cluster_count: clusters.length,
      total_connections: edges.length,
    },
  };
}


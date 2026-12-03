import {
  AlertTriangle,
  CheckCircle2,
  FileUp,
  Mail,
  MessageSquare,
  Paperclip,
  PlusCircle,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import React, { useState } from 'react';
import { apiFetch, getApiHeaders } from '../lib/api';
import { EmailAnalysisRecord, MessagingAnalysisRecord } from '../types/investigation';
import { SensitiveValue } from './SensitiveValue';

interface EmailTabProps {
  investigationId: string;
  analyses: EmailAnalysisRecord[];
  onRefresh: () => void;
  onNotify: (msg: string) => void;
}

export function EmailAnalyserTab({ investigationId, analyses, onRefresh, onNotify }: EmailTabProps) {
  const [rawContent, setRawContent] = useState('');
  const [emlFile, setEmlFile] = useState<File | null>(null);
  const [quarantineOriginal, setQuarantineOriginal] = useState(true);
  const [submitting, setSubmitting] = useState(false);

  // Per-analysis selection of candidate entities to approve into Tree & Graph
  const [selectedMap, setSelectedMap] = useState<Record<string, Record<string, boolean>>>({});
  const [promotingId, setPromotingId] = useState<string | null>(null);

  async function handleAnalyzeEmail(e: React.FormEvent) {
    e.preventDefault();
    if (!emlFile && !rawContent.trim()) return;
    setSubmitting(true);
    try {
      const fd = new FormData();
      if (emlFile) fd.append('file', emlFile);
      else fd.append('raw_content', rawContent);
      fd.append('quarantine', String(quarantineOriginal));

      const res = await fetch(`/api/investigations/${investigationId}/email-analysis`, {
        method: 'POST',
        headers: getApiHeaders(),
        body: fd,
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error || 'Email analysis failed.');
      setRawContent('');
      setEmlFile(null);
      onNotify('Phishing email parsed safely (inert storage, attachments quarantined). Review extracted indicators below before promoting.');
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  function buildCandidateItems(em: EmailAnalysisRecord) {
    const items: { key: string; entity_type: string; label: string; value: string; is_sensitive?: boolean }[] = [];
    if (em.sender && !em.sender.startsWith('[MASKED')) {
      const match = em.sender.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
      if (match) {
        items.push({ key: `sender-${match[0]}`, entity_type: 'email_address', label: `Email Sender: ${match[0]}`, value: match[0], is_sensitive: true });
      }
    }
    if (em.reply_to && !em.reply_to.startsWith('[MASKED')) {
      const match = em.reply_to.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
      if (match) {
        items.push({ key: `reply-${match[0]}`, entity_type: 'email_address', label: `Reply-To Address: ${match[0]}`, value: match[0], is_sensitive: true });
      }
    }
    (em.sending_ips || []).forEach((ip) => {
      items.push({ key: `ip-${ip}`, entity_type: 'ip_address', label: `Email Relay IP: ${ip}`, value: ip });
    });
    (em.extracted_urls || []).forEach((u) => {
      items.push({ key: `url-${u}`, entity_type: 'url', label: `Embedded Email URL`, value: u });
      try {
        const host = new URL(u).hostname.toLowerCase();
        if (host && !items.some((x) => x.key === `dom-${host}`)) {
          items.push({ key: `dom-${host}`, entity_type: 'domain', label: `Email Link Domain: ${host}`, value: host });
        }
      } catch {}
    });
    return items;
  }

  async function handleApproveIndicators(em: EmailAnalysisRecord) {
    const candidates = buildCandidateItems(em);
    const checks = selectedMap[em.id] || {};
    const chosen = candidates.filter((c) => checks[c.key] !== false); // default selected unless unchecked
    if (chosen.length === 0) {
      onNotify('Select at least one indicator to promote.');
      return;
    }
    setPromotingId(em.id);
    try {
      const res = await apiFetch<{ createdEntityIds: string[] }>(`/api/email-analysis/${em.id}/approve-entities`, {
        method: 'POST',
        body: JSON.stringify({ items: chosen }),
      });
      onNotify(`Approved and added ${res.createdEntityIds.length} indicator(s) from email analysis to Investigation Tree & Graph.`);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setPromotingId(null);
    }
  }

  return (
    <div className="space-y-5">
      <div className="bg-amber-50 border border-amber-200 rounded-lg p-3.5 text-xs text-amber-950 flex items-start gap-2.5">
        <ShieldAlert className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
        <div>
          <strong>Safe Forensic Email Handling:</strong> Active HTML and scripts are never executed, links are never auto-fetched, and MIME attachments are quarantined inert as <code className="font-mono">.bin</code> artifacts with SHA-256 hashes. Recorded SPF / DKIM / DMARC header values reflect mail server assertions and are explicitly marked <em>not independently verified</em>.
        </div>
      </div>

      {/* Ingest Form */}
      <form onSubmit={handleAnalyzeEmail} className="bg-white border border-slate-200 rounded-lg p-5 space-y-3.5 text-xs">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <Mail className="w-4 h-4 text-cyan-700" />
            Phishing Email Analyser (.eml Upload or Raw RFC 5322 Headers)
          </h3>
          <label className="inline-flex items-center gap-1.5 text-slate-700 cursor-pointer">
            <input
              type="checkbox"
              checked={quarantineOriginal}
              onChange={(e) => setQuarantineOriginal(e.target.checked)}
            />
            Preserve original email in Evidence Vault (SHA-256 sealed)
          </label>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-start">
          <div className="md:col-span-1 border border-dashed border-slate-300 rounded-md p-4 bg-slate-50 text-center space-y-2">
            <FileUp className="w-5 h-5 text-slate-400 mx-auto" />
            <div className="font-medium text-slate-700">Upload Raw .eml / .msg Text</div>
            <input
              type="file"
              accept=".eml,.txt,.msg"
              onChange={(e) => setEmlFile(e.target.files?.[0] || null)}
              className="w-full text-[11px] text-slate-600"
            />
            {emlFile && <div className="font-mono text-[11px] text-cyan-800 truncate">{emlFile.name}</div>}
          </div>

          <div className="md:col-span-2">
            <label className="block font-semibold text-slate-700 mb-1">Or Paste Full Raw Email Headers &amp; Body</label>
            <textarea
              rows={5}
              value={rawContent}
              onChange={(e) => setRawContent(e.target.value)}
              placeholder={'From: "Security Alert" <alerts@example-phish.co.za>\nReply-To: verify@other-domain.net\nSubject: Urgent Account Verification Required\nAuthentication-Results: mx.recipient.za; spf=fail; dkim=none; dmarc=fail\nReceived: from mail.relay.example (198.51.100.24)...\n\nPlease verify at https://secure-login.example.com/verify'}
              className="w-full px-3 py-2 border border-slate-300 rounded-md font-mono text-[11px]"
            />
          </div>
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={submitting || (!emlFile && !rawContent.trim())}
            className="inline-flex items-center gap-1.5 px-4 py-2 bg-[#0B192C] hover:bg-[#152D4A] text-white rounded-md font-medium cursor-pointer disabled:opacity-50"
          >
            <Mail className="w-3.5 h-3.5 text-cyan-400" />
            {submitting ? 'Parsing RFC 5322 Headers...' : 'Analyse Email Safely'}
          </button>
        </div>
      </form>

      {/* Parsed Email Records */}
      <div className="space-y-4">
        {analyses.map((em) => {
          const candidates = buildCandidateItems(em);
          const checks = selectedMap[em.id] || {};
          return (
            <div key={em.id} className="bg-white border border-slate-200 rounded-lg overflow-hidden text-xs">
              <div className="px-5 py-3.5 bg-slate-50 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="font-semibold text-slate-900 text-sm">{em.subject || '(No Subject)'}</div>
                  <div className="font-mono text-[11px] text-slate-500 mt-0.5">
                    {em.id} · Analysed {em.created_at.slice(0, 16).replace('T', ' ')} UTC
                    {em.approved_entity_ids?.length > 0 && (
                      <span className="text-emerald-700 font-semibold"> · {em.approved_entity_ids.length} promoted to tree</span>
                    )}
                  </div>
                </div>
                {em.message_id && <span className="font-mono text-[11px] text-slate-500 truncate max-w-xs">{em.message_id}</span>}
              </div>

              <div className="p-5 space-y-4">
                {/* Sender & Header Metadata */}
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 bg-slate-50 border border-slate-200 rounded-md p-3">
                  <div>
                    <span className="text-[10px] font-semibold uppercase text-slate-500 block">From</span>
                    <SensitiveValue value={em.sender || '—'} itemKey={`em-from-${em.id}`} entityType="email_address" className="font-mono text-[11px]" />
                  </div>
                  <div>
                    <span className="text-[10px] font-semibold uppercase text-slate-500 block">Reply-To</span>
                    <SensitiveValue value={em.reply_to || '—'} itemKey={`em-reply-${em.id}`} entityType="email_address" className="font-mono text-[11px]" />
                  </div>
                  <div>
                    <span className="text-[10px] font-semibold uppercase text-slate-500 block">Return-Path</span>
                    <SensitiveValue value={em.return_path || '—'} itemKey={`em-ret-${em.id}`} entityType="email_address" className="font-mono text-[11px]" />
                  </div>
                </div>

                {/* Recorded Auth Results (Explicitly Non-Verified) */}
                <div className="p-3 rounded-md border border-amber-200 bg-amber-50/50 space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-amber-950">Authentication-Results Header (Recorded — Not Independently Verified)</span>
                    <span className="font-mono text-[10px] text-amber-800">independently_verified: false</span>
                  </div>
                  <div className="grid grid-cols-3 gap-2 font-mono text-[11px] text-slate-800 pt-1">
                    <div>SPF: <strong>{em.auth_results?.spf_recorded || 'not recorded'}</strong></div>
                    <div>DKIM: <strong>{em.auth_results?.dkim_recorded || 'not recorded'}</strong></div>
                    <div>DMARC: <strong>{em.auth_results?.dmarc_recorded || 'not recorded'}</strong></div>
                  </div>
                </div>

                {/* Impersonation & Social Engineering Flags */}
                {(em.impersonation_indicators?.length > 0 || em.social_engineering_flags?.length > 0) && (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div className="p-3 rounded-md border border-slate-200 space-y-1">
                      <div className="font-semibold text-slate-800">Impersonation &amp; Header Anomalies</div>
                      {em.impersonation_indicators?.length ? (
                        <ul className="list-disc pl-4 space-y-0.5 text-slate-700">
                          {em.impersonation_indicators.map((flag, i) => <li key={i}>{flag}</li>)}
                        </ul>
                      ) : (
                        <p className="text-slate-400">None flagged automatically.</p>
                      )}
                    </div>
                    <div className="p-3 rounded-md border border-slate-200 space-y-1">
                      <div className="font-semibold text-slate-800">Social Engineering Cues</div>
                      {em.social_engineering_flags?.length ? (
                        <ul className="list-disc pl-4 space-y-0.5 text-slate-700">
                          {em.social_engineering_flags.map((flag, i) => <li key={i}>{flag}</li>)}
                        </ul>
                      ) : (
                        <p className="text-slate-400">None flagged automatically.</p>
                      )}
                    </div>
                  </div>
                )}

                {/* Received Hop Chain */}
                {em.received_headers?.length > 0 && (
                  <details className="border border-slate-200 rounded-md p-3">
                    <summary className="cursor-pointer font-semibold text-slate-800">
                      Received Relay Hop Chain ({em.received_headers.length} hops · {em.sending_ips?.length || 0} IPs extracted)
                    </summary>
                    <ol className="mt-2 space-y-1.5 font-mono text-[11px] text-slate-600 list-decimal pl-4">
                      {em.received_headers.map((h, idx) => (
                        <li key={idx} className="break-all">{h}</li>
                      ))}
                    </ol>
                  </details>
                )}

                {/* Quarantined Attachments */}
                {em.attachments?.length > 0 && (
                  <div className="border border-slate-200 rounded-md p-3 space-y-1.5">
                    <div className="font-semibold text-slate-800 flex items-center gap-1.5">
                      <Paperclip className="w-3.5 h-3.5 text-slate-500" />
                      Quarantined Inert Attachments ({em.attachments.length})
                    </div>
                    {em.attachments.map((att, idx) => (
                      <div key={idx} className="flex flex-wrap items-center justify-between gap-2 p-2 rounded bg-slate-50 font-mono text-[11px]">
                        <span>{att.filename} ({att.content_type}, {att.size}B)</span>
                        <span className="text-slate-500">SHA-256: {att.sha256.slice(0, 20)}...</span>
                      </div>
                    ))}
                  </div>
                )}

                {/* Investigator Approval to Promote Indicators */}
                <div className="border-t border-slate-200 pt-3 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-slate-900">
                      Extracted Candidate Indicators ({candidates.length}) — Investigator Approval Required
                    </span>
                    <button
                      type="button"
                      disabled={promotingId === em.id || candidates.length === 0}
                      onClick={() => handleApproveIndicators(em)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-emerald-700 hover:bg-emerald-800 text-white rounded font-medium cursor-pointer disabled:opacity-40"
                    >
                      <PlusCircle className="w-3.5 h-3.5" />
                      {promotingId === em.id ? 'Promoting...' : 'Approve & Promote to Tree & Graph'}
                    </button>
                  </div>
                  {candidates.length > 0 ? (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-1.5">
                      {candidates.map((c) => {
                        const checked = checks[c.key] !== false;
                        return (
                          <label key={c.key} className="flex items-center gap-2 p-2 rounded border border-slate-200 bg-slate-50/70 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={(e) =>
                                setSelectedMap((prev) => ({
                                  ...prev,
                                  [em.id]: { ...(prev[em.id] || {}), [c.key]: e.target.checked },
                                }))
                              }
                            />
                            <span className="font-mono text-[10px] uppercase text-cyan-800 shrink-0">{c.entity_type}</span>
                            <span className="font-mono text-[11px] text-slate-900 truncate">{c.value}</span>
                          </label>
                        );
                      })}
                    </div>
                  ) : (
                    <p className="text-slate-400">No unmasked indicators available to promote (enable authorised sensitive view if sender addresses are masked).</p>
                  )}
                </div>
              </div>
            </div>
          );
        })}
        {analyses.length === 0 && (
          <div className="bg-white border border-slate-200 rounded-lg p-8 text-center text-xs text-slate-500">
            No phishing emails analysed in this investigation yet. Upload an <code className="font-mono">.eml</code> file or paste raw headers above.
          </div>
        )}
      </div>
    </div>
  );
}

interface MessagingTabProps {
  investigationId: string;
  analyses: MessagingAnalysisRecord[];
  onRefresh: () => void;
  onNotify: (msg: string) => void;
}

export function MessagingAnalyserTab({ investigationId, analyses, onRefresh, onNotify }: MessagingTabProps) {
  const [channel, setChannel] = useState<'SMS' | 'WHATSAPP' | 'TELEGRAM' | 'SOCIAL_MEDIA'>('SMS');
  const [senderId, setSenderId] = useState('');
  const [messageContent, setMessageContent] = useState('');
  const [messageTimestamp, setMessageTimestamp] = useState('');
  const [screenshotFile, setScreenshotFile] = useState<File | null>(null);
  const [useAiAssist, setUseAiAssist] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [promotingId, setPromotingId] = useState<string | null>(null);
  const [selectedMap, setSelectedMap] = useState<Record<string, Record<string, boolean>>>({});

  async function handleAnalyzeMessage(e: React.FormEvent) {
    e.preventDefault();
    if (!messageContent.trim() && !screenshotFile) return;
    setSubmitting(true);
    try {
      const fd = new FormData();
      fd.append('channel', channel);
      fd.append('sender_id', senderId);
      fd.append('message_content', messageContent);
      if (messageTimestamp) fd.append('message_timestamp', messageTimestamp);
      fd.append('use_ai_assist', String(useAiAssist));
      if (screenshotFile) fd.append('screenshot', screenshotFile);

      const res = await fetch(`/api/investigations/${investigationId}/messaging-analysis`, {
        method: 'POST',
        headers: getApiHeaders(),
        body: fd,
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error || 'Messaging analysis failed.');
      setSenderId('');
      setMessageContent('');
      setMessageTimestamp('');
      setScreenshotFile(null);
      onNotify(`${channel} lure analysed and fingerprinted for cross-case correlation.`);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  function buildMsgCandidates(m: MessagingAnalysisRecord) {
    const items: { key: string; entity_type: string; label: string; value: string; is_sensitive?: boolean }[] = [];
    if (m.sender_id?.trim()) {
      const isPhone = /^(\+|0)\d[\d\s-]{6,}$/.test(m.sender_id.trim());
      const eType =
        m.channel === 'WHATSAPP'
          ? 'whatsapp_account'
          : m.channel === 'TELEGRAM'
          ? 'telegram_account'
          : m.channel === 'SOCIAL_MEDIA'
          ? 'social_media_account'
          : isPhone
          ? 'telephone_number'
          : 'sms_message';
      items.push({
        key: `sender-${m.sender_id}`,
        entity_type: eType,
        label: `${m.channel} Sender: ${m.sender_id}`,
        value: m.sender_id.trim(),
        is_sensitive: eType === 'telephone_number' || eType === 'whatsapp_account',
      });
    }
    (m.phone_numbers || []).forEach((p) => {
      if (!p.startsWith('[MASKED') && !items.some((x) => x.value === p)) {
        items.push({ key: `ph-${p}`, entity_type: 'telephone_number', label: `Extracted Phone: ${p}`, value: p, is_sensitive: true });
      }
    });
    (m.extracted_urls || []).forEach((u) => {
      items.push({ key: `url-${u}`, entity_type: 'url', label: `${m.channel} Lure URL`, value: u });
      try {
        const host = new URL(u).hostname.toLowerCase();
        if (host && !items.some((x) => x.key === `dom-${host}`)) {
          items.push({ key: `dom-${host}`, entity_type: 'domain', label: `Lure Domain: ${host}`, value: host });
        }
      } catch {}
    });
    if (m.claimed_organisation?.trim()) {
      items.push({
        key: `org-${m.claimed_organisation}`,
        entity_type: 'organisation',
        label: `Impersonated Brand: ${m.claimed_organisation}`,
        value: m.claimed_organisation,
      });
    }
    return items;
  }

  async function handleApproveMessaging(m: MessagingAnalysisRecord) {
    const candidates = buildMsgCandidates(m);
    const checks = selectedMap[m.id] || {};
    const chosen = candidates.filter((c) => checks[c.key] !== false);
    if (chosen.length === 0) {
      onNotify('Select at least one indicator to promote.');
      return;
    }
    setPromotingId(m.id);
    try {
      const res = await apiFetch<{ createdEntityIds: string[] }>(`/api/messaging-analysis/${m.id}/approve-entities`, {
        method: 'POST',
        body: JSON.stringify({ items: chosen }),
      });
      onNotify(`Approved and added ${res.createdEntityIds.length} indicator(s) from ${m.channel} analysis to Tree & Graph.`);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setPromotingId(null);
    }
  }

  return (
    <div className="space-y-5">
      <form onSubmit={handleAnalyzeMessage} className="bg-white border border-slate-200 rounded-lg p-5 space-y-3.5 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <MessageSquare className="w-4 h-4 text-cyan-700" />
            Smishing, WhatsApp, Telegram &amp; Social Messaging Analyser
          </h3>
          <label className="inline-flex items-center gap-1.5 text-slate-700 cursor-pointer">
            <input
              type="checkbox"
              checked={useAiAssist}
              onChange={(e) => setUseAiAssist(e.target.checked)}
            />
            <Sparkles className="w-3.5 h-3.5 text-cyan-700" />
            Optional AI-Assisted Extraction (flags output for review)
          </label>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label className="block font-semibold text-slate-700 mb-1">Messaging Channel</label>
            <select
              value={channel}
              onChange={(e) => setChannel(e.target.value as any)}
              className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
            >
              <option value="SMS">SMS / Smishing</option>
              <option value="WHATSAPP">WhatsApp</option>
              <option value="TELEGRAM">Telegram</option>
              <option value="SOCIAL_MEDIA">Social Media DM</option>
            </select>
          </div>
          <div>
            <label className="block font-semibold text-slate-700 mb-1">Sender Number / Handle / ID</label>
            <input
              value={senderId}
              onChange={(e) => setSenderId(e.target.value)}
              placeholder="+27 82 555 0194 or SARS-Alert"
              className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono"
            />
          </div>
          <div>
            <label className="block font-semibold text-slate-700 mb-1">Message Timestamp (Optional)</label>
            <input
              type="datetime-local"
              value={messageTimestamp}
              onChange={(e) => setMessageTimestamp(e.target.value)}
              className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-start">
          <div className="md:col-span-2">
            <label className="block font-semibold text-slate-700 mb-1">Message Transcript / SMS Lure Text</label>
            <textarea
              rows={4}
              value={messageContent}
              onChange={(e) => setMessageContent(e.target.value)}
              placeholder="Paste exact SMS, WhatsApp, or Telegram lure text..."
              className="w-full px-3 py-2 border border-slate-300 rounded-md"
            />
          </div>
          <div className="border border-dashed border-slate-300 rounded-md p-3.5 bg-slate-50 text-center space-y-2">
            <FileUp className="w-5 h-5 text-slate-400 mx-auto" />
            <div className="font-medium text-slate-700">Screenshot Upload (Optional)</div>
            <p className="text-[10px] text-slate-500">Original screenshot is SHA-256 sealed in Evidence Vault.</p>
            <input
              type="file"
              accept="image/*"
              onChange={(e) => setScreenshotFile(e.target.files?.[0] || null)}
              className="w-full text-[11px]"
            />
            {screenshotFile && <div className="font-mono text-[11px] text-cyan-800 truncate">{screenshotFile.name}</div>}
          </div>
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={submitting || (!messageContent.trim() && !screenshotFile)}
            className="inline-flex items-center gap-1.5 px-4 py-2 bg-[#0B192C] hover:bg-[#152D4A] text-white rounded-md font-medium cursor-pointer disabled:opacity-50"
          >
            <MessageSquare className="w-3.5 h-3.5 text-cyan-400" />
            {submitting ? 'Extracting & Fingerprinting...' : 'Analyse Message Lure'}
          </button>
        </div>
      </form>

      {/* Records */}
      <div className="space-y-4">
        {analyses.map((m) => {
          const candidates = buildMsgCandidates(m);
          const checks = selectedMap[m.id] || {};
          return (
            <div key={m.id} className="bg-white border border-slate-200 rounded-lg overflow-hidden text-xs">
              <div className="px-5 py-3 bg-slate-50 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-mono">
                  <span className="font-semibold text-cyan-900">{m.channel}</span>
                  <span>·</span>
                  <SensitiveValue value={m.sender_id || 'Unknown sender'} itemKey={`msg-snd-${m.id}`} entityType="telephone_number" />
                  {m.ai_assisted && <span className="text-amber-800 font-sans font-semibold">· AI-Assisted (Review Required)</span>}
                </div>
                <span className="font-mono text-[11px] text-slate-500">
                  Fingerprint: {m.message_fingerprint?.slice(0, 16)}...
                </span>
              </div>

              <div className="p-5 space-y-3.5">
                {m.message_content && (
                  <div className="p-3 rounded-md bg-slate-50 border border-slate-200 text-slate-800 whitespace-pre-wrap">
                    {m.message_content}
                  </div>
                )}

                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <div className="p-2.5 rounded border border-slate-200">
                    <span className="text-[10px] font-semibold uppercase text-slate-500 block">Claimed Organisation</span>
                    <span className="font-medium text-slate-900">{m.claimed_organisation || 'None detected'}</span>
                  </div>
                  <div className="p-2.5 rounded border border-slate-200">
                    <span className="text-[10px] font-semibold uppercase text-slate-500 block">Payment Instructions</span>
                    <span className="font-medium text-slate-900">{m.payment_instructions || 'None detected'}</span>
                  </div>
                  <div className="p-2.5 rounded border border-slate-200">
                    <span className="text-[10px] font-semibold uppercase text-slate-500 block">Urgency / Threat Cues</span>
                    <span className="text-slate-700">
                      {[...(m.urgency_techniques || []), ...(m.threat_indicators || [])].join(', ') || 'None detected'}
                    </span>
                  </div>
                </div>

                {/* Candidate Indicators */}
                <div className="border-t border-slate-200 pt-3 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-slate-900">
                      Extracted Candidate Indicators ({candidates.length})
                      {m.approved_entity_ids?.length > 0 && (
                        <span className="text-emerald-700 ml-2 font-mono">
                          <CheckCircle2 className="w-3.5 h-3.5 inline mr-0.5" />
                          {m.approved_entity_ids.length} promoted
                        </span>
                      )}
                    </span>
                    <button
                      type="button"
                      disabled={promotingId === m.id || candidates.length === 0}
                      onClick={() => handleApproveMessaging(m)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-emerald-700 hover:bg-emerald-800 text-white rounded font-medium cursor-pointer disabled:opacity-40"
                    >
                      <PlusCircle className="w-3.5 h-3.5" />
                      {promotingId === m.id ? 'Promoting...' : 'Approve & Promote to Tree & Graph'}
                    </button>
                  </div>
                  {candidates.length > 0 && (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-1.5">
                      {candidates.map((c) => {
                        const checked = checks[c.key] !== false;
                        return (
                          <label key={c.key} className="flex items-center gap-2 p-2 rounded border border-slate-200 bg-slate-50/70 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={(e) =>
                                setSelectedMap((prev) => ({
                                  ...prev,
                                  [m.id]: { ...(prev[m.id] || {}), [c.key]: e.target.checked },
                                }))
                              }
                            />
                            <span className="font-mono text-[10px] uppercase text-cyan-800 shrink-0">{c.entity_type}</span>
                            <span className="font-mono text-[11px] text-slate-900 truncate">{c.value}</span>
                          </label>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>
            </div>
          );
        })}
        {analyses.length === 0 && (
          <div className="bg-white border border-slate-200 rounded-lg p-8 text-center text-xs text-slate-500">
            <AlertTriangle className="w-5 h-5 text-slate-300 mx-auto mb-2" />
            No SMS, WhatsApp, or Telegram lures analysed yet. Paste a lure transcript or upload a screenshot above.
          </div>
        )}
      </div>
    </div>
  );
}

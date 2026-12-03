import {
  CheckCircle2,
  Copy,
  Download,
  Edit3,
  Eye,
  EyeOff,
  FileCheck,
  FileText,
  Flag,
  MousePointerClick,
  Plus,
  PlusSquare,
  Printer,
  RotateCcw,
  Save,
  Scale,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Video,
  X,
} from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { apiDownload, apiFetch, getApiHeaders } from '../lib/api';
import { getBlurPixels, usePrivacyBlur } from '../lib/privacyContext';
import {
  EvidenceItem,
  ExportJob,
  Investigation,
  InvestigationEntity,
  InvestigationFinding,
  InvestigatorUser,
  LawEnforcementReferral,
  RedactionMode,
  RedactionProfile,
  ReportSnapshotSummary,
  ReportTemplateDef,
  TakedownCategoryDef,
  TakedownRequest,
} from '../types/investigation';

/* ============================================================================
 * 1. REPORT STUDIO TAB (11 Templates, Redaction Profile Manager, PII Blur & PDF)
 * ========================================================================== */

interface ReportStudioProps {
  investigation: Investigation;
  snapshots: ReportSnapshotSummary[];
  activeUser: InvestigatorUser | null;
  onRefresh: () => void;
  onNotify: (msg: string) => void;
}

interface ProfileFormState {
  id: string | null;
  name: string;
  recipient_category: RedactionProfile['recipient_category'];
  redaction_mode: RedactionMode;
  mask_victim_identity: boolean;
  mask_victim_contact: boolean;
  mask_bank_accounts: boolean;
  mask_ip_addresses: boolean;
  mask_domains: boolean;
  mask_financial_amounts: boolean;
  strip_unrelated_victims: boolean;
  strip_internal_notes: boolean;
  blur_personal_info: boolean;
  description: string;
}

const EMPTY_PROFILE_FORM: ProfileFormState = {
  id: null,
  name: '',
  recipient_category: 'INTERNAL_REVIEW',
  redaction_mode: 'FULL_REDACTION',
  mask_victim_identity: true,
  mask_victim_contact: true,
  mask_bank_accounts: true,
  mask_ip_addresses: false,
  mask_domains: false,
  mask_financial_amounts: false,
  strip_unrelated_victims: true,
  strip_internal_notes: true,
  blur_personal_info: true,
  description: '',
};

const REDACTION_MODE_LABELS: Record<RedactionMode, string> = {
  FULL_REDACTION: 'Full PII Redaction',
  PARTIAL_MASKING: 'Partial Masking',
  PII_ONLY: 'PII Only',
};

export function ReportStudioTab({
  investigation,
  snapshots,
  activeUser,
  onRefresh,
  onNotify,
}: ReportStudioProps) {
  const {
    blurPersonalInfo,
    toggleBlurPersonalInfo,
    redactionProfiles,
    activeRedactionProfileId,
    refreshRedactionProfiles,
    applyRedactionProfile,
    blurIntensity,
    setBlurIntensity,
    addBlurBox,
  } = usePrivacyBlur();

  const [studioView, setStudioView] = useState<'studio' | 'profiles'>('studio');
  const [templates, setTemplates] = useState<ReportTemplateDef[]>([]);
  const [selectedTemplate, setSelectedTemplate] = useState('FULL_CYBERCRIME');
  const [customTitle, setCustomTitle] = useState('');
  const [redactionProfileId, setRedactionProfileId] = useState(activeRedactionProfileId || 'red-saps');
  const [includeImages, setIncludeImages] = useState(true);
  const [includeMap, setIncludeMap] = useState(true);
  const [generating, setGenerating] = useState(false);

  // Redaction Profile Manager form state
  const [profileForm, setProfileForm] = useState<ProfileFormState>(EMPTY_PROFILE_FORM);
  const [savingProfile, setSavingProfile] = useState(false);

  // Printable White-Background Report Preview Modal + Live Video Recording Blur Controls
  const [previewDoc, setPreviewDoc] = useState<{
    snapId: string;
    title: string;
    html: string;
    ref: string;
    profileId: string;
  } | null>(null);
  const [loadingPreview, setLoadingPreview] = useState(false);
  const [iframeClickBlur, setIframeClickBlur] = useState(true);
  const [iframeAutoBlurSensitive, setIframeAutoBlurSensitive] = useState(false);
  const [hidePreviewToolbar, setHidePreviewToolbar] = useState(false);

  useEffect(() => {
    if (activeRedactionProfileId) {
      setRedactionProfileId(activeRedactionProfileId);
    }
  }, [activeRedactionProfileId]);

  function applyIframeBlurSetup(
    doc: Document | null,
    opts: { clickMode: boolean; blurPii: boolean; autoSensitive: boolean; px: number; profile?: RedactionProfile | null }
  ) {
    if (!doc || !doc.head || !doc.body) return;
    let styleEl = doc.getElementById('sa-shield-rec-blur-style') as HTMLStyleElement | null;
    if (!styleEl) {
      styleEl = doc.createElement('style');
      styleEl.id = 'sa-shield-rec-blur-style';
      doc.head.appendChild(styleEl);
    }
    styleEl.textContent = `
      .sa-rec-blurred,
      .sa-pii-blurred {
        filter: blur(${opts.px}px) !important;
        -webkit-filter: blur(${opts.px}px) !important;
        user-select: none !important;
        background: rgba(226, 232, 240, 0.65) !important;
        border-radius: 3px;
        transition: filter 150ms ease;
      }
      @media print {
        .sa-rec-blurred,
        .sa-pii-blurred {
          filter: blur(${opts.px}px) !important;
          -webkit-filter: blur(${opts.px}px) !important;
          color: transparent !important;
          text-shadow: 0 0 ${Math.max(8, opts.px + 2)}px rgba(15, 23, 42, 0.7) !important;
        }
      }
      body.sa-rec-click-mode td:hover,
      body.sa-rec-click-mode p:hover,
      body.sa-rec-click-mode li:hover,
      body.sa-rec-click-mode h1:hover,
      body.sa-rec-click-mode h2:hover,
      body.sa-rec-click-mode h3:hover,
      body.sa-rec-click-mode img:hover,
      body.sa-rec-click-mode .sa-pii-field:hover,
      body.sa-rec-click-mode .sa-auto-token:hover {
        outline: 1px dashed #0891b2;
        outline-offset: 2px;
        cursor: pointer;
      }
    `;
    doc.body.classList.toggle('sa-rec-click-mode', opts.clickMode);

    // One-time wrap of Email, Phone, IP, SA ID, and ZAR tokens into categorised toggleable spans
    if (!doc.body.dataset.saTokensWrapped) {
      doc.body.dataset.saTokensWrapped = '1';
      const tokenRe =
        /([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|(?:\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b)|(?:\+\d{1,3}[\s.-]?(?:\(?\d{1,4}\)?[\s.-]?){2,4}\d{2,4})|(?:\b0[1-9]\d[\s.-]?\d{3}[\s.-]?\d{4}\b)|(?:\b\d{13}\b)|(?:R\s?\d[\d,\s]*(?:\.\d{2})?))/g;
      const walker = doc.createTreeWalker(doc.body, NodeFilter.SHOW_TEXT);
      const textNodes: Text[] = [];
      let n: Node | null;
      while ((n = walker.nextNode())) {
        const parentTag = n.parentElement?.tagName?.toLowerCase();
        if (parentTag === 'script' || parentTag === 'style') continue;
        if (n.nodeValue && tokenRe.test(n.nodeValue)) textNodes.push(n as Text);
        tokenRe.lastIndex = 0;
      }
      for (const tn of textNodes) {
        const raw = tn.nodeValue || '';
        const frag = doc.createDocumentFragment();
        let last = 0;
        tokenRe.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = tokenRe.exec(raw)) !== null) {
          if (m.index > last) frag.appendChild(doc.createTextNode(raw.slice(last, m.index)));
          const val = m[0];
          const span = doc.createElement('span');
          span.className = 'sa-auto-token';
          if (val.includes('@')) span.dataset.piiCat = 'contact';
          else if (/^R\s?\d/.test(val)) span.dataset.piiCat = 'financial';
          else if (/^\d{1,3}(\.\d{1,3}){3}$/.test(val)) span.dataset.piiCat = 'ip';
          else span.dataset.piiCat = 'contact';
          span.textContent = val;
          frag.appendChild(span);
          last = m.index + val.length;
        }
        if (last < raw.length) frag.appendChild(doc.createTextNode(raw.slice(last)));
        tn.parentNode?.replaceChild(frag, tn);
      }
    }

    const prof = opts.profile;
    const shouldBlurCategory = (cat: string | undefined) => {
      if (opts.autoSensitive) return true;
      if (opts.blurPii && (cat === 'personal' || cat === 'contact')) return true;
      if (!prof) return false;
      if (cat === 'personal') return Boolean(prof.mask_victim_identity || prof.blur_personal_info);
      if (cat === 'contact') return Boolean(prof.mask_victim_contact || prof.blur_personal_info);
      if (cat === 'financial') return Boolean(prof.mask_bank_accounts || prof.mask_financial_amounts);
      if (cat === 'ip') return Boolean(prof.mask_ip_addresses);
      if (cat === 'domain') return Boolean(prof.mask_domains);
      return false;
    };

    // Dynamically apply CSS filter blur on semantic PII fields and extracted tokens
    doc.querySelectorAll('.sa-pii-field, .sa-auto-token').forEach((el) => {
      const hEl = el as HTMLElement;
      const cat = hEl.dataset.piiCat || 'personal';
      const blur = shouldBlurCategory(cat);
      hEl.classList.toggle('sa-pii-blurred', blur);
    });

    // Attach single delegated click listener for selective click-to-blur
    if (!doc.body.dataset.saClickBound) {
      doc.body.dataset.saClickBound = '1';
      doc.body.addEventListener('click', (ev) => {
        if (!doc.body.classList.contains('sa-rec-click-mode')) return;
        const target = ev.target as HTMLElement | null;
        if (!target) return;
        const blurTarget = target.closest('.sa-auto-token, .sa-pii-field, td, p, li, h1, h2, h3, img') as HTMLElement | null;
        if (blurTarget) {
          ev.preventDefault();
          ev.stopPropagation();
          if (blurTarget.classList.contains('sa-pii-blurred')) {
            blurTarget.classList.remove('sa-pii-blurred');
          } else {
            blurTarget.classList.toggle('sa-rec-blurred');
          }
        }
      });
    }
  }

  useEffect(() => {
    if (!previewDoc) return;
    const frame = document.getElementById('sa-shield-report-frame') as HTMLIFrameElement | null;
    const prof = redactionProfiles.find((p) => p.id === previewDoc.profileId) || null;
    if (frame?.contentDocument) {
      applyIframeBlurSetup(frame.contentDocument, {
        clickMode: iframeClickBlur,
        blurPii: blurPersonalInfo,
        autoSensitive: iframeAutoBlurSensitive,
        px: getBlurPixels(blurIntensity),
        profile: prof,
      });
    }
  }, [previewDoc, iframeClickBlur, blurPersonalInfo, iframeAutoBlurSensitive, blurIntensity, redactionProfiles]);

  useEffect(() => {
    apiFetch<{ templates: ReportTemplateDef[] }>('/api/report-templates')
      .then((tRes) => setTemplates(tRes.templates || []))
      .catch(() => {});
    refreshRedactionProfiles();
  }, [refreshRedactionProfiles]);

  const currentTpl = templates.find((t) => t.code === selectedTemplate);
  const activeProfileObj = redactionProfiles.find((p) => p.id === (activeRedactionProfileId || redactionProfileId)) || null;

  async function handleGenerateReport(e: React.FormEvent) {
    e.preventDefault();
    setGenerating(true);
    try {
      const res = await apiFetch<{ snapshot: ReportSnapshotSummary }>(
        `/api/investigations/${investigation.id}/report-snapshots`,
        {
          method: 'POST',
          body: JSON.stringify({
            template_code: selectedTemplate,
            title: customTitle.trim() || undefined,
            redaction_profile_id: redactionProfileId,
            include_evidence_images: includeImages,
            include_relationship_map: includeMap,
            blur_personal_info: blurPersonalInfo,
          }),
        }
      );
      onNotify(
        `Generated versioned report ${res.snapshot.report_ref} (PDF, DOCX & HTML${blurPersonalInfo ? ' with Personal Information obscured' : ''}).`
      );
      setCustomTitle('');
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setGenerating(false);
    }
  }

  async function handleApproveSnapshot(snap: ReportSnapshotSummary) {
    try {
      await apiFetch(`/api/report-snapshots/${snap.id}/approve`, { method: 'POST' });
      onNotify(`Approved immutable report snapshot ${snap.report_ref} under four-eyes control.`);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  async function fetchPreviewHtml(snapId: string, title: string, ref: string, profileId: string, useBlurPii: boolean) {
    setLoadingPreview(true);
    try {
      const qs = new URLSearchParams({ inline: 'true' });
      if (useBlurPii) qs.set('blur_pii', 'true');
      if (profileId) qs.set('profile_id', profileId);
      const res = await fetch(`/api/report-snapshots/${snapId}/download/html?${qs.toString()}`, {
        headers: getApiHeaders(),
      });
      if (!res.ok) throw new Error('Unable to load printable HTML report.');
      const html = await res.text();
      setPreviewDoc({ snapId, title, html, ref, profileId });
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setLoadingPreview(false);
    }
  }

  async function handleOpenHtmlPreview(snap: ReportSnapshotSummary) {
    const chosenProfile = activeRedactionProfileId || snap.redaction_profile_id || redactionProfileId;
    await fetchPreviewHtml(snap.id, snap.title, snap.report_ref, chosenProfile, blurPersonalInfo);
  }

  function handleDownloadPdf(snap: { id: string; report_ref: string }, profileOverride?: string) {
    const qs = new URLSearchParams();
    const effectiveProfile = profileOverride || activeRedactionProfileId || '';
    if (blurPersonalInfo) qs.set('blur_pii', 'true');
    if (effectiveProfile) qs.set('profile_id', effectiveProfile);
    const suffix = blurPersonalInfo ? '_PII_OBSCURED' : '';
    const queryStr = qs.toString() ? `?${qs.toString()}` : '';
    apiDownload(`/api/report-snapshots/${snap.id}/download/pdf${queryStr}`, `${snap.report_ref}${suffix}.pdf`);
  }

  async function handleSaveProfile(e: React.FormEvent) {
    e.preventDefault();
    if (!profileForm.name.trim()) return;
    setSavingProfile(true);
    try {
      if (profileForm.id) {
        const res = await apiFetch<{ profile: RedactionProfile }>(`/api/redaction-profiles/${profileForm.id}`, {
          method: 'PATCH',
          body: JSON.stringify(profileForm),
        });
        onNotify(`Updated Redaction Profile "${res.profile.name}".`);
      } else {
        const res = await apiFetch<{ profile: RedactionProfile }>('/api/redaction-profiles', {
          method: 'POST',
          body: JSON.stringify(profileForm),
        });
        onNotify(`Saved custom Redaction Profile "${res.profile.name}". You can now toggle it in any report.`);
        setRedactionProfileId(res.profile.id);
      }
      setProfileForm(EMPTY_PROFILE_FORM);
      await refreshRedactionProfiles();
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setSavingProfile(false);
    }
  }

  function startEditProfile(prof: RedactionProfile, duplicate = false) {
    setProfileForm({
      id: duplicate ? null : prof.id,
      name: duplicate ? `${prof.name} (Custom)` : prof.name,
      recipient_category: prof.recipient_category,
      redaction_mode: prof.redaction_mode || 'FULL_REDACTION',
      mask_victim_identity: Boolean(prof.mask_victim_identity),
      mask_victim_contact: Boolean(prof.mask_victim_contact),
      mask_bank_accounts: Boolean(prof.mask_bank_accounts),
      mask_ip_addresses: Boolean(prof.mask_ip_addresses),
      mask_domains: Boolean(prof.mask_domains),
      mask_financial_amounts: Boolean(prof.mask_financial_amounts),
      strip_unrelated_victims: Boolean(prof.strip_unrelated_victims),
      strip_internal_notes: Boolean(prof.strip_internal_notes),
      blur_personal_info: Boolean(prof.blur_personal_info),
      description: prof.description || '',
    });
    setStudioView('profiles');
  }

  async function handleDeleteProfile(prof: RedactionProfile) {
    try {
      await apiFetch(`/api/redaction-profiles/${prof.id}`, { method: 'DELETE' });
      onNotify(`Deleted custom Redaction Profile "${prof.name}".`);
      if (activeRedactionProfileId === prof.id) applyRedactionProfile(null);
      if (redactionProfileId === prof.id) setRedactionProfileId('red-saps');
      await refreshRedactionProfiles();
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  return (
    <div className="space-y-5">
      {/* Persistent Report Studio Privacy & Settings Control Bar */}
      <div className="bg-[#0B192C] text-slate-100 border border-slate-800 rounded-lg px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setStudioView('studio')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded font-medium cursor-pointer ${
              studioView === 'studio'
                ? 'bg-cyan-500 text-slate-950 font-semibold'
                : 'bg-slate-800/80 text-slate-200 hover:bg-slate-700'
            }`}
          >
            <FileText className="w-3.5 h-3.5" />
            Report Generator &amp; Snapshots
          </button>
          <button
            type="button"
            onClick={() => setStudioView('profiles')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded font-medium cursor-pointer ${
              studioView === 'profiles'
                ? 'bg-cyan-500 text-slate-950 font-semibold'
                : 'bg-slate-800/80 text-slate-200 hover:bg-slate-700'
            }`}
          >
            <Settings2 className="w-3.5 h-3.5" />
            Redaction Profile Manager ({redactionProfiles.length})
          </button>
        </div>

        {/* Persistent 'Blur Personal Information' Toggle (applies to Preview & Exported PDF) */}
        <div className="flex flex-wrap items-center gap-3">
          <label className="inline-flex items-center gap-2.5 cursor-pointer select-none bg-slate-900/90 border border-slate-700 rounded-md px-3 py-1.5">
            <input
              type="checkbox"
              checked={blurPersonalInfo}
              onChange={toggleBlurPersonalInfo}
              className="sr-only"
            />
            <span
              className={`relative inline-flex h-4 w-8 items-center rounded-full transition-colors ${
                blurPersonalInfo ? 'bg-cyan-500' : 'bg-slate-600'
              }`}
            >
              <span
                className={`inline-block h-3 w-3 transform rounded-full bg-white transition-transform ${
                  blurPersonalInfo ? 'translate-x-4' : 'translate-x-0.5'
                }`}
              />
            </span>
            <span className="font-semibold text-white whitespace-nowrap flex items-center gap-1.5">
              {blurPersonalInfo ? (
                <EyeOff className="w-3.5 h-3.5 text-cyan-400" />
              ) : (
                <Eye className="w-3.5 h-3.5 text-slate-400" />
              )}
              Blur Personal Information
            </span>
            <span className="text-[10px] font-mono text-cyan-300 hidden sm:inline">
              {blurPersonalInfo ? 'ACTIVE (PREVIEW & PDF)' : 'OFF'}
            </span>
          </label>
        </div>
      </div>

      {studioView === 'profiles' ? (
        /* ==================== REDACTION PROFILE MANAGER (SETTINGS) ==================== */
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 text-xs">
          {/* Create / Edit Profile Form */}
          <form
            onSubmit={handleSaveProfile}
            className="lg:col-span-5 bg-white border border-slate-200 rounded-lg p-5 space-y-4 h-fit"
          >
            <div className="flex items-center justify-between gap-2 border-b border-slate-100 pb-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-cyan-700" />
                  {profileForm.id ? 'Edit Redaction Profile' : 'Create Custom Redaction Profile'}
                </h3>
                <p className="text-[11px] text-slate-500 mt-0.5">
                  Save reusable redaction rules to quickly toggle when opening any investigation report.
                </p>
              </div>
              {profileForm.id && (
                <button
                  type="button"
                  onClick={() => setProfileForm(EMPTY_PROFILE_FORM)}
                  className="text-[11px] text-slate-500 hover:text-slate-800 underline cursor-pointer"
                >
                  Cancel Edit
                </button>
              )}
            </div>

            <div className="space-y-3">
              <div>
                <label className="block font-semibold text-slate-700 mb-1">Profile Name *</label>
                <input
                  required
                  maxLength={100}
                  value={profileForm.name}
                  onChange={(e) => setProfileForm((f) => ({ ...f, name: e.target.value }))}
                  placeholder="e.g. YouTube Walkthrough — Partial PII"
                  className="w-full px-3 py-2 border border-slate-300 rounded-md"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Redaction Mode</label>
                  <select
                    value={profileForm.redaction_mode}
                    onChange={(e) => {
                      const mode = e.target.value as RedactionMode;
                      setProfileForm((f) => ({
                        ...f,
                        redaction_mode: mode,
                        ...(mode === 'PII_ONLY'
                          ? {
                              mask_victim_identity: true,
                              mask_victim_contact: true,
                              mask_bank_accounts: false,
                              mask_ip_addresses: false,
                              mask_domains: false,
                              mask_financial_amounts: false,
                              blur_personal_info: true,
                            }
                          : mode === 'FULL_REDACTION'
                          ? {
                              mask_victim_identity: true,
                              mask_victim_contact: true,
                              mask_bank_accounts: true,
                              mask_ip_addresses: true,
                              mask_financial_amounts: true,
                              blur_personal_info: true,
                            }
                          : {}),
                      }));
                    }}
                    className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
                  >
                    <option value="FULL_REDACTION">Full PII Redaction</option>
                    <option value="PARTIAL_MASKING">Partial Masking</option>
                    <option value="PII_ONLY">PII Only</option>
                  </select>
                </div>

                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Audience Category</label>
                  <select
                    value={profileForm.recipient_category}
                    onChange={(e) =>
                      setProfileForm((f) => ({
                        ...f,
                        recipient_category: e.target.value as RedactionProfile['recipient_category'],
                      }))
                    }
                    className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
                  >
                    <option value="INTERNAL_REVIEW">Internal / Video Recording</option>
                    <option value="PUBLIC_ADVISORY">Public Advisory (TLP:CLEAR)</option>
                    <option value="ABUSE_PROVIDER">Infrastructure Abuse Desk</option>
                    <option value="BANK_FIU">Bank / Financial Fraud</option>
                    <option value="SAPS_HAWKS">SAPS / Law Enforcement</option>
                  </select>
                </div>
              </div>

              <div className="border border-slate-200 rounded-md p-3 bg-slate-50 space-y-2">
                <div className="font-semibold text-slate-800 text-[11px] uppercase tracking-wide">
                  Sensitive Field Redaction Rules
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px] text-slate-700">
                  {[
                    { key: 'mask_victim_identity', label: 'Victim Identity & Statements' },
                    { key: 'mask_victim_contact', label: 'Emails, Phones & Messaging IDs' },
                    { key: 'mask_bank_accounts', label: 'Bank Accounts & Transactions' },
                    { key: 'mask_ip_addresses', label: 'IP Addresses (IPv4 / IPv6)' },
                    { key: 'mask_financial_amounts', label: 'Financial Loss Figures (ZAR)' },
                    { key: 'mask_domains', label: 'Domains & Phishing URLs' },
                    { key: 'strip_unrelated_victims', label: 'Strip Unrelated Victims' },
                    { key: 'strip_internal_notes', label: 'Strip Internal Analyst Notes' },
                  ].map((rule) => (
                    <label key={rule.key} className="inline-flex items-center gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={Boolean((profileForm as any)[rule.key])}
                        onChange={(e) =>
                          setProfileForm((f) => ({ ...f, [rule.key]: e.target.checked }))
                        }
                      />
                      <span>{rule.label}</span>
                    </label>
                  ))}
                </div>
                <div className="pt-2 border-t border-slate-200">
                  <label className="inline-flex items-center gap-2 cursor-pointer font-semibold text-cyan-900">
                    <input
                      type="checkbox"
                      checked={profileForm.blur_personal_info}
                      onChange={(e) =>
                        setProfileForm((f) => ({ ...f, blur_personal_info: e.target.checked }))
                      }
                    />
                    <span>Enable CSS Blur &amp; PDF PII Obscuring automatically when toggled</span>
                  </label>
                </div>
              </div>

              <div>
                <label className="block font-semibold text-slate-700 mb-1">Description / Recording Notes</label>
                <textarea
                  rows={2}
                  maxLength={500}
                  value={profileForm.description}
                  onChange={(e) => setProfileForm((f) => ({ ...f, description: e.target.value }))}
                  placeholder="Describe when investigators should apply this redaction profile..."
                  className="w-full px-3 py-2 border border-slate-300 rounded-md"
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-100">
              <button
                type="submit"
                disabled={savingProfile}
                className="inline-flex items-center gap-1.5 px-4 py-2 bg-[#0B192C] hover:bg-[#152D4A] text-white rounded-md font-medium cursor-pointer disabled:opacity-50"
              >
                {profileForm.id ? <Save className="w-3.5 h-3.5 text-cyan-400" /> : <Plus className="w-3.5 h-3.5 text-cyan-400" />}
                {savingProfile ? 'Saving...' : profileForm.id ? 'Update Redaction Profile' : 'Save Redaction Profile'}
              </button>
            </div>
          </form>

          {/* Saved Redaction Profiles Directory */}
          <div className="lg:col-span-7 bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">
                  Saved Redaction Profiles ({redactionProfiles.length})
                </h3>
                <p className="text-[11px] text-slate-500">
                  Click &ldquo;Apply Active&rdquo; to activate a profile immediately across report previews and workspace reports.
                </p>
              </div>
            </div>

            <div className="divide-y divide-slate-100">
              {redactionProfiles.map((prof) => {
                const isActive = activeRedactionProfileId === prof.id;
                const mode = prof.redaction_mode || 'FULL_REDACTION';
                const activeRules = [
                  prof.mask_victim_identity && 'Victim PII',
                  prof.mask_victim_contact && 'Emails/Phones',
                  prof.mask_bank_accounts && 'Bank Accounts',
                  prof.mask_ip_addresses && 'IPs',
                  prof.mask_financial_amounts && 'ZAR Amounts',
                  prof.mask_domains && 'Domains/URLs',
                  prof.blur_personal_info && 'Auto-Blur PII',
                ].filter(Boolean) as string[];

                return (
                  <div
                    key={prof.id}
                    className={`p-4 flex flex-wrap items-start justify-between gap-3 ${
                      isActive ? 'bg-cyan-50/60' : 'bg-white'
                    }`}
                  >
                    <div className="space-y-1 min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-semibold text-slate-900">{prof.name}</span>
                        <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-100 border border-slate-200 text-slate-700">
                          {REDACTION_MODE_LABELS[mode]}
                        </span>
                        <span className="font-mono text-[10px] text-slate-500">
                          {prof.is_system ? 'PRESET' : 'CUSTOM'}
                        </span>
                        {isActive && (
                          <span className="font-mono text-[10px] font-semibold text-cyan-800">
                            ● ACTIVE IN WORKSPACE
                          </span>
                        )}
                      </div>
                      <p className="text-[11px] text-slate-600 leading-relaxed">{prof.description}</p>
                      <div className="text-[10px] font-mono text-slate-500">
                        Rules: {activeRules.length > 0 ? activeRules.join(' · ') : 'Minimal redaction (authorised disclosure)'}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        onClick={() => {
                          applyRedactionProfile(isActive ? null : prof.id);
                          if (!isActive) {
                            setRedactionProfileId(prof.id);
                            onNotify(`Activated Redaction Profile "${prof.name}" across reports & preview.`);
                          } else {
                            onNotify('Cleared active workspace Redaction Profile override.');
                          }
                        }}
                        className={`px-2.5 py-1 rounded border font-medium cursor-pointer ${
                          isActive
                            ? 'bg-[#0B192C] text-cyan-300 border-[#0B192C]'
                            : 'bg-white text-slate-800 border-slate-300 hover:bg-slate-50'
                        }`}
                      >
                        {isActive ? 'Active' : 'Apply Active'}
                      </button>
                      <button
                        type="button"
                        onClick={() => startEditProfile(prof, true)}
                        title="Duplicate as a custom editable profile"
                        className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 bg-white hover:bg-slate-50 text-slate-700 cursor-pointer"
                      >
                        <Copy className="w-3 h-3" />
                        Clone
                      </button>
                      {(!prof.is_system || activeUser?.role === 'ADMIN') && (
                        <button
                          type="button"
                          onClick={() => startEditProfile(prof, false)}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 bg-white hover:bg-slate-50 text-slate-700 cursor-pointer"
                        >
                          <Edit3 className="w-3 h-3" />
                          Edit
                        </button>
                      )}
                      {!prof.is_system && (
                        <button
                          type="button"
                          onClick={() => handleDeleteProfile(prof)}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded border border-red-200 bg-white hover:bg-red-50 text-red-700 cursor-pointer"
                        >
                          <Trash2 className="w-3 h-3" />
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      ) : (
        /* ==================== REPORT GENERATOR & SNAPSHOTS ==================== */
        <>
          <form onSubmit={handleGenerateReport} className="bg-white border border-slate-200 rounded-lg p-5 space-y-4 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
                  <FileText className="w-4 h-4 text-cyan-700" />
                  SA Shield Report Studio (11 Institutional Templates)
                </h3>
                <p className="text-[11px] text-slate-500 mt-0.5">
                  Generates clean white-background printable HTML, paginated PDF, and editable DOCX snapshots with embedded relationship maps and active Redaction Profile controls.
                </p>
              </div>
              {activeProfileObj && (
                <div className="text-[11px] font-mono text-cyan-900 bg-cyan-50 border border-cyan-200 rounded px-2.5 py-1">
                  Profile: {activeProfileObj.name}
                </div>
              )}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block font-semibold text-slate-700 mb-1">1. Select Report Template</label>
                <select
                  value={selectedTemplate}
                  onChange={(e) => {
                    setSelectedTemplate(e.target.value);
                    const found = templates.find((t) => t.code === e.target.value);
                    if (found?.defaultRedactionProfileId && !activeRedactionProfileId) {
                      setRedactionProfileId(found.defaultRedactionProfileId);
                    }
                  }}
                  className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white"
                >
                  {templates.map((t) => (
                    <option key={t.code} value={t.code}>
                      {t.name} — ({t.audience})
                    </option>
                  ))}
                </select>
                {currentTpl && (
                  <p className="text-[11px] text-slate-500 mt-1.5 leading-relaxed">{currentTpl.description}</p>
                )}
              </div>

              <div className="space-y-3">
                <div>
                  <div className="flex items-center justify-between mb-1">
                    <label className="font-semibold text-slate-700">2. Redaction Profile</label>
                    <button
                      type="button"
                      onClick={() => setStudioView('profiles')}
                      className="text-[11px] text-cyan-800 hover:underline cursor-pointer"
                    >
                      Manage Custom Profiles →
                    </button>
                  </div>
                  <select
                    value={redactionProfileId}
                    onChange={(e) => {
                      setRedactionProfileId(e.target.value);
                      applyRedactionProfile(e.target.value);
                    }}
                    className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white"
                  >
                    {redactionProfiles.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name} ({REDACTION_MODE_LABELS[p.redaction_mode || 'FULL_REDACTION']})
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Custom Report Title (Optional)</label>
                  <input
                    value={customTitle}
                    onChange={(e) => setCustomTitle(e.target.value)}
                    placeholder={`${investigation.case_ref} — ${currentTpl?.name || 'Investigation Report'}`}
                    className="w-full px-3 py-2 border border-slate-300 rounded-md"
                  />
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-100">
              <div className="flex flex-wrap items-center gap-4 text-slate-700">
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input type="checkbox" checked={includeMap} onChange={(e) => setIncludeMap(e.target.checked)} />
                  Embed Sanitized Relationship Map SVG
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input type="checkbox" checked={includeImages} onChange={(e) => setIncludeImages(e.target.checked)} />
                  Include Approved Evidence Exhibits
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer font-medium text-cyan-900">
                  <input type="checkbox" checked={blurPersonalInfo} onChange={toggleBlurPersonalInfo} />
                  Obscure / Blur Personal Info in Preview &amp; Exported PDF
                </label>
              </div>
              <button
                type="submit"
                disabled={generating}
                className="inline-flex items-center gap-1.5 px-4 py-2 bg-[#0B192C] hover:bg-[#152D4A] text-white rounded-md font-medium cursor-pointer disabled:opacity-50"
              >
                <FileCheck className="w-4 h-4 text-cyan-400" />
                {generating ? 'Rendering PDF, DOCX & HTML...' : 'Generate Versioned Report Snapshot'}
              </button>
            </div>
          </form>

          {/* Generated Versioned Snapshots */}
          <div className="bg-white border border-slate-200 rounded-lg overflow-hidden text-xs">
            <div className="px-5 py-3.5 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-900">Generated Report Snapshots ({snapshots.length})</h3>
              <span className="text-[11px] text-slate-500">
                {blurPersonalInfo
                  ? 'Blur Personal Information is ON — PDF downloads & previews automatically obscure PII.'
                  : 'Four-eyes approval locks immutable report snapshots.'}
              </span>
            </div>
            <div className="divide-y divide-slate-100">
              {snapshots.map((snap) => {
                const canApprove =
                  snap.status === 'DRAFT' &&
                  Boolean(activeUser?.can_approve_disclosures) &&
                  activeUser?.id !== snap.created_by;
                return (
                  <div key={snap.id} className="p-4 flex flex-wrap items-center justify-between gap-4">
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                        <span className="font-semibold text-cyan-800">{snap.report_ref}</span>
                        <span>·</span>
                        <span>v{snap.version_number}</span>
                        <span>·</span>
                        <span className={snap.status === 'APPROVED' ? 'text-emerald-700 font-semibold' : 'text-amber-700 font-semibold'}>
                          {snap.status === 'APPROVED' ? 'APPROVED (IMMUTABLE)' : 'DRAFT — PENDING FOUR-EYES REVIEW'}
                        </span>
                      </div>
                      <div className="text-sm font-semibold text-slate-900">{snap.title}</div>
                      <div className="text-[11px] text-slate-500 font-mono">
                        {snap.template_name} · Prepared by {snap.created_by_name || snap.created_by}
                        {snap.approved_by_name ? ` · Approved by ${snap.approved_by_name}` : ''} · SHA-256: {snap.sha256_hash.slice(0, 16)}...
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        onClick={() => handleOpenHtmlPreview(snap)}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-slate-300 bg-white hover:bg-slate-50 text-slate-800 cursor-pointer"
                      >
                        <Eye className="w-3.5 h-3.5" />
                        Preview / Print
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDownloadPdf(snap)}
                        className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded border cursor-pointer ${
                          blurPersonalInfo
                            ? 'border-cyan-400 bg-cyan-50 text-cyan-950 font-medium hover:bg-cyan-100'
                            : 'border-slate-300 bg-white hover:bg-slate-50 text-slate-800'
                        }`}
                      >
                        <Download className="w-3.5 h-3.5 text-cyan-700" />
                        {blurPersonalInfo ? 'PDF (PII Obscured)' : 'PDF'}
                      </button>
                      <button
                        type="button"
                        onClick={() => apiDownload(`/api/report-snapshots/${snap.id}/download/docx`, `${snap.report_ref}.docx`)}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-slate-300 bg-white hover:bg-slate-50 text-slate-800 cursor-pointer"
                      >
                        <Download className="w-3.5 h-3.5 text-cyan-700" />
                        DOCX
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          const qs = blurPersonalInfo ? '?blur_pii=true' : '';
                          apiDownload(
                            `/api/report-snapshots/${snap.id}/download/html${qs}`,
                            `${snap.report_ref}${blurPersonalInfo ? '_PII_BLURRED' : ''}.html`
                          );
                        }}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-slate-300 bg-white hover:bg-slate-50 text-slate-800 cursor-pointer"
                      >
                        <Download className="w-3.5 h-3.5 text-cyan-700" />
                        HTML
                      </button>
                      {snap.status === 'DRAFT' && (
                        <button
                          type="button"
                          disabled={!canApprove}
                          title={
                            canApprove
                              ? 'Approve and lock this immutable report snapshot'
                              : 'Four-eyes control requires an independent Senior Reviewer with disclosure approval rights'
                          }
                          onClick={() => handleApproveSnapshot(snap)}
                          className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-emerald-700 hover:bg-emerald-800 text-white font-medium disabled:opacity-40 cursor-pointer"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          Approve
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
              {snapshots.length === 0 && (
                <div className="p-8 text-center text-slate-500">
                  No versioned report snapshots generated for {investigation.case_ref} yet. Select a template above to create one.
                </div>
              )}
            </div>
          </div>
        </>
      )}

      {/* White-Background Printable Preview Modal with Live Redaction Profile & PII Blur Controls */}
      {previewDoc && (
        <div className="fixed inset-0 z-50 bg-slate-950/75 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg w-full max-w-5xl h-[92vh] flex flex-col overflow-hidden shadow-2xl">
            <div className="px-5 py-3 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2 bg-[#0B192C] text-white text-xs">
              <span className="font-mono font-semibold">
                {previewDoc.ref} — Printable Report Preview
                {loadingPreview ? ' (Applying Profile...)' : ''}
              </span>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => setHidePreviewToolbar((v) => !v)}
                  className="inline-flex items-center gap-1 px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 rounded cursor-pointer"
                >
                  <Video className="w-3.5 h-3.5" />
                  {hidePreviewToolbar ? 'Show Blur Bar' : 'Clean Recording View'}
                </button>
                <button
                  type="button"
                  onClick={() =>
                    handleDownloadPdf({ id: previewDoc.snapId, report_ref: previewDoc.ref }, previewDoc.profileId)
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1 bg-slate-800 hover:bg-slate-700 text-white border border-slate-700 font-medium rounded cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5 text-cyan-400" />
                  {blurPersonalInfo ? 'Export Blurred PDF' : 'Export PDF'}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    const frame = document.getElementById('sa-shield-report-frame') as HTMLIFrameElement | null;
                    frame?.contentWindow?.print();
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold rounded cursor-pointer"
                >
                  <Printer className="w-3.5 h-3.5" />
                  Print
                </button>
                <button type="button" onClick={() => setPreviewDoc(null)} className="text-slate-300 hover:text-white cursor-pointer">
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>

            {!hidePreviewToolbar && (
              <div className="px-5 py-2.5 bg-slate-100 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                <div className="flex flex-wrap items-center gap-2">
                  {/* Persistent Blur Personal Information Toggle inside Preview */}
                  <button
                    type="button"
                    onClick={toggleBlurPersonalInfo}
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded border font-semibold cursor-pointer ${
                      blurPersonalInfo
                        ? 'bg-[#0B192C] text-cyan-300 border-[#0B192C]'
                        : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-50'
                    }`}
                  >
                    {blurPersonalInfo ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    Blur Personal Info: {blurPersonalInfo ? 'ON' : 'OFF'}
                  </button>

                  {/* Quick Redaction Profile Switcher */}
                  <select
                    value={previewDoc.profileId}
                    onChange={(e) => {
                      const nextPid = e.target.value;
                      applyRedactionProfile(nextPid);
                      const prof = redactionProfiles.find((p) => p.id === nextPid);
                      const nextBlur = prof?.blur_personal_info !== undefined ? Boolean(prof.blur_personal_info) : blurPersonalInfo;
                      fetchPreviewHtml(previewDoc.snapId, previewDoc.title, previewDoc.ref, nextPid, nextBlur);
                    }}
                    className="px-2 py-1 border border-slate-300 rounded bg-white text-slate-800 font-medium"
                    title="Quickly switch Redaction Profile"
                  >
                    {redactionProfiles.map((p) => (
                      <option key={p.id} value={p.id}>
                        Profile: {p.name}
                      </option>
                    ))}
                  </select>

                  <button
                    type="button"
                    onClick={() => setIframeClickBlur((v) => !v)}
                    className={`inline-flex items-center gap-1 px-2.5 py-1 rounded border font-medium cursor-pointer ${
                      iframeClickBlur
                        ? 'bg-cyan-100 text-cyan-950 border-cyan-400'
                        : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-50'
                    }`}
                  >
                    <MousePointerClick className="w-3.5 h-3.5" />
                    {iframeClickBlur ? 'Click-to-Blur: ON' : 'Click-to-Blur: OFF'}
                  </button>

                  <button
                    type="button"
                    onClick={() => setIframeAutoBlurSensitive((v) => !v)}
                    className={`inline-flex items-center gap-1 px-2 py-1 rounded border font-medium cursor-pointer ${
                      iframeAutoBlurSensitive
                        ? 'bg-cyan-100 text-cyan-950 border-cyan-400'
                        : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-50'
                    }`}
                  >
                    {iframeAutoBlurSensitive ? 'All Tokens Blurred' : 'Blur All Tokens'}
                  </button>

                  <button
                    type="button"
                    onClick={addBlurBox}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-300 bg-white hover:bg-slate-50 text-slate-800 font-medium cursor-pointer"
                  >
                    <PlusSquare className="w-3.5 h-3.5 text-cyan-700" />
                    + Blur Box
                  </button>
                </div>

                <div className="flex items-center gap-2">
                  <div className="inline-flex items-center gap-1 bg-white border border-slate-300 rounded p-0.5">
                    {(['light', 'medium', 'heavy'] as const).map((lvl) => (
                      <button
                        key={lvl}
                        type="button"
                        onClick={() => setBlurIntensity(lvl)}
                        className={`px-1.5 py-0.5 rounded capitalize cursor-pointer ${
                          blurIntensity === lvl ? 'bg-[#0B192C] text-white font-semibold' : 'text-slate-600 hover:text-slate-900'
                        }`}
                      >
                        {lvl}
                      </button>
                    ))}
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setIframeAutoBlurSensitive(false);
                      const frame = document.getElementById('sa-shield-report-frame') as HTMLIFrameElement | null;
                      frame?.contentDocument?.querySelectorAll('.sa-rec-blurred').forEach((el) => {
                        el.classList.remove('sa-rec-blurred');
                      });
                    }}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-300 bg-white hover:bg-slate-50 text-slate-700 cursor-pointer"
                  >
                    <RotateCcw className="w-3 h-3" /> Clear Click Blurs
                  </button>
                </div>
              </div>
            )}

            <iframe
              id="sa-shield-report-frame"
              title={previewDoc.title}
              srcDoc={previewDoc.html}
              onLoad={(e) => {
                const frame = e.currentTarget;
                const prof = redactionProfiles.find((p) => p.id === previewDoc.profileId) || null;
                applyIframeBlurSetup(frame.contentDocument, {
                  clickMode: iframeClickBlur,
                  blurPii: blurPersonalInfo,
                  autoSensitive: iframeAutoBlurSensitive,
                  px: getBlurPixels(blurIntensity),
                  profile: prof,
                });
              }}
              className="flex-1 w-full bg-white"
            />
          </div>
        </div>
      )}
    </div>
  );
}

/* ============================================================================
 * 2. GUIDED TAKEDOWN GENERATOR TAB (9 Recipient Categories, 5 Export Formats)
 * ========================================================================== */

interface GuidedTakedownProps {
  investigation: Investigation;
  entities: InvestigationEntity[];
  takedowns: TakedownRequest[];
  prefillEntity?: InvestigationEntity | null;
  onClearPrefill?: () => void;
  onRefresh: () => void;
  onNotify: (msg: string) => void;
}

export function GuidedTakedownTab({
  investigation,
  entities,
  takedowns,
  prefillEntity,
  onClearPrefill,
  onRefresh,
  onNotify,
}: GuidedTakedownProps) {
  const [categories, setCategories] = useState<TakedownCategoryDef[]>([]);
  const [categoryCode, setCategoryCode] = useState('REGISTRAR');
  const [providerName, setProviderName] = useState('');
  const [indicator, setIndicator] = useState('');
  const [maliciousUrls, setMaliciousUrls] = useState('');
  const [impersonatedOrg, setImpersonatedOrg] = useState(investigation.impersonated_brands || '');
  const [activityDesc, setActivityDesc] = useState('');
  const [requestedMitigation, setRequestedMitigation] = useState('');
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    apiFetch<{ categories: TakedownCategoryDef[] }>('/api/takedown-categories')
      .then((res) => {
        const cats = res.categories || [];
        setCategories(cats);
        if (cats[0] && !requestedMitigation) {
          setRequestedMitigation(cats[0].defaultMitigation);
        }
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (prefillEntity) {
      setIndicator(prefillEntity.value);
      if (prefillEntity.entity_type === 'url') setMaliciousUrls(prefillEntity.value);
      if (prefillEntity.entity_type === 'telephone_number' || prefillEntity.entity_type === 'sms_message') setCategoryCode('TELECOM');
      else if (prefillEntity.entity_type === 'bank_account') setCategoryCode('BANK');
      else if (prefillEntity.entity_type === 'crypto_wallet') setCategoryCode('CRYPTO_EXCHANGE');
      else if (prefillEntity.entity_type === 'ip_address' || prefillEntity.entity_type === 'hosting_provider') setCategoryCode('HOSTING');
      else setCategoryCode('REGISTRAR');
    }
  }, [prefillEntity]);

  const activeCat = categories.find((c) => c.code === categoryCode);

  async function handleCreateTakedown(e: React.FormEvent) {
    e.preventDefault();
    if (!providerName.trim() || !indicator.trim()) return;
    setSubmitting(true);
    try {
      await apiFetch('/api/takedowns', {
        method: 'POST',
        body: JSON.stringify({
          investigation_id: investigation.id,
          entity_id: prefillEntity?.id || null,
          provider_name: providerName.trim(),
          request_type: activeCat?.defaultRequestType || 'PHISHING_WEBSITE_TAKEDOWN',
          reported_indicator: indicator.trim(),
          malicious_urls: maliciousUrls.trim() || indicator.trim(),
          impersonated_org: impersonatedOrg.trim(),
          activity_description:
            activityDesc.trim() ||
            `Deceptive ${investigation.classification} activity observed impersonating ${impersonatedOrg || 'South African organisation'} (${investigation.case_ref}).`,
          requested_mitigation: requestedMitigation.trim() || activeCat?.defaultMitigation || '',
        }),
      });
      setProviderName('');
      setIndicator('');
      setMaliciousUrls('');
      setActivityDesc('');
      onClearPrefill?.();
      onNotify('Guided takedown request drafted (human approval required before external submission).');
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  async function handleCopyPlainEmail(td: TakedownRequest) {
    try {
      const res = await fetch(`/api/takedowns/${td.id}/export/txt`, { headers: getApiHeaders() });
      if (!res.ok) throw new Error('Unable to fetch plain-text takedown email.');
      const txt = await res.text();
      await navigator.clipboard.writeText(txt);
      onNotify(`Copied POPIA-minimised plain-text takedown notice (${td.request_ref}) to clipboard.`);
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  async function handleUpdateStatus(td: TakedownRequest, nextStatus: string) {
    try {
      await apiFetch(`/api/takedowns/${td.id}/status`, {
        method: 'PATCH',
        body: JSON.stringify({ status: nextStatus, notes: `Updated to ${nextStatus} from Workspace Takedown Centre.` }),
      });
      onNotify(`Takedown ${td.request_ref} moved to ${nextStatus}.`);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  return (
    <div className="space-y-5">
      <form onSubmit={handleCreateTakedown} className="bg-white border border-slate-200 rounded-lg p-5 space-y-4 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <Flag className="w-4 h-4 text-red-700" />
              Guided Provider Takedown &amp; Abuse Request Generator
            </h3>
            <p className="text-[11px] text-slate-500 mt-0.5">
              POPIA-minimised provider submissions. No external emails are sent automatically — every request passes human review and exports in TXT, HTML, PDF, DOCX, or Supporting Evidence ZIP.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label className="block font-semibold text-slate-700 mb-1">1. Recipient Category ({categories.length})</label>
            <select
              value={categoryCode}
              onChange={(e) => {
                setCategoryCode(e.target.value);
                const found = categories.find((c) => c.code === e.target.value);
                if (found) setRequestedMitigation(found.defaultMitigation);
              }}
              className="w-full px-2.5 py-2 border border-slate-300 rounded-md bg-white"
            >
              {categories.map((c) => (
                <option key={c.code} value={c.code}>
                  {c.label}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block font-semibold text-slate-700 mb-1">2. Recipient / Abuse Desk Name *</label>
            <input
              required
              value={providerName}
              onChange={(e) => setProviderName(e.target.value)}
              placeholder="e.g. ZACR Abuse Desk, Cloudflare Trust & Safety, MTN Fraud..."
              className="w-full px-2.5 py-2 border border-slate-300 rounded-md"
            />
          </div>
          <div>
            <label className="block font-semibold text-slate-700 mb-1">3. Reported Indicator *</label>
            <input
              required
              list="sa-shield-case-indicators"
              value={indicator}
              onChange={(e) => setIndicator(e.target.value)}
              placeholder="Domain, URL, IP, phone, wallet, or account..."
              className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono"
            />
            <datalist id="sa-shield-case-indicators">
              {entities
                .filter((e) => e.entity_type !== 'investigation' && e.entity_type !== 'victim')
                .map((e) => (
                  <option key={e.id} value={e.value}>{e.label}</option>
                ))}
            </datalist>
          </div>
        </div>

        {activeCat && (
          <div className="p-2.5 rounded bg-slate-50 border border-slate-200 text-[11px] text-slate-600">
            <strong>Category Guidance:</strong> {activeCat.guidance}
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div>
            <label className="block font-semibold text-slate-700 mb-1">Malicious URLs / Scope</label>
            <input
              value={maliciousUrls}
              onChange={(e) => setMaliciousUrls(e.target.value)}
              placeholder="https://..."
              className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono"
            />
          </div>
          <div>
            <label className="block font-semibold text-slate-700 mb-1">Impersonated Organisation</label>
            <input
              value={impersonatedOrg}
              onChange={(e) => setImpersonatedOrg(e.target.value)}
              placeholder="e.g. FNB, SARS, Standard Bank..."
              className="w-full px-2.5 py-2 border border-slate-300 rounded-md"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div>
            <label className="block font-semibold text-slate-700 mb-1">Observed Technical Activity (No Victim PII)</label>
            <textarea
              rows={2}
              value={activityDesc}
              onChange={(e) => setActivityDesc(e.target.value)}
              placeholder="Describe observed phishing / fraud activity factually..."
              className="w-full px-2.5 py-2 border border-slate-300 rounded-md"
            />
          </div>
          <div>
            <label className="block font-semibold text-slate-700 mb-1">Requested Mitigation</label>
            <textarea
              rows={2}
              value={requestedMitigation}
              onChange={(e) => setRequestedMitigation(e.target.value)}
              className="w-full px-2.5 py-2 border border-slate-300 rounded-md"
            />
          </div>
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={submitting}
            className="inline-flex items-center gap-1.5 px-4 py-2 bg-[#0B192C] hover:bg-[#152D4A] text-white rounded-md font-medium cursor-pointer disabled:opacity-50"
          >
            <Flag className="w-3.5 h-3.5 text-cyan-400" />
            {submitting ? 'Creating Draft...' : 'Draft Takedown Request'}
          </button>
        </div>
      </form>

      {/* Active Takedown Requests for This Case */}
      <div className="space-y-3">
        {takedowns.map((td) => (
          <div key={td.id} className="bg-white border border-slate-200 rounded-lg p-4 text-xs space-y-3">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <div className="font-mono text-[11px] flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-cyan-800">{td.request_ref}</span>
                  <span>·</span>
                  <span className="font-semibold text-slate-900">{td.status}</span>
                  <span>·</span>
                  <span className="text-slate-500">{td.request_type}</span>
                </div>
                <div className="text-sm font-semibold text-slate-900 mt-0.5">{td.provider_name}</div>
                <div className="font-mono text-slate-700 mt-0.5">{td.reported_indicator}</div>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <select
                  value={td.status}
                  onChange={(e) => handleUpdateStatus(td, e.target.value)}
                  className="px-2 py-1 border border-slate-300 rounded bg-white text-[11px] font-medium"
                >
                  <option value="DRAFT">Draft</option>
                  <option value="REVIEW_REQUIRED">Review Required</option>
                  <option value="APPROVED">Approved</option>
                  <option value="SUBMITTED">Submitted</option>
                  <option value="ACKNOWLEDGED">Acknowledged</option>
                  <option value="UNDER_REVIEW">Under Review</option>
                  <option value="MITIGATED">Mitigated</option>
                  <option value="UNRESOLVED">Unresolved</option>
                  <option value="CLOSED">Closed</option>
                </select>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-slate-100">
              <button
                type="button"
                onClick={() => handleCopyPlainEmail(td)}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-cyan-300 bg-cyan-50 text-cyan-950 hover:bg-cyan-100 font-medium cursor-pointer"
              >
                <Copy className="w-3.5 h-3.5" />
                Copy Plain-Text Email
              </button>
              {(['pdf', 'docx', 'html', 'txt', 'zip'] as const).map((fmt) => (
                <button
                  key={fmt}
                  type="button"
                  onClick={() =>
                    apiDownload(
                      `/api/takedowns/${td.id}/export/${fmt}`,
                      `${td.request_ref}_${fmt === 'zip' ? 'evidence_pack' : 'notice'}.${fmt}`
                    )
                  }
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-200 bg-white hover:bg-slate-50 text-slate-700 cursor-pointer"
                >
                  <Download className="w-3 h-3 text-slate-500" />
                  {fmt === 'zip' ? 'Evidence ZIP' : fmt.toUpperCase()}
                </button>
              ))}
            </div>
          </div>
        ))}
        {takedowns.length === 0 && (
          <div className="bg-white border border-slate-200 rounded-lg p-8 text-center text-xs text-slate-500">
            No provider takedown or abuse requests created for {investigation.case_ref} yet.
          </div>
        )}
      </div>
    </div>
  );
}

/* ============================================================================
 * 3. SAPS EVIDENCE REFERRAL WIZARD TAB
 * ========================================================================== */

interface SapsWizardProps {
  investigation: Investigation;
  findings: InvestigationFinding[];
  evidence: EvidenceItem[];
  referrals: LawEnforcementReferral[];
  exportsList: ExportJob[];
  onRefresh: () => void;
  onNotify: (msg: string) => void;
}

export function SapsReferralWizardTab({
  investigation,
  findings,
  evidence,
  referrals,
  exportsList,
  onRefresh,
  onNotify,
}: SapsWizardProps) {
  const [agency, setAgency] = useState('South African Police Service (SAPS) Cybercrime Unit');
  const [station, setStation] = useState('Provincial Commercial Crime Unit');
  const [casNumber, setCasNumber] = useState(investigation.saps_cas_number || '');
  const [officer, setOfficer] = useState(investigation.investigating_officer || '');
  const [selectedFindingIds, setSelectedFindingIds] = useState<string[]>(findings.map((f) => f.id));
  const [selectedEvidenceIds, setSelectedEvidenceIds] = useState<string[]>(
    evidence.filter((e) => e.approved_for_le).map((e) => e.id)
  );
  const [submitting, setSubmitting] = useState(false);

  async function handlePrepareSapsPackage(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    try {
      // 1. Create controlled Law Enforcement Export Job (LE_ZIP) with selective disclosure config
      const jobRes = await apiFetch<{ id: string; export_ref: string }>('/api/exports/jobs', {
        method: 'POST',
        body: JSON.stringify({
          investigation_id: investigation.id,
          recipient_category: 'SAPS_HAWKS',
          recipient_name: `${agency} — ${station}`,
          template_name: 'SAPS Evidence Referral Package (ZIP + SHA-256 Manifest)',
          format: 'LE_ZIP',
          redaction_profile_id: 'red-saps',
          disclosure_purpose: `Formal SAPS / Hawks evidentiary referral for ${investigation.case_ref}${casNumber ? ` (CAS ${casNumber})` : ''}.`,
          config: {
            selected_finding_ids: selectedFindingIds,
            selected_evidence_ids: selectedEvidenceIds,
            saps_cas_number: casNumber,
            investigating_officer: officer,
          },
        }),
      });

      // 2. Register SAPS Referral tracking record linked to the export job
      await apiFetch(`/api/investigations/${investigation.id}/referrals`, {
        method: 'POST',
        body: JSON.stringify({
          agency,
          station_or_unit: station,
          saps_cas_number: casNumber || null,
          investigating_officer: officer || null,
          status: 'PREPARED',
          export_job_id: jobRes.id,
        }),
      });

      onNotify(
        `Prepared SAPS Referral & controlled LE_ZIP package ${jobRes.export_ref} (${selectedFindingIds.length} findings, ${selectedEvidenceIds.length} evidence items). Submit for four-eyes approval in Export Centre.`
      );
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="space-y-5">
      <div className="bg-amber-50 border border-amber-200 rounded-lg p-3.5 text-xs text-amber-950 flex items-start gap-2.5">
        <ShieldAlert className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
        <div>
          <strong>Evidentiary Notice:</strong> SAPS referral packages generated here are <em>SA Shield-prepared analytical &amp; evidentiary support dossiers</em> (never official SAPS statutory forms or sworn affidavits). Every export requires four-eyes approval and includes a cryptographic <code className="font-mono">SHA256SUMS.txt</code> manifest.
        </div>
      </div>

      <form onSubmit={handlePrepareSapsPackage} className="bg-white border border-slate-200 rounded-lg p-5 space-y-4 text-xs">
        <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
          <Scale className="w-4 h-4 text-cyan-700" />
          SAPS / Hawks Evidence Referral Wizard
        </h3>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div>
            <label className="block font-semibold text-slate-700 mb-1">Receiving Law Enforcement Agency *</label>
            <input required value={agency} onChange={(e) => setAgency(e.target.value)} className="w-full px-3 py-2 border border-slate-300 rounded-md" />
          </div>
          <div>
            <label className="block font-semibold text-slate-700 mb-1">Station / Specialist Unit *</label>
            <input required value={station} onChange={(e) => setStation(e.target.value)} className="w-full px-3 py-2 border border-slate-300 rounded-md" />
          </div>
          <div>
            <label className="block font-semibold text-slate-700 mb-1">SAPS CAS Reference (If Opened)</label>
            <input value={casNumber} onChange={(e) => setCasNumber(e.target.value)} placeholder="CAS 142/03/2026" className="w-full px-3 py-2 border border-slate-300 rounded-md font-mono" />
          </div>
          <div>
            <label className="block font-semibold text-slate-700 mb-1">Investigating Officer (If Assigned)</label>
            <input value={officer} onChange={(e) => setOfficer(e.target.value)} placeholder="Capt. / Sgt. ..." className="w-full px-3 py-2 border border-slate-300 rounded-md" />
          </div>
        </div>

        {/* Selective Findings & Evidence Disclosure Checklists */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-slate-100">
          <div>
            <div className="font-semibold text-slate-800 mb-1.5">
              Select Findings for Disclosure ({selectedFindingIds.length}/{findings.length})
            </div>
            <div className="max-h-40 overflow-y-auto border border-slate-200 rounded-md p-2 space-y-1 bg-slate-50/50">
              {findings.map((f) => {
                const checked = selectedFindingIds.includes(f.id);
                return (
                  <label key={f.id} className="flex items-start gap-2 cursor-pointer p-1 hover:bg-white rounded">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() =>
                        setSelectedFindingIds((prev) =>
                          prev.includes(f.id) ? prev.filter((x) => x !== f.id) : [...prev, f.id]
                        )
                      }
                      className="mt-0.5"
                    />
                    <span className="min-w-0">
                      <span className="font-mono text-cyan-800">{f.finding_ref}</span> ·{' '}
                      <span className="font-medium text-slate-900">{f.title}</span>
                    </span>
                  </label>
                );
              })}
              {findings.length === 0 && <p className="text-slate-400 p-2">No formal findings recorded yet.</p>}
            </div>
          </div>

          <div>
            <div className="font-semibold text-slate-800 mb-1.5">
              Select Sealed Evidence Items ({selectedEvidenceIds.length}/{evidence.length})
            </div>
            <div className="max-h-40 overflow-y-auto border border-slate-200 rounded-md p-2 space-y-1 bg-slate-50/50">
              {evidence.map((ev) => {
                const checked = selectedEvidenceIds.includes(ev.id);
                return (
                  <label key={ev.id} className="flex items-start gap-2 cursor-pointer p-1 hover:bg-white rounded">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() =>
                        setSelectedEvidenceIds((prev) =>
                          prev.includes(ev.id) ? prev.filter((x) => x !== ev.id) : [...prev, ev.id]
                        )
                      }
                      className="mt-0.5"
                    />
                    <span className="min-w-0">
                      <span className="font-mono text-cyan-800">{ev.evidence_ref}</span> ·{' '}
                      <span className="text-slate-800">{ev.title}</span>
                    </span>
                  </label>
                );
              })}
              {evidence.length === 0 && <p className="text-slate-400 p-2">No evidence files uploaded yet.</p>}
            </div>
          </div>
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={submitting}
            className="inline-flex items-center gap-1.5 px-4 py-2 bg-[#0B192C] hover:bg-[#152D4A] text-white rounded-md font-medium cursor-pointer disabled:opacity-50"
          >
            <ShieldCheck className="w-4 h-4 text-cyan-400" />
            {submitting ? 'Preparing Referral Package...' : 'Prepare SAPS Referral & Controlled ZIP Package'}
          </button>
        </div>
      </form>

      {/* Referral Ledger */}
      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden text-xs">
        <div className="px-5 py-3.5 border-b border-slate-200 font-semibold text-slate-900">
          Recorded SAPS / Law Enforcement Referrals ({referrals.length})
        </div>
        <div className="divide-y divide-slate-100">
          {referrals.map((r) => {
            const linkedExport = exportsList.find((ex) => ex.id === r.export_job_id);
            return (
              <div key={r.id} className="p-4 flex flex-wrap items-center justify-between gap-3">
                <div className="space-y-0.5">
                  <div className="font-mono text-[11px] text-cyan-800 font-semibold">
                    {r.referral_ref} · {r.status}
                    {r.saps_cas_number ? ` · CAS: ${r.saps_cas_number}` : ''}
                  </div>
                  <div className="font-semibold text-slate-900">{r.agency} — {r.station_or_unit}</div>
                  {r.investigating_officer && <div className="text-slate-500">Investigating Officer: {r.investigating_officer}</div>}
                </div>
                {linkedExport && (
                  <div className="font-mono text-[11px] text-slate-600">
                    Package: {linkedExport.export_ref} ({linkedExport.status})
                  </div>
                )}
              </div>
            );
          })}
          {referrals.length === 0 && (
            <div className="p-8 text-center text-slate-500">No SAPS or Hawks referrals prepared for this investigation yet.</div>
          )}
        </div>
      </div>
    </div>
  );
}

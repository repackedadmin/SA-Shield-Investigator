import {
  CheckCircle2,
  Clipboard,
  Download,
  Eye,
  FileArchive,
  FileUp,
  Folder,
  MessageSquarePlus,
  Scissors,
  ShieldCheck,
  Sparkles,
  Star,
  Tag,
  X,
} from 'lucide-react';
import React, { useEffect, useMemo, useRef, useState } from 'react';
import { apiDownload, apiFetch, getApiHeaders } from '../lib/api';
import { EvidenceAITagSuggestion, EvidenceItem, InvestigationEntity } from '../types/investigation';

interface Props {
  investigationId: string;
  evidence: EvidenceItem[];
  entities: InvestigationEntity[];
  onRefresh: () => void;
  onNotify: (msg: string) => void;
  onSelectEvidence: (ev: EvidenceItem) => void;
  bookmarkedEvidenceIds?: Set<string>;
  onToggleEvidenceBookmark?: (ev: EvidenceItem) => void;
}

const DEFAULT_FOLDERS = [
  'ALL',
  'General',
  'Phishing Emails',
  'SMS & Messaging',
  'Screenshots',
  'Financial Proofs',
  'Quarantined Attachments',
  'Redacted Derivatives',
];

export function EvidenceCaptureWorkspace({
  investigationId,
  evidence,
  entities,
  onRefresh,
  onNotify,
  onSelectEvidence,
  bookmarkedEvidenceIds,
  onToggleEvidenceBookmark,
}: Props) {
  const [folderFilter, setFolderFilter] = useState('ALL');
  const [dragActive, setDragActive] = useState(false);
  const [uploadFolder, setUploadFolder] = useState('General');
  const [uploadCategory, setUploadCategory] = useState('Screenshot');
  const [uploadSensitive, setUploadSensitive] = useState(false);
  const [uploadTags, setUploadTags] = useState('');
  const [uploading, setUploading] = useState(false);
  const [stagedFile, setStagedFile] = useState<File | null>(null);
  const [aiSuggesting, setAiSuggesting] = useState(false);
  const [aiSuggestion, setAiSuggestion] = useState<EvidenceAITagSuggestion | null>(null);
  const [aiCardSuggestingId, setAiCardSuggestingId] = useState<string | null>(null);

  const [verifyMap, setVerifyMap] = useState<Record<string, { valid: boolean; sha256: string }>>({});
  const [previewItem, setPreviewItem] = useState<{ ev: EvidenceItem; kind: 'image' | 'text'; url?: string; text?: string } | null>(null);
  const [annotatingId, setAnnotatingId] = useState<string | null>(null);
  const [annotationDraft, setAnnotationDraft] = useState('');
  const [tagEditId, setTagEditId] = useState<string | null>(null);
  const [tagDraft, setTagDraft] = useState('');

  // Redaction Studio state (Image Canvas OR Document Text — always saves as separate derivative!)
  const [redactTarget, setRedactTarget] = useState<{
    ev: EvidenceItem;
    kind: 'image' | 'text';
    imageUrl?: string;
    textContent?: string;
  } | null>(null);
  const [redactTextDraft, setRedactTextDraft] = useState('');
  const [redactSearchTerm, setRedactSearchTerm] = useState('');
  const [redactSaving, setRedactSaving] = useState(false);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const loadedImgRef = useRef<HTMLImageElement | null>(null);
  const [boxes, setBoxes] = useState<{ x: number; y: number; w: number; h: number }[]>([]);
  const [dragStart, setDragStart] = useState<{ x: number; y: number } | null>(null);

  const allFolders = useMemo(() => {
    const s = new Set([...DEFAULT_FOLDERS, ...evidence.map((e) => e.folder_name || 'General')]);
    return Array.from(s);
  }, [evidence]);

  const filteredEvidence = useMemo(() => {
    if (folderFilter === 'ALL') return evidence;
    return evidence.filter((e) => (e.folder_name || 'General') === folderFilter);
  }, [evidence, folderFilter]);

  async function uploadFiles(files: FileList | File[]) {
    const arr = Array.from(files);
    if (arr.length === 0) return;
    setUploading(true);
    try {
      for (const file of arr) {
        const fd = new FormData();
        fd.append('file', file);
        fd.append('title', file.name);
        fd.append('category', file.type.startsWith('image/') ? 'Screenshot' : uploadCategory);
        fd.append('folder_name', uploadFolder);
        fd.append('is_sensitive', String(uploadSensitive));
        fd.append('approved_for_le', 'true');
        fd.append('approved_for_takedown', String(!uploadSensitive));
        if (uploadTags.trim()) fd.append('tags', uploadTags.trim());
        const res = await fetch(`/api/investigations/${investigationId}/evidence`, {
          method: 'POST',
          headers: getApiHeaders(),
          body: fd,
        });
        if (!res.ok) {
          const err = await res.json().catch(() => ({}));
          throw new Error(err.error || `Upload failed for ${file.name}`);
        }
      }
      onNotify(`Uploaded and SHA-256 sealed ${arr.length} evidence file${arr.length === 1 ? '' : 's'} into "${uploadFolder}".`);
      setUploadTags('');
      setStagedFile(null);
      setAiSuggestion(null);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setUploading(false);
    }
  }

  function mergeTagIntoString(current: string, tag: string): string {
    const existing = current
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (existing.some((x) => x.toLowerCase() === tag.toLowerCase())) {
      return existing.filter((x) => x.toLowerCase() !== tag.toLowerCase()).join(', ');
    }
    return [...existing, tag].join(', ');
  }

  async function handleSuggestTagsForStaged(file: File | null) {
    if (!file) {
      onNotify('Select or stage a file first to run AI Auto-Tagging.');
      return;
    }
    setAiSuggesting(true);
    try {
      const fd = new FormData();
      fd.append('file', file);
      fd.append('title', file.name);
      fd.append('category', uploadCategory);
      const res = await fetch(`/api/investigations/${investigationId}/evidence/suggest-tags`, {
        method: 'POST',
        headers: getApiHeaders(),
        body: fd,
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.error || 'AI auto-tagging unavailable.');
      }
      const payload = (await res.json()) as { suggestion: EvidenceAITagSuggestion };
      setAiSuggestion(payload.suggestion);
      const combined = Array.from(
        new Set([...(payload.suggestion.categories || []), ...(payload.suggestion.suggestedTags || [])])
      );
      if (combined.length > 0) setUploadTags(combined.join(', '));
      if (payload.suggestion.suggestedFolder) setUploadFolder(payload.suggestion.suggestedFolder);
      if (payload.suggestion.sensitivityFlag) setUploadSensitive(true);
      onNotify(`AI suggested ${payload.suggestion.categories.length} categories for ${file.name}.`);
    } catch (err: any) {
      onNotify(err?.message || 'AI auto-tagging failed.');
    } finally {
      setAiSuggesting(false);
    }
  }

  async function handleSuggestTagsForExisting(ev: EvidenceItem) {
    setAiCardSuggestingId(ev.id);
    try {
      const res = await apiFetch<{ suggestion: EvidenceAITagSuggestion }>(
        `/api/investigations/${investigationId}/evidence/suggest-tags`,
        {
          method: 'POST',
          body: JSON.stringify({
            file_name: ev.file_name,
            mime_type: ev.mime_type,
            title: ev.title,
            category: ev.category,
            custody_notes: ev.custody_notes,
          }),
        }
      );
      const merged = Array.from(
        new Set([
          ...(ev.tags || []),
          ...(res.suggestion.categories || []),
          ...(res.suggestion.suggestedTags || []),
        ])
      );
      setTagEditId(ev.id);
      setTagDraft(merged.join(', '));
      onNotify(
        `AI suggested categories (${res.suggestion.categories.join(', ')}) for ${ev.evidence_ref}. Review and click Save Tags.`
      );
    } catch (err: any) {
      onNotify(err?.message || 'AI auto-tagging failed.');
    } finally {
      setAiCardSuggestingId(null);
    }
  }

  // Clipboard Screenshot Paste (Ctrl+V) while Evidence Vault is mounted
  useEffect(() => {
    function handlePaste(e: ClipboardEvent) {
      const items = e.clipboardData?.items;
      if (!items) return;
      const pastedImages: File[] = [];
      for (let i = 0; i < items.length; i++) {
        if (items[i].type.startsWith('image/')) {
          const blob = items[i].getAsFile();
          if (blob) {
            const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
            pastedImages.push(new File([blob], `clipboard_screenshot_${stamp}.png`, { type: blob.type || 'image/png' }));
          }
        }
      }
      if (pastedImages.length > 0) {
        e.preventDefault();
        uploadFiles(pastedImages);
      }
    }
    window.addEventListener('paste', handlePaste);
    return () => window.removeEventListener('paste', handlePaste);
  });

  async function handleVerify(ev: EvidenceItem) {
    try {
      const res = await apiFetch<{ valid: boolean; expected: string; actual?: string }>(`/api/evidence/${ev.id}/verify`);
      setVerifyMap((prev) => ({ ...prev, [ev.id]: { valid: res.valid, sha256: res.actual || res.expected } }));
      onNotify(res.valid ? `SHA-256 verified intact for ${ev.evidence_ref}.` : `HASH MISMATCH on ${ev.evidence_ref}!`);
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  async function handleOpenPreview(ev: EvidenceItem) {
    try {
      const res = await fetch(`/api/evidence/${ev.id}/preview`, { headers: getApiHeaders() });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.error || 'Preview unavailable.');
      }
      if (/^image\//i.test(ev.mime_type)) {
        const blob = await res.blob();
        setPreviewItem({ ev, kind: 'image', url: URL.createObjectURL(blob) });
      } else {
        const txt = await res.text();
        setPreviewItem({ ev, kind: 'text', text: txt });
      }
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  async function handleOpenRedaction(ev: EvidenceItem) {
    try {
      const res = await fetch(`/api/evidence/${ev.id}/preview`, { headers: getApiHeaders() });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.error || 'Unable to load evidence for redaction.');
      }
      if (/^image\//i.test(ev.mime_type)) {
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        setBoxes([]);
        setRedactTarget({ ev, kind: 'image', imageUrl: url });
      } else {
        const txt = await res.text();
        setRedactTextDraft(txt);
        setRedactSearchTerm('');
        setRedactTarget({ ev, kind: 'text', textContent: txt });
      }
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  // Redraw image redaction canvas
  useEffect(() => {
    if (!redactTarget || redactTarget.kind !== 'image' || !redactTarget.imageUrl) return;
    const img = new Image();
    img.onload = () => {
      loadedImgRef.current = img;
      const canvas = canvasRef.current;
      if (!canvas) return;
      const scale = Math.min(1, 760 / img.width);
      canvas.width = Math.round(img.width * scale);
      canvas.height = Math.round(img.height * scale);
      const ctx = canvas.getContext('2d');
      if (!ctx) return;
      ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
    };
    img.src = redactTarget.imageUrl;
  }, [redactTarget]);

  useEffect(() => {
    const canvas = canvasRef.current;
    const img = loadedImgRef.current;
    if (!canvas || !img) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
    ctx.fillStyle = '#0B192C';
    for (const b of boxes) {
      ctx.fillRect(b.x, b.y, b.w, b.h);
    }
  }, [boxes]);

  async function handleSaveRedactedDerivative() {
    if (!redactTarget) return;
    setRedactSaving(true);
    try {
      let body: Record<string, unknown>;
      if (redactTarget.kind === 'image' && canvasRef.current) {
        body = {
          title: `${redactTarget.ev.title} (Redacted Copy)`,
          dataUrl: canvasRef.current.toDataURL('image/png'),
          custody_notes: `Visual black-box redaction (${boxes.length} region${boxes.length === 1 ? '' : 's'}) generated from ${redactTarget.ev.evidence_ref}. Original evidence untouched.`,
        };
      } else {
        body = {
          title: `${redactTarget.ev.title} (Redacted Text Copy)`,
          redactedText: redactTextDraft,
          custody_notes: `Document text redaction derivative generated from ${redactTarget.ev.evidence_ref}. Original evidence untouched.`,
        };
      }
      const res = await apiFetch<{ evidence_ref: string }>(`/api/evidence/${redactTarget.ev.id}/redacted-derivative`, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      onNotify(`Saved redacted derivative ${res.evidence_ref} (original ${redactTarget.ev.evidence_ref} preserved unmodified).`);
      setRedactTarget(null);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    } finally {
      setRedactSaving(false);
    }
  }

  async function handleAddAnnotation(ev: EvidenceItem) {
    if (!annotationDraft.trim()) return;
    try {
      const next = [
        ...(ev.annotations || []),
        { id: `ann-${Date.now()}`, text: annotationDraft.trim(), author: 'Investigator', created_at: new Date().toISOString() },
      ];
      await apiFetch(`/api/evidence/${ev.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ annotations: next }),
      });
      setAnnotationDraft('');
      setAnnotatingId(null);
      onNotify(`Annotation recorded on ${ev.evidence_ref} (file SHA-256 unchanged).`);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  async function handleSaveTags(ev: EvidenceItem) {
    try {
      const tags = tagDraft.split(',').map((t) => t.trim()).filter(Boolean);
      await apiFetch(`/api/evidence/${ev.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ tags }),
      });
      setTagEditId(null);
      onNotify(`Updated tags on ${ev.evidence_ref}.`);
      onRefresh();
    } catch (err: any) {
      onNotify(err.message);
    }
  }

  return (
    <div className="space-y-5">
      {/* Drag-and-Drop & Clipboard Paste Capture Zone */}
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragActive(true);
        }}
        onDragLeave={() => setDragActive(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragActive(false);
          if (e.dataTransfer.files?.length) uploadFiles(e.dataTransfer.files);
        }}
        className={`rounded-lg border-2 border-dashed p-5 transition-colors text-xs space-y-3 ${
          dragActive ? 'border-cyan-500 bg-cyan-50/50' : 'border-slate-300 bg-white'
        }`}
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-md bg-[#0B192C] text-cyan-400 flex items-center justify-center shrink-0">
              <FileUp className="w-4 h-4" />
            </div>
            <div>
              <div className="font-semibold text-slate-900">
                Evidence Capture Workspace — Drag &amp; Drop Files or Press <kbd className="px-1.5 py-0.5 bg-slate-100 border border-slate-300 rounded font-mono text-[10px]">Ctrl+V</kbd> to Paste Screenshots
              </div>
              <div className="text-[11px] text-slate-500">
                Every uploaded artifact is immediately SHA-256 hashed, immutable on disk, and logged to the chain of custody.
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <label className="inline-flex items-center gap-1.5 px-3 py-2 bg-white hover:bg-slate-50 text-slate-800 border border-slate-300 rounded-md font-medium cursor-pointer">
              <Sparkles className="w-3.5 h-3.5 text-cyan-700" />
              Stage &amp; AI Auto-Tag
              <input
                type="file"
                className="hidden"
                onChange={(e) => {
                  const chosen = e.target.files?.[0] || null;
                  if (chosen) {
                    setStagedFile(chosen);
                    handleSuggestTagsForStaged(chosen);
                  }
                  e.target.value = '';
                }}
              />
            </label>
            <label className="inline-flex items-center gap-1.5 px-3.5 py-2 bg-[#0B192C] hover:bg-[#152D4A] text-white rounded-md font-medium cursor-pointer">
              <Clipboard className="w-3.5 h-3.5 text-cyan-400" />
              {uploading ? 'Sealing Evidence...' : 'Quick Upload Files'}
              <input
                type="file"
                multiple
                className="hidden"
                onChange={(e) => {
                  if (e.target.files?.length) uploadFiles(e.target.files);
                  e.target.value = '';
                }}
              />
            </label>
          </div>
        </div>

        {stagedFile && (
          <div className="p-3 rounded-md bg-cyan-50/70 border border-cyan-200 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-mono text-[11px] text-cyan-950 font-semibold">
                Staged: {stagedFile.name} ({(stagedFile.size / 1024).toFixed(1)} KB)
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={aiSuggesting}
                  onClick={() => handleSuggestTagsForStaged(stagedFile)}
                  className="inline-flex items-center gap-1 px-2.5 py-1 bg-white border border-cyan-300 text-cyan-900 rounded hover:bg-cyan-100 cursor-pointer disabled:opacity-50"
                >
                  <Sparkles className="w-3 h-3" />
                  {aiSuggesting ? 'Analysing with AI...' : 'Re-Run AI Auto-Tag'}
                </button>
                <button
                  type="button"
                  disabled={uploading}
                  onClick={() => uploadFiles([stagedFile])}
                  className="px-3 py-1 bg-[#0B192C] text-white rounded hover:bg-[#13294B] cursor-pointer disabled:opacity-50"
                >
                  {uploading ? 'Sealing...' : 'Seal & Store Staged File'}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setStagedFile(null);
                    setAiSuggestion(null);
                  }}
                  className="text-slate-500 hover:text-slate-800 cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>

            {aiSuggestion && (
              <div className="space-y-1.5 text-[11px]">
                <div className="text-slate-700">{aiSuggestion.rationale}</div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="font-semibold text-cyan-900">AI Categories:</span>
                  {aiSuggestion.categories.map((cat) => {
                    const active = uploadTags
                      .split(',')
                      .map((t) => t.trim().toLowerCase())
                      .includes(cat.toLowerCase());
                    return (
                      <button
                        key={cat}
                        type="button"
                        onClick={() => setUploadTags((cur) => mergeTagIntoString(cur, cat))}
                        className={`px-2 py-0.5 rounded border font-medium cursor-pointer ${
                          active
                            ? 'bg-cyan-700 text-white border-cyan-700'
                            : 'bg-white text-cyan-900 border-cyan-300 hover:bg-cyan-100'
                        }`}
                      >
                        {cat}
                      </button>
                    );
                  })}
                  {aiSuggestion.suggestedTags.map((tg) => {
                    const active = uploadTags
                      .split(',')
                      .map((t) => t.trim().toLowerCase())
                      .includes(tg.toLowerCase());
                    return (
                      <button
                        key={tg}
                        type="button"
                        onClick={() => setUploadTags((cur) => mergeTagIntoString(cur, tg))}
                        className={`px-2 py-0.5 rounded border font-mono text-[10px] cursor-pointer ${
                          active
                            ? 'bg-slate-800 text-white border-slate-800'
                            : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-100'
                        }`}
                      >
                        #{tg}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-4 gap-2.5 pt-2 border-t border-slate-100">
          <select
            value={uploadFolder}
            onChange={(e) => setUploadFolder(e.target.value)}
            className="px-2.5 py-1.5 border border-slate-300 rounded bg-white"
          >
            {DEFAULT_FOLDERS.filter((f) => f !== 'ALL').map((f) => (
              <option key={f} value={f}>Folder: {f}</option>
            ))}
          </select>
          <select
            value={uploadCategory}
            onChange={(e) => setUploadCategory(e.target.value)}
            className="px-2.5 py-1.5 border border-slate-300 rounded bg-white"
          >
            <option value="Screenshot">Screenshot</option>
            <option value="Phishing Email">Phishing Email</option>
            <option value="SMS / Chat Log">SMS / Chat Log</option>
            <option value="Proof of Payment">Proof of Payment</option>
            <option value="Technical Capture">Technical Capture</option>
            <option value="Document">Document</option>
          </select>
          <input
            value={uploadTags}
            onChange={(e) => setUploadTags(e.target.value)}
            placeholder="Tags (comma-separated, e.g. Financial, Identity)..."
            className="px-2.5 py-1.5 border border-slate-300 rounded bg-white"
          />
          <label className="inline-flex items-center gap-1.5 px-2 text-slate-700 cursor-pointer">
            <input type="checkbox" checked={uploadSensitive} onChange={(e) => setUploadSensitive(e.target.checked)} />
            Mark POPIA Sensitive
          </label>
        </div>
      </div>

      {/* Folder Tabs */}
      <div className="flex flex-wrap items-center gap-1.5 text-xs">
        {allFolders.map((f) => {
          const count = f === 'ALL' ? evidence.length : evidence.filter((e) => (e.folder_name || 'General') === f).length;
          const active = folderFilter === f;
          return (
            <button
              key={f}
              type="button"
              onClick={() => setFolderFilter(f)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border cursor-pointer ${
                active ? 'bg-[#0B192C] text-white border-[#0B192C]' : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
              }`}
            >
              <Folder className={`w-3.5 h-3.5 ${active ? 'text-cyan-400' : 'text-slate-400'}`} />
              <span>{f === 'ALL' ? 'All Folders' : f}</span>
              <span className="font-mono text-[10px] opacity-80">({count})</span>
            </button>
          );
        })}
      </div>

      {/* Evidence Register Cards */}
      <div className="space-y-3">
        {filteredEvidence.map((ev) => {
          const v = verifyMap[ev.id];
          const linkedEnts = entities.filter((e) => (e.evidence_ids || []).includes(ev.id));
          return (
            <div
              key={ev.id}
              onClick={() => onSelectEvidence(ev)}
              className="bg-white border border-slate-200 hover:border-cyan-500 rounded-lg p-4 text-xs space-y-2.5 cursor-pointer"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                    <span className="font-semibold text-cyan-800">{ev.evidence_ref}</span>
                    <span className="text-slate-300">·</span>
                    <span className="text-slate-600">{ev.folder_name || 'General'}</span>
                    <span className="text-slate-300">·</span>
                    <span className="text-slate-500">{ev.category}</span>
                    {ev.is_redacted_derivative && (
                      <span className="text-emerald-700 font-sans font-semibold">· Redacted Derivative Copy</span>
                    )}
                    {ev.is_sensitive && <span className="text-red-700 font-sans font-semibold">· POPIA Sensitive</span>}
                  </div>
                  <div className="text-sm font-semibold text-slate-900 mt-0.5">{ev.title}</div>
                  <div className="font-mono text-[11px] text-slate-500 mt-0.5 break-all">
                    {ev.file_name} ({(ev.file_size / 1024).toFixed(1)} KB) · SHA-256: {ev.sha256_hash}
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-1.5 shrink-0" onClick={(e) => e.stopPropagation()}>
                  {onToggleEvidenceBookmark && (
                    <button
                      type="button"
                      onClick={() => onToggleEvidenceBookmark(ev)}
                      title={
                        bookmarkedEvidenceIds?.has(ev.id)
                          ? 'Remove evidence from bookmarks'
                          : 'Star evidence item to bookmarks'
                      }
                      className={`inline-flex items-center gap-1 px-2 py-1 rounded border cursor-pointer transition-colors ${
                        bookmarkedEvidenceIds?.has(ev.id)
                          ? 'border-amber-300 bg-amber-50 text-amber-700 hover:bg-amber-100'
                          : 'border-slate-200 bg-white text-slate-500 hover:text-amber-600 hover:border-amber-300'
                      }`}
                    >
                      <Star
                        className={`w-3.5 h-3.5 ${
                          bookmarkedEvidenceIds?.has(ev.id) ? 'fill-amber-400 text-amber-500' : ''
                        }`}
                      />
                      {bookmarkedEvidenceIds?.has(ev.id) ? 'Starred' : 'Star'}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => handleOpenPreview(ev)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-200 bg-white hover:bg-slate-50 text-slate-700 cursor-pointer"
                  >
                    <Eye className="w-3.5 h-3.5" />
                    Preview
                  </button>
                  <button
                    type="button"
                    onClick={() => handleOpenRedaction(ev)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-amber-200 bg-amber-50 hover:bg-amber-100 text-amber-950 cursor-pointer"
                  >
                    <Scissors className="w-3.5 h-3.5" />
                    Create Redacted Copy
                  </button>
                  <button
                    type="button"
                    onClick={() => handleVerify(ev)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-emerald-200 bg-emerald-50 hover:bg-emerald-100 text-emerald-900 cursor-pointer"
                  >
                    <ShieldCheck className="w-3.5 h-3.5" />
                    Verify Hash
                  </button>
                  <button
                    type="button"
                    onClick={() => apiDownload(`/api/evidence/${ev.id}/download`, ev.file_name)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-200 bg-white hover:bg-slate-50 text-slate-700 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Download
                  </button>
                </div>
              </div>

              {v && (
                <div className={`text-[11px] font-mono px-2.5 py-1 rounded ${v.valid ? 'bg-emerald-50 text-emerald-800' : 'bg-red-50 text-red-800'}`}>
                  <CheckCircle2 className="w-3.5 h-3.5 inline mr-1" />
                  {v.valid ? 'INTEGRITY VERIFIED — Disk file matches original SHA-256 digest.' : 'INTEGRITY MISMATCH DETECTED!'}
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-100 text-[11px] text-slate-500" onClick={(e) => e.stopPropagation()}>
                <div className="flex flex-wrap items-center gap-3">
                  <span>{ev.custody_notes}</span>
                  {linkedEnts.length > 0 && (
                    <span className="font-mono text-cyan-800">Linked entities: {linkedEnts.length}</span>
                  )}
                  {ev.tags && ev.tags.length > 0 && (
                    <span className="font-mono text-slate-700">{ev.tags.map((t) => `#${t}`).join(' · ')}</span>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={aiCardSuggestingId === ev.id}
                    onClick={() => handleSuggestTagsForExisting(ev)}
                    className="inline-flex items-center gap-1 text-cyan-800 hover:text-cyan-950 font-medium cursor-pointer disabled:opacity-50"
                  >
                    <Sparkles className="w-3 h-3" />
                    {aiCardSuggestingId === ev.id ? 'AI Tagging...' : 'AI Auto-Tag'}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setTagEditId(tagEditId === ev.id ? null : ev.id);
                      setTagDraft((ev.tags || []).join(', '));
                    }}
                    className="inline-flex items-center gap-1 text-slate-600 hover:text-slate-900 cursor-pointer"
                  >
                    <Tag className="w-3 h-3" />
                    Tags
                  </button>
                  <button
                    type="button"
                    onClick={() => setAnnotatingId(annotatingId === ev.id ? null : ev.id)}
                    className="inline-flex items-center gap-1 text-slate-600 hover:text-slate-900 cursor-pointer"
                  >
                    <MessageSquarePlus className="w-3 h-3" />
                    Annotate ({ev.annotations?.length || 0})
                  </button>
                </div>
              </div>

              {tagEditId === ev.id && (
                <div className="flex items-center gap-2 pt-1" onClick={(e) => e.stopPropagation()}>
                  <input
                    value={tagDraft}
                    onChange={(e) => setTagDraft(e.target.value)}
                    placeholder="phishing, popia-clean, bank-pop..."
                    className="flex-1 px-2.5 py-1 border border-slate-300 rounded text-xs"
                  />
                  <button type="button" onClick={() => handleSaveTags(ev)} className="px-3 py-1 bg-[#0B192C] text-white rounded cursor-pointer">
                    Save Tags
                  </button>
                </div>
              )}

              {annotatingId === ev.id && (
                <div className="space-y-2 pt-2 border-t border-slate-100" onClick={(e) => e.stopPropagation()}>
                  {(ev.annotations || []).map((a) => (
                    <div key={a.id} className="p-2 rounded bg-slate-50 border border-slate-200 text-[11px]">
                      <div className="text-slate-800">{a.text}</div>
                      <div className="font-mono text-[10px] text-slate-400 mt-0.5">{a.created_at.slice(0, 16).replace('T', ' ')} UTC</div>
                    </div>
                  ))}
                  <div className="flex items-center gap-2">
                    <input
                      value={annotationDraft}
                      onChange={(e) => setAnnotationDraft(e.target.value)}
                      placeholder="Add evidentiary annotation (never modifies file hash)..."
                      className="flex-1 px-2.5 py-1 border border-slate-300 rounded text-xs"
                    />
                    <button type="button" onClick={() => handleAddAnnotation(ev)} className="px-3 py-1 bg-[#0B192C] text-white rounded cursor-pointer">
                      Add Note
                    </button>
                  </div>
                </div>
              )}
            </div>
          );
        })}
        {filteredEvidence.length === 0 && (
          <div className="bg-white border border-slate-200 rounded-lg p-8 text-center text-xs text-slate-500">
            <FileArchive className="w-6 h-6 text-slate-300 mx-auto mb-2" />
            No evidence files in this folder yet. Drag &amp; drop files above or paste a screenshot with Ctrl+V.
          </div>
        )}
      </div>

      {/* Safe Sandboxed Preview Modal */}
      {previewItem && (
        <div className="fixed inset-0 z-50 bg-slate-950/70 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg w-full max-w-3xl max-h-[86vh] flex flex-col overflow-hidden shadow-2xl">
            <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between text-xs">
              <div>
                <span className="font-mono font-semibold text-cyan-800">{previewItem.ev.evidence_ref}</span> ·{' '}
                <span className="font-semibold text-slate-900">{previewItem.ev.title}</span>
              </div>
              <button type="button" onClick={() => setPreviewItem(null)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-4 overflow-auto flex-1 bg-slate-50">
              {previewItem.kind === 'image' && previewItem.url ? (
                <img src={previewItem.url} alt={previewItem.ev.title} className="max-w-full mx-auto border border-slate-200 rounded" />
              ) : (
                <pre className="whitespace-pre-wrap font-mono text-xs text-slate-800 bg-white p-4 rounded border border-slate-200">
                  {previewItem.text}
                </pre>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Non-Destructive Redaction Derivative Studio Modal */}
      {redactTarget && (
        <div className="fixed inset-0 z-50 bg-slate-950/70 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg w-full max-w-4xl max-h-[90vh] flex flex-col overflow-hidden shadow-2xl text-xs">
            <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between bg-[#0B192C] text-white">
              <div>
                <div className="font-semibold text-sm">Non-Destructive Redaction Studio — {redactTarget.ev.evidence_ref}</div>
                <div className="text-[11px] text-cyan-300">
                  Saves a separate SHA-256 sealed Redacted Derivative. The original sealed evidence file is never modified.
                </div>
              </div>
              <button type="button" onClick={() => setRedactTarget(null)} className="text-slate-300 hover:text-white cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-5 overflow-auto flex-1 space-y-3 bg-slate-50">
              {redactTarget.kind === 'image' ? (
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-slate-700">Click and drag across the screenshot to draw black POPIA redaction boxes ({boxes.length} drawn).</span>
                    <button
                      type="button"
                      onClick={() => setBoxes((prev) => prev.slice(0, -1))}
                      disabled={boxes.length === 0}
                      className="px-2.5 py-1 border border-slate-300 bg-white rounded disabled:opacity-40 cursor-pointer"
                    >
                      Undo Last Box
                    </button>
                  </div>
                  <div className="overflow-auto bg-slate-200 p-3 rounded flex justify-center">
                    <canvas
                      ref={canvasRef}
                      onMouseDown={(e) => {
                        const rect = e.currentTarget.getBoundingClientRect();
                        setDragStart({ x: e.clientX - rect.left, y: e.clientY - rect.top });
                      }}
                      onMouseUp={(e) => {
                        if (!dragStart) return;
                        const rect = e.currentTarget.getBoundingClientRect();
                        const x2 = e.clientX - rect.left;
                        const y2 = e.clientY - rect.top;
                        const x = Math.min(dragStart.x, x2);
                        const y = Math.min(dragStart.y, y2);
                        const w = Math.abs(x2 - dragStart.x);
                        const h = Math.abs(y2 - dragStart.y);
                        if (w > 4 && h > 4) setBoxes((prev) => [...prev, { x, y, w, h }]);
                        setDragStart(null);
                      }}
                      className="cursor-crosshair border border-slate-400 bg-white shadow"
                    />
                  </div>
                </div>
              ) : (
                <div className="space-y-2.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      value={redactSearchTerm}
                      onChange={(e) => setRedactSearchTerm(e.target.value)}
                      placeholder="Sensitive term to replace with [REDACTED]..."
                      className="flex-1 px-2.5 py-1.5 border border-slate-300 rounded bg-white"
                    />
                    <button
                      type="button"
                      disabled={!redactSearchTerm}
                      onClick={() => {
                        setRedactTextDraft((prev) => prev.split(redactSearchTerm).join('[REDACTED]'));
                        setRedactSearchTerm('');
                      }}
                      className="px-3 py-1.5 bg-amber-600 hover:bg-amber-700 text-white rounded font-medium cursor-pointer disabled:opacity-40"
                    >
                      Replace All with [REDACTED]
                    </button>
                  </div>
                  <textarea
                    rows={14}
                    value={redactTextDraft}
                    onChange={(e) => setRedactTextDraft(e.target.value)}
                    className="w-full p-3 border border-slate-300 rounded font-mono text-xs bg-white"
                  />
                </div>
              )}
            </div>

            <div className="px-5 py-3 border-t border-slate-200 flex items-center justify-end gap-2 bg-white">
              <button type="button" onClick={() => setRedactTarget(null)} className="px-3.5 py-1.5 border border-slate-300 rounded cursor-pointer">
                Cancel
              </button>
              <button
                type="button"
                disabled={redactSaving}
                onClick={handleSaveRedactedDerivative}
                className="px-4 py-1.5 bg-[#0B192C] hover:bg-[#152D4A] text-white rounded font-medium cursor-pointer disabled:opacity-50"
              >
                {redactSaving ? 'Sealing Derivative...' : 'Save Separate Redacted Derivative'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

import {
  Eye,
  EyeOff,
  MousePointerClick,
  PlusSquare,
  RotateCcw,
  Sliders,
  Trash2,
  Video,
  X,
} from 'lucide-react';
import React, { useEffect, useRef, useState } from 'react';
import {
  BlurCategory,
  BlurIntensity,
  getBlurPixels,
  ScreenBlurBox,
  usePrivacyBlur,
} from '../lib/privacyContext';

const CATEGORY_OPTIONS: { id: BlurCategory; label: string; hint: string }[] = [
  { id: 'ip', label: 'IP Addresses', hint: 'IPv4 & IPv6' },
  { id: 'phone', label: 'Phones & WhatsApp', hint: 'Mobile, landline, SMS, Telegram' },
  { id: 'email', label: 'Email Addresses', hint: 'Sender, victim & reply-to' },
  { id: 'financial', label: 'Financial & Crypto', hint: 'Bank accounts, wallets, ZAR totals' },
  { id: 'personal', label: 'Personal & Victim Info', hint: 'Statements, names, CAS, officers' },
  { id: 'domains', label: 'Domains & URLs', hint: 'Hide domains if needed' },
];

export function RecordingBlurHeaderButton() {
  const {
    blurEnabled,
    blurPersonalInfo,
    toggleBlurPersonalInfo,
    redactionProfiles,
    activeRedactionProfileId,
    applyRedactionProfile,
    recordingMode,
    openCardsAsReportInRecording,
    clickToBlurMode,
    blurIntensity,
    blurCategories,
    blurBoxes,
    individuallyBlurredCount,
    toggleRecordingMode,
    setOpenCardsAsReportInRecording,
    toggleClickToBlurMode,
    setBlurIntensity,
    toggleBlurCategory,
    setAllBlurCategories,
    blurAll,
    revealAll,
    resetSelectiveBlurs,
    addBlurBox,
    clearBlurBoxes,
  } = usePrivacyBlur();

  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const onOutside = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    window.addEventListener('mousedown', onOutside);
    return () => window.removeEventListener('mousedown', onOutside);
  }, [open]);

  const activeCount =
    Object.values(blurCategories).filter(Boolean).length + blurBoxes.length + individuallyBlurredCount;

  return (
    <div ref={containerRef} className="relative shrink-0">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        title="Video Recording & Selective Blur Controls (Alt+R Recording Mode · Alt+X Click-to-Blur)"
        className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
          recordingMode || clickToBlurMode || blurPersonalInfo
            ? 'bg-[#0B192C] text-white border-[#0B192C] hover:bg-[#152D4A]'
            : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-50'
        }`}
      >
        <Video className={`w-3.5 h-3.5 ${recordingMode || blurPersonalInfo ? 'text-cyan-400' : 'text-slate-500'}`} />
        <span>
          {recordingMode ? 'Recording Blur Active' : blurPersonalInfo ? 'PII Blur Active' : 'Recording Blur'}
        </span>
        {(recordingMode || blurBoxes.length > 0 || individuallyBlurredCount > 0) && (
          <span className="font-mono text-[10px] text-cyan-300 tabular-nums">({activeCount})</span>
        )}
      </button>

      {open && (
        <div className="absolute right-0 mt-2 w-80 bg-white border border-slate-200 rounded-lg shadow-xl p-4 z-50 text-xs space-y-3.5">
          <div className="flex items-start justify-between gap-2 border-b border-slate-100 pb-2.5">
            <div>
              <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                <Video className="w-3.5 h-3.5 text-cyan-700" />
                Video Recording Blur Studio
              </div>
              <p className="text-[11px] text-slate-500 mt-0.5">
                Selectively blur sensitive fields, apply saved Redaction Profiles, or place movable blur boxes while recording.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setOpen(false)}
              className="text-slate-400 hover:text-slate-700 cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          {/* Primary Video Recording Mode Switch */}
          <div className="flex items-center justify-between gap-2 p-2.5 bg-slate-50 border border-slate-200 rounded-md">
            <div>
              <div className="font-semibold text-slate-900">Video Recording Mode</div>
              <div className="text-[11px] text-slate-500">Shortcut: Alt+R</div>
            </div>
            <button
              type="button"
              onClick={toggleRecordingMode}
              className={`px-3 py-1 rounded font-medium cursor-pointer transition-colors ${
                recordingMode
                  ? 'bg-[#0B192C] text-cyan-300 hover:bg-[#152D4A]'
                  : 'bg-white border border-slate-300 text-slate-700 hover:bg-slate-100'
              }`}
            >
              {recordingMode ? 'ON' : 'OFF'}
            </button>
          </div>

          {/* Persistent Blur Personal Information Switch */}
          <div className="flex items-center justify-between gap-2 p-2.5 bg-slate-50 border border-slate-200 rounded-md">
            <div>
              <div className="font-semibold text-slate-900">Blur Personal Information</div>
              <div className="text-[11px] text-slate-500">Persists across previews &amp; exported PDFs</div>
            </div>
            <button
              type="button"
              onClick={toggleBlurPersonalInfo}
              className={`px-3 py-1 rounded font-medium cursor-pointer transition-colors ${
                blurPersonalInfo
                  ? 'bg-[#0B192C] text-cyan-300 hover:bg-[#152D4A]'
                  : 'bg-white border border-slate-300 text-slate-700 hover:bg-slate-100'
              }`}
            >
              {blurPersonalInfo ? 'ON' : 'OFF'}
            </button>
          </div>

          {/* Quick Redaction Profile Selector */}
          {redactionProfiles.length > 0 && (
            <div className="space-y-1">
              <label className="block text-[11px] font-semibold text-slate-700">
                Active Redaction Profile
              </label>
              <select
                value={activeRedactionProfileId || ''}
                onChange={(e) => applyRedactionProfile(e.target.value || null)}
                className="w-full px-2.5 py-1.5 border border-slate-300 rounded-md bg-white text-slate-800"
              >
                <option value="">Manual Category Controls</option>
                {redactionProfiles.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </div>
          )}

          <label className="flex items-start gap-2 text-[11px] text-slate-700 cursor-pointer">
            <input
              type="checkbox"
              checked={openCardsAsReportInRecording}
              onChange={(e) => setOpenCardsAsReportInRecording(e.target.checked)}
              className="mt-0.5"
            />
            <span>
              When Recording Mode is ON, clicking an investigation card opens the <strong>blur-ready Live Report</strong> directly.
            </span>
          </label>

          {/* Interactive Click-to-Blur & Overlay Box Tools */}
          <div className="grid grid-cols-2 gap-2">
            <button
              type="button"
              onClick={toggleClickToBlurMode}
              className={`inline-flex items-center justify-center gap-1.5 px-2.5 py-2 rounded border font-medium cursor-pointer transition-colors ${
                clickToBlurMode
                  ? 'bg-cyan-50 border-cyan-400 text-cyan-950'
                  : 'bg-white border-slate-300 text-slate-700 hover:bg-slate-50'
              }`}
            >
              <MousePointerClick className="w-3.5 h-3.5 text-cyan-700" />
              {clickToBlurMode ? 'Click-to-Blur ON' : 'Click-to-Blur'}
            </button>
            <button
              type="button"
              onClick={() => {
                addBlurBox();
                setOpen(false);
              }}
              className="inline-flex items-center justify-center gap-1.5 px-2.5 py-2 rounded border border-slate-300 bg-white hover:bg-slate-50 text-slate-800 font-medium cursor-pointer"
            >
              <PlusSquare className="w-3.5 h-3.5 text-cyan-700" />
              Add Blur Box {blurBoxes.length > 0 ? `(${blurBoxes.length})` : ''}
            </button>
          </div>

          {/* Selective Category Blurs */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-semibold text-slate-700">Auto-Blur Categories</span>
              <div className="flex items-center gap-2 text-[11px]">
                <button
                  type="button"
                  onClick={() => {
                    blurAll();
                    setAllBlurCategories(true);
                  }}
                  className="text-cyan-800 hover:underline cursor-pointer"
                >
                  All
                </button>
                <span className="text-slate-300">·</span>
                <button
                  type="button"
                  onClick={() => setAllBlurCategories(false)}
                  className="text-slate-600 hover:underline cursor-pointer"
                >
                  None
                </button>
              </div>
            </div>
            <div className="grid grid-cols-1 gap-1 bg-slate-50 border border-slate-200 rounded-md p-2">
              {CATEGORY_OPTIONS.map((cat) => (
                <label
                  key={cat.id}
                  className="flex items-center justify-between gap-2 px-1.5 py-1 rounded hover:bg-white cursor-pointer"
                >
                  <span className="flex items-center gap-2 min-w-0">
                    <input
                      type="checkbox"
                      checked={blurCategories[cat.id]}
                      onChange={() => {
                        if (!blurEnabled && !blurCategories[cat.id]) blurAll();
                        toggleBlurCategory(cat.id);
                      }}
                    />
                    <span className="font-medium text-slate-800 truncate">{cat.label}</span>
                  </span>
                  <span className="text-[10px] text-slate-400 shrink-0">{cat.hint}</span>
                </label>
              ))}
            </div>
          </div>

          {/* Blur Strength */}
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-semibold text-slate-700 inline-flex items-center gap-1">
              <Sliders className="w-3 h-3 text-slate-500" /> Blur Strength
            </span>
            <div className="flex items-center gap-1 bg-slate-100 p-0.5 rounded">
              {(['light', 'medium', 'heavy'] as BlurIntensity[]).map((lvl) => (
                <button
                  key={lvl}
                  type="button"
                  onClick={() => setBlurIntensity(lvl)}
                  className={`px-2 py-0.5 rounded text-[11px] font-medium capitalize cursor-pointer ${
                    blurIntensity === lvl
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {lvl}
                </button>
              ))}
            </div>
          </div>

          {/* Footer Quick Actions */}
          <div className="flex items-center justify-between gap-2 pt-2 border-t border-slate-100">
            <button
              type="button"
              onClick={() => (blurEnabled ? revealAll() : blurAll())}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-slate-300 bg-white hover:bg-slate-50 text-slate-800 font-medium cursor-pointer"
            >
              {blurEnabled ? <Eye className="w-3.5 h-3.5" /> : <EyeOff className="w-3.5 h-3.5" />}
              {blurEnabled ? 'Unblur All' : 'Blur Sensitive'}
            </button>
            <div className="flex items-center gap-1.5">
              {blurBoxes.length > 0 && (
                <button
                  type="button"
                  onClick={clearBlurBoxes}
                  className="inline-flex items-center gap-1 px-2 py-1.5 rounded border border-slate-200 text-slate-600 hover:text-red-700 hover:border-red-200 cursor-pointer"
                  title="Remove all movable blur boxes"
                >
                  <Trash2 className="w-3 h-3" /> Boxes
                </button>
              )}
              <button
                type="button"
                onClick={resetSelectiveBlurs}
                className="inline-flex items-center gap-1 px-2 py-1.5 rounded border border-slate-200 text-slate-600 hover:text-slate-900 cursor-pointer"
                title="Reset manual click blurs and boxes"
              >
                <RotateCcw className="w-3 h-3" /> Reset
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

/**
 * Renders user-placed draggable and resizable frosted-glass blur boxes anywhere over the viewport
 * so presenters can censor any arbitrary region (screenshots, tables, URLs, headers) during recording.
 * Controls appear subtly on hover only, keeping the recorded video completely clean.
 */
export function ScreenBlurBoxesOverlay() {
  const { blurBoxes, blurIntensity, updateBlurBox, removeBlurBox } = usePrivacyBlur();

  if (blurBoxes.length === 0) return null;
  const px = getBlurPixels(blurIntensity) + 4;

  return (
    <div className="fixed inset-0 pointer-events-none z-[70]">
      {blurBoxes.map((box) => (
        <DraggableBlurBox
          key={box.id}
          box={box}
          blurPx={px}
          onUpdate={(patch) => updateBlurBox(box.id, patch)}
          onRemove={() => removeBlurBox(box.id)}
        />
      ))}
    </div>
  );
}

function DraggableBlurBox({
  box,
  blurPx,
  onUpdate,
  onRemove,
}: {
  box: ScreenBlurBox;
  blurPx: number;
  onUpdate: (patch: Partial<Omit<ScreenBlurBox, 'id'>>) => void;
  onRemove: () => void;
}) {
  const modeRef = useRef<'move' | 'resize' | null>(null);
  const startRef = useRef({ mx: 0, my: 0, x: 0, y: 0, w: 0, h: 0 });

  useEffect(() => {
    const onMove = (e: MouseEvent) => {
      if (!modeRef.current) return;
      const dx = e.clientX - startRef.current.mx;
      const dy = e.clientY - startRef.current.my;
      if (modeRef.current === 'move') {
        onUpdate({
          x: Math.max(0, startRef.current.x + dx),
          y: Math.max(0, startRef.current.y + dy),
        });
      } else {
        onUpdate({
          width: Math.max(60, startRef.current.w + dx),
          height: Math.max(26, startRef.current.h + dy),
        });
      }
    };
    const onUp = () => {
      modeRef.current = null;
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
    return () => {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
  }, [onUpdate]);

  return (
    <div
      onMouseDown={(e) => {
        if ((e.target as HTMLElement).dataset.handle) return;
        modeRef.current = 'move';
        startRef.current = { mx: e.clientX, my: e.clientY, x: box.x, y: box.y, w: box.width, h: box.height };
      }}
      style={{
        left: `${box.x}px`,
        top: `${box.y}px`,
        width: `${box.width}px`,
        height: `${box.height}px`,
        backdropFilter: `blur(${blurPx}px)`,
        WebkitBackdropFilter: `blur(${blurPx}px)`,
      }}
      className="group pointer-events-auto fixed rounded bg-slate-900/15 border border-transparent hover:border-cyan-500/80 cursor-move select-none transition-colors"
    >
      {/* Subtle Hover-Only Delete Handle (invisible when mouse is away for spotless video recording) */}
      <button
        type="button"
        data-handle="close"
        onClick={(e) => {
          e.stopPropagation();
          onRemove();
        }}
        title="Remove blur box"
        className="opacity-0 group-hover:opacity-100 absolute -top-2.5 -right-2.5 w-5 h-5 rounded-full bg-[#0B192C] text-white flex items-center justify-center shadow hover:bg-red-600 transition-opacity cursor-pointer"
      >
        <X className="w-3 h-3" />
      </button>

      {/* Bottom-right resize grip */}
      <div
        data-handle="resize"
        onMouseDown={(e) => {
          e.stopPropagation();
          modeRef.current = 'resize';
          startRef.current = { mx: e.clientX, my: e.clientY, x: box.x, y: box.y, w: box.width, h: box.height };
        }}
        title="Drag to resize blur box"
        className="opacity-0 group-hover:opacity-100 absolute bottom-0 right-0 w-3.5 h-3.5 cursor-nwse-resize bg-cyan-500/80 rounded-tl transition-opacity"
      />
    </div>
  );
}

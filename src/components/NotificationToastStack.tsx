import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  FileCheck2,
  FolderDown,
  FolderOpen,
  Info,
  Loader2,
  X,
} from 'lucide-react';
import React, { useState } from 'react';
import { ToastItem, useToast } from '../lib/toastContext';

function formatBytes(bytes?: number): string {
  if (!bytes || bytes <= 0) return '';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatTime(iso: string): string {
  try {
    const d = new Date(iso);
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  } catch {
    return '';
  }
}

function ToastCard({
  toast,
  onDismiss,
  onPause,
  onResume,
}: {
  toast: ToastItem;
  onDismiss: (id: string) => void;
  onPause: (id: string) => void;
  onResume: (id: string) => void;
}) {
  const [copiedSha, setCopiedSha] = useState(false);

  async function handleCopySha(sha: string) {
    try {
      await navigator.clipboard.writeText(sha);
      setCopiedSha(true);
      window.setTimeout(() => setCopiedSha(false), 2000);
    } catch {
      // Clipboard unavailable in restricted contexts
    }
  }

  const icon = (() => {
    switch (toast.variant) {
      case 'success':
        return <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />;
      case 'loading':
        return <Loader2 className="w-4 h-4 text-cyan-600 animate-spin shrink-0 mt-0.5" />;
      case 'warning':
        return <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />;
      case 'error':
        return <AlertTriangle className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />;
      default:
        return <Info className="w-4 h-4 text-cyan-700 shrink-0 mt-0.5" />;
    }
  })();

  const borderClass =
    toast.variant === 'success'
      ? 'border-emerald-300/90'
      : toast.variant === 'error'
        ? 'border-red-300/90'
        : toast.variant === 'warning'
          ? 'border-amber-300/90'
          : 'border-cyan-300/90';

  const statusLabel =
    toast.variant === 'success'
      ? 'Confirmed'
      : toast.variant === 'loading'
        ? 'In progress'
        : toast.variant === 'warning'
          ? 'Notice'
          : toast.variant === 'error'
            ? 'Failed'
            : 'Update';

  const statusTextColor =
    toast.variant === 'success'
      ? 'text-emerald-700'
      : toast.variant === 'error'
        ? 'text-red-700'
        : toast.variant === 'warning'
          ? 'text-amber-700'
          : 'text-cyan-800';

  const fileMeta = toast.fileMeta;

  return (
    <div
      role={toast.variant === 'error' ? 'alert' : 'status'}
      aria-live={toast.variant === 'error' ? 'assertive' : 'polite'}
      onMouseEnter={() => onPause(toast.id)}
      onMouseLeave={() => onResume(toast.id)}
      data-toast-id={toast.id}
      data-toast-variant={toast.variant}
      className={`pointer-events-auto w-[min(92vw,420px)] bg-white border ${borderClass} rounded-lg shadow-xl text-slate-900 overflow-hidden transition-all duration-200`}
    >
      <div className="p-3.5 space-y-2.5">
        {/* Header */}
        <div className="flex items-start justify-between gap-2.5">
          <div className="flex items-start gap-2.5 min-w-0">
            {icon}
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-[11px] font-mono tabular-nums">
                <span className={`font-semibold ${statusTextColor}`}>{statusLabel}</span>
                <span aria-hidden="true" className="text-slate-300">
                  ·
                </span>
                <span className="text-slate-500">{formatTime(toast.createdAt)}</span>
              </div>
              <h4 className="text-xs font-semibold text-slate-950 leading-snug mt-0.5">{toast.title}</h4>
              <p className="text-xs text-slate-600 leading-relaxed mt-0.5">{toast.message}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => onDismiss(toast.id)}
            aria-label="Dismiss notification"
            className="p-1 -mr-1 -mt-1 text-slate-400 hover:text-slate-800 rounded transition-colors cursor-pointer shrink-0"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>

        {/* Structured Evidence Package Confirmation Details */}
        {fileMeta && (
          <div className="pt-2 border-t border-slate-100 space-y-1.5 text-[11px]">
            <div className="flex items-center gap-1.5 text-slate-800 font-mono truncate" title={fileMeta.filename}>
              <FileCheck2 className="w-3.5 h-3.5 text-emerald-700 shrink-0" />
              <span className="truncate font-semibold">{fileMeta.filename}</span>
            </div>

            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-slate-500 font-mono tabular-nums">
              {fileMeta.packageRef && <span>Ref: {fileMeta.packageRef}</span>}
              {fileMeta.caseCount !== undefined && (
                <>
                  {fileMeta.packageRef && <span className="text-slate-300">·</span>}
                  <span>
                    {fileMeta.caseCount} {fileMeta.caseCount === 1 ? 'case' : 'cases'}
                  </span>
                </>
              )}
              {fileMeta.fileSizeBytes ? (
                <>
                  <span className="text-slate-300">·</span>
                  <span>{formatBytes(fileMeta.fileSizeBytes)}</span>
                </>
              ) : null}
            </div>

            {fileMeta.localDirectoryLabel && (
              <div className="flex items-start gap-1.5 text-slate-600">
                <FolderDown className="w-3.5 h-3.5 text-cyan-700 shrink-0 mt-0.5" />
                <div className="min-w-0 leading-snug">
                  <span>Saved to {fileMeta.localDirectoryLabel}</span>
                  {fileMeta.archivePath && (
                    <div className="font-mono text-[10px] text-slate-400 truncate" title={fileMeta.archivePath}>
                      Forensic copy: {fileMeta.archivePath}
                    </div>
                  )}
                </div>
              </div>
            )}

            {fileMeta.sha256 && (
              <div className="flex items-center justify-between gap-2 pt-1 text-[10px] font-mono tabular-nums text-slate-500">
                <span className="truncate" title={fileMeta.sha256}>
                  SHA-256: {fileMeta.sha256.slice(0, 20)}…
                </span>
                <div className="flex items-center gap-1.5 shrink-0">
                  {window.saShieldDesktop?.isDesktop && (
                    <button
                      type="button"
                      onClick={() => window.saShieldDesktop?.openDataFolder('exports')}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-cyan-200 bg-cyan-50 hover:bg-cyan-100 text-cyan-900 font-sans font-medium whitespace-nowrap cursor-pointer transition-colors"
                    >
                      <FolderOpen className="w-3 h-3 text-cyan-700" />
                      Open Folder
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => handleCopySha(fileMeta.sha256!)}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-slate-200 bg-slate-50 hover:bg-slate-100 text-slate-700 font-sans font-medium whitespace-nowrap cursor-pointer transition-colors"
                  >
                    {copiedSha ? (
                      <>
                        <Check className="w-3 h-3 text-emerald-600" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="w-3 h-3 text-slate-500" />
                        Copy Hash
                      </>
                    )}
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Subtle hairline bottom indicator */}
      <div className="h-[2px] w-full bg-slate-100 overflow-hidden">
        <div
          className={`h-full ${
            toast.variant === 'success'
              ? 'bg-emerald-600'
              : toast.variant === 'error'
                ? 'bg-red-600'
                : toast.variant === 'warning'
                  ? 'bg-amber-500'
                  : 'bg-cyan-600'
          } ${toast.variant === 'loading' ? 'w-2/3 animate-pulse' : 'w-full'}`}
        />
      </div>
    </div>
  );
}

export function NotificationToastStack() {
  const { toasts, dismissToast, pauseToast, resumeToast } = useToast();

  if (toasts.length === 0) return null;

  return (
    <div
      aria-label="Notifications"
      className="fixed top-16 right-5 z-[70] flex flex-col gap-2.5 pointer-events-none"
    >
      {toasts.map((toast) => (
        <ToastCard
          key={toast.id}
          toast={toast}
          onDismiss={dismissToast}
          onPause={pauseToast}
          onResume={resumeToast}
        />
      ))}
    </div>
  );
}

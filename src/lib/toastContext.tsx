import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';

export type ToastVariant = 'success' | 'info' | 'warning' | 'error' | 'loading';

export interface ToastFileMetadata {
  filename: string;
  packageRef?: string;
  sha256?: string;
  caseCount?: number;
  fileSizeBytes?: number;
  localDirectoryLabel?: string;
  archivePath?: string;
}

export interface ToastItem {
  id: string;
  variant: ToastVariant;
  title: string;
  message: string;
  createdAt: string;
  durationMs: number; // 0 = persistent until updated or manually dismissed
  fileMeta?: ToastFileMetadata;
}

export interface ShowToastInput {
  id?: string;
  variant: ToastVariant;
  title: string;
  message: string;
  durationMs?: number;
  fileMeta?: ToastFileMetadata;
}

interface ToastContextValue {
  toasts: ToastItem[];
  showToast: (input: ShowToastInput) => string;
  updateToast: (id: string, patch: Partial<Omit<ToastItem, 'id'>>) => void;
  dismissToast: (id: string) => void;
  pauseToast: (id: string) => void;
  resumeToast: (id: string) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

const DEFAULT_DURATION_MS: Record<ToastVariant, number> = {
  success: 9500,
  info: 6000,
  warning: 8000,
  error: 10000,
  loading: 0,
};

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const timersRef = useRef<Map<string, { timerId: number; remaining: number; startedAt: number }>>(new Map());

  const clearTimer = useCallback((id: string) => {
    const entry = timersRef.current.get(id);
    if (entry) {
      window.clearTimeout(entry.timerId);
      timersRef.current.delete(id);
    }
  }, []);

  const dismissToast = useCallback(
    (id: string) => {
      clearTimer(id);
      setToasts((prev) => prev.filter((t) => t.id !== id));
    },
    [clearTimer]
  );

  const scheduleDismiss = useCallback(
    (id: string, durationMs: number) => {
      clearTimer(id);
      if (durationMs <= 0) return;
      const startedAt = Date.now();
      const timerId = window.setTimeout(() => {
        timersRef.current.delete(id);
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, durationMs);
      timersRef.current.set(id, { timerId, remaining: durationMs, startedAt });
    },
    [clearTimer]
  );

  const pauseToast = useCallback((id: string) => {
    const entry = timersRef.current.get(id);
    if (!entry) return;
    window.clearTimeout(entry.timerId);
    const elapsed = Date.now() - entry.startedAt;
    const remaining = Math.max(800, entry.remaining - elapsed);
    timersRef.current.set(id, { timerId: 0, remaining, startedAt: 0 });
  }, []);

  const resumeToast = useCallback(
    (id: string) => {
      const entry = timersRef.current.get(id);
      if (!entry || entry.timerId !== 0) return;
      scheduleDismiss(id, entry.remaining);
    },
    [scheduleDismiss]
  );

  const showToast = useCallback(
    (input: ShowToastInput): string => {
      const id = input.id || `toast-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      const durationMs = input.durationMs !== undefined ? input.durationMs : DEFAULT_DURATION_MS[input.variant];
      const nextToast: ToastItem = {
        id,
        variant: input.variant,
        title: input.title,
        message: input.message,
        createdAt: new Date().toISOString(),
        durationMs,
        fileMeta: input.fileMeta,
      };

      setToasts((prev) => {
        const filtered = prev.filter((t) => t.id !== id);
        return [nextToast, ...filtered].slice(0, 4);
      });

      scheduleDismiss(id, durationMs);
      return id;
    },
    [scheduleDismiss]
  );

  const updateToast = useCallback(
    (id: string, patch: Partial<Omit<ToastItem, 'id'>>) => {
      let resolvedDuration: number | null = null;
      setToasts((prev) =>
        prev.map((t) => {
          if (t.id !== id) return t;
          const nextVariant = patch.variant ?? t.variant;
          const nextDuration =
            patch.durationMs !== undefined
              ? patch.durationMs
              : patch.variant
                ? DEFAULT_DURATION_MS[nextVariant]
                : t.durationMs;
          resolvedDuration = nextDuration;
          return {
            ...t,
            ...patch,
            variant: nextVariant,
            durationMs: nextDuration,
            createdAt: new Date().toISOString(),
          };
        })
      );

      if (resolvedDuration !== null) {
        scheduleDismiss(id, resolvedDuration);
      }
    },
    [scheduleDismiss]
  );

  useEffect(() => {
    return () => {
      timersRef.current.forEach((entry) => {
        if (entry.timerId) window.clearTimeout(entry.timerId);
      });
      timersRef.current.clear();
    };
  }, []);

  return (
    <ToastContext.Provider value={{ toasts, showToast, updateToast, dismissToast, pauseToast, resumeToast }}>
      {children}
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) {
    throw new Error('useToast must be used within a ToastProvider');
  }
  return ctx;
}

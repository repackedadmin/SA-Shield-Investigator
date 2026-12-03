import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { RedactionProfile } from '../types/investigation';
import { apiFetch } from './api';

const INACTIVITY_REMASK_MS = 5 * 60 * 1000; // 5 minutes automatic re-masking
const LS_BLUR_PII_KEY = 'sa_shield_blur_pii_v1';
const LS_ACTIVE_PROFILE_KEY = 'sa_shield_active_redaction_profile_v1';

export type BlurCategory = 'ip' | 'phone' | 'email' | 'financial' | 'personal' | 'domains';
export type BlurIntensity = 'light' | 'medium' | 'heavy';

export interface ScreenBlurBox {
  id: string;
  x: number;
  y: number;
  width: number;
  height: number;
}

export const DEFAULT_BLUR_CATEGORIES: Record<BlurCategory, boolean> = {
  ip: true,
  phone: true,
  email: true,
  financial: true,
  personal: true,
  domains: false,
};

export function getBlurRadiusClass(intensity: BlurIntensity): string {
  if (intensity === 'light') return 'blur-[4px]';
  if (intensity === 'heavy') return 'blur-[12px]';
  return 'blur-[7px]';
}

export function getBlurPixels(intensity: BlurIntensity): number {
  if (intensity === 'light') return 4;
  if (intensity === 'heavy') return 14;
  return 8;
}

function readBoolStorage(key: string, fallback: boolean): boolean {
  try {
    const raw = window.localStorage.getItem(key);
    if (raw === 'true') return true;
    if (raw === 'false') return false;
  } catch {
    // ignore storage errors
  }
  return fallback;
}

function readStringStorage(key: string): string | null {
  try {
    return window.localStorage.getItem(key) || null;
  } catch {
    return null;
  }
}

interface PrivacyBlurContextValue {
  /** Global visual blur shield (UI convenience, strictly separate from server-side RBAC authorisation). */
  blurEnabled: boolean;
  /** Persistent 'Blur Personal Information' toggle for Report Studio previews, Live Reports, and exported PDFs */
  blurPersonalInfo: boolean;
  /** Saved system & custom Redaction Profiles fetched from backend */
  redactionProfiles: RedactionProfile[];
  /** Currently selected/toggled Redaction Profile ID across reports (null = manual controls) */
  activeRedactionProfileId: string | null;
  /** Video Recording Mode: highlights selective blur tools and optionally opens cards directly into the blur-ready Live Report. */
  recordingMode: boolean;
  /** When Recording Mode is active, clicking an investigation card opens the Live Interactive Report directly. */
  openCardsAsReportInRecording: boolean;
  /** Interactive Click-to-Blur brush: clicking any BlurrableField / value toggles blur on that specific item. */
  clickToBlurMode: boolean;
  /** Active blur intensity */
  blurIntensity: BlurIntensity;
  /** Category-specific blur toggles used when Global Blur or Recording Mode is active */
  blurCategories: Record<BlurCategory, boolean>;
  /** Draggable/resizable frosted blur rectangles for arbitrary on-screen censoring during recording */
  blurBoxes: ScreenBlurBox[];
  /** Number of items currently revealed individually while global blur is active */
  individuallyRevealedCount: number;
  /** Number of individually blurred items while global blur is off */
  individuallyBlurredCount: number;
  /** Notice shown when sensitive information was automatically re-masked */
  autoRemaskNotice: string | null;
  clearAutoRemaskNotice: () => void;
  toggleGlobalBlur: () => void;
  setBlurEnabled: (enabled: boolean) => void;
  setBlurPersonalInfo: (enabled: boolean) => void;
  toggleBlurPersonalInfo: () => void;
  refreshRedactionProfiles: () => Promise<void>;
  applyRedactionProfile: (profileId: string | null, profilesOverride?: RedactionProfile[]) => void;
  toggleRecordingMode: () => void;
  setRecordingMode: (enabled: boolean) => void;
  setOpenCardsAsReportInRecording: (enabled: boolean) => void;
  toggleClickToBlurMode: () => void;
  setClickToBlurMode: (enabled: boolean) => void;
  setBlurIntensity: (intensity: BlurIntensity) => void;
  toggleBlurCategory: (category: BlurCategory) => void;
  setAllBlurCategories: (enabled: boolean) => void;
  isCategoryAutoBlurred: (category?: BlurCategory) => boolean;
  isItemBlurred: (itemKey: string, category?: BlurCategory) => boolean;
  toggleItemBlur: (itemKey: string, category?: BlurCategory) => void;
  blurAll: (reason?: string) => void;
  revealAll: () => void;
  resetSelectiveBlurs: () => void;
  addBlurBox: () => void;
  updateBlurBox: (id: string, patch: Partial<Omit<ScreenBlurBox, 'id'>>) => void;
  removeBlurBox: (id: string) => void;
  clearBlurBoxes: () => void;
  registerAutoRemaskListener: (cb: () => void) => () => void;
}

const PrivacyBlurContext = createContext<PrivacyBlurContextValue | null>(null);

export function PrivacyBlurProvider({ children }: { children: React.ReactNode }) {
  const [blurPersonalInfo, setBlurPersonalInfoState] = useState<boolean>(() =>
    readBoolStorage(LS_BLUR_PII_KEY, false)
  );
  const [blurEnabled, setBlurEnabledState] = useState<boolean>(() =>
    readBoolStorage(LS_BLUR_PII_KEY, false)
  );
  const [redactionProfiles, setRedactionProfiles] = useState<RedactionProfile[]>([]);
  const [activeRedactionProfileId, setActiveRedactionProfileId] = useState<string | null>(() =>
    readStringStorage(LS_ACTIVE_PROFILE_KEY)
  );
  const [recordingMode, setRecordingModeState] = useState<boolean>(false);
  const [openCardsAsReportInRecording, setOpenCardsAsReportInRecording] = useState<boolean>(true);
  const [clickToBlurMode, setClickToBlurMode] = useState<boolean>(false);
  const [blurIntensity, setBlurIntensity] = useState<BlurIntensity>('medium');
  const [blurCategories, setBlurCategories] = useState<Record<BlurCategory, boolean>>({
    ...DEFAULT_BLUR_CATEGORIES,
  });
  const [blurBoxes, setBlurBoxes] = useState<ScreenBlurBox[]>([]);

  // Explicit per-item overrides: map of itemKey -> explicit boolean (true = forced blurred, false = forced revealed)
  const [itemOverrides, setItemOverrides] = useState<Map<string, boolean>>(() => new Map());
  const [autoRemaskNotice, setAutoRemaskNotice] = useState<string | null>(null);
  const listenersRef = useRef<Set<() => void>>(new Set());

  const refreshRedactionProfiles = useCallback(async () => {
    try {
      const res = await apiFetch<{ profiles: RedactionProfile[] }>('/api/redaction-profiles');
      setRedactionProfiles(res.profiles || []);
    } catch {
      // ignore initial fetch failure before auth/server ready
    }
  }, []);

  useEffect(() => {
    refreshRedactionProfiles();
  }, [refreshRedactionProfiles]);

  const registerAutoRemaskListener = useCallback((cb: () => void) => {
    listenersRef.current.add(cb);
    return () => {
      listenersRef.current.delete(cb);
    };
  }, []);

  const clearAutoRemaskNotice = useCallback(() => setAutoRemaskNotice(null), []);

  const setBlurPersonalInfo = useCallback((enabled: boolean) => {
    setBlurPersonalInfoState(enabled);
    try {
      window.localStorage.setItem(LS_BLUR_PII_KEY, String(enabled));
    } catch {
      // ignore storage errors
    }
    if (enabled) {
      setBlurEnabledState(true);
      setBlurCategories((prev) => ({ ...prev, personal: true, phone: true, email: true }));
    }
  }, []);

  const toggleBlurPersonalInfo = useCallback(() => {
    setBlurPersonalInfoState((prev) => {
      const next = !prev;
      try {
        window.localStorage.setItem(LS_BLUR_PII_KEY, String(next));
      } catch {
        // ignore
      }
      if (next) {
        setBlurEnabledState(true);
        setBlurCategories((cats) => ({ ...cats, personal: true, phone: true, email: true }));
      }
      return next;
    });
  }, []);

  const applyRedactionProfile = useCallback(
    (profileId: string | null, profilesOverride?: RedactionProfile[]) => {
      setActiveRedactionProfileId(profileId);
      try {
        if (profileId) window.localStorage.setItem(LS_ACTIVE_PROFILE_KEY, profileId);
        else window.localStorage.removeItem(LS_ACTIVE_PROFILE_KEY);
      } catch {
        // ignore
      }
      if (!profileId) return;
      const list = profilesOverride || redactionProfiles;
      const prof = list.find((p) => p.id === profileId);
      if (!prof) return;

      const nextCats: Record<BlurCategory, boolean> = {
        personal: Boolean(prof.mask_victim_identity || prof.blur_personal_info),
        phone: Boolean(prof.mask_victim_contact || prof.blur_personal_info),
        email: Boolean(prof.mask_victim_contact || prof.blur_personal_info),
        financial: Boolean(prof.mask_bank_accounts || prof.mask_financial_amounts),
        ip: Boolean(prof.mask_ip_addresses),
        domains: Boolean(prof.mask_domains),
      };
      const anyBlurred = Object.values(nextCats).some(Boolean);
      setBlurCategories(nextCats);
      setBlurEnabledState(anyBlurred);
      setItemOverrides(new Map());
      if (prof.blur_personal_info !== undefined) {
        const nextPii = Boolean(prof.blur_personal_info);
        setBlurPersonalInfoState(nextPii);
        try {
          window.localStorage.setItem(LS_BLUR_PII_KEY, String(nextPii));
        } catch {
          // ignore
        }
      }
    },
    [redactionProfiles]
  );

  // Sync saved active profile rules once profiles load
  const initialSyncedRef = useRef(false);
  useEffect(() => {
    if (!initialSyncedRef.current && redactionProfiles.length > 0 && activeRedactionProfileId) {
      initialSyncedRef.current = true;
      const found = redactionProfiles.find((p) => p.id === activeRedactionProfileId);
      if (found) {
        setBlurCategories({
          personal: Boolean(found.mask_victim_identity || found.blur_personal_info),
          phone: Boolean(found.mask_victim_contact || found.blur_personal_info),
          email: Boolean(found.mask_victim_contact || found.blur_personal_info),
          financial: Boolean(found.mask_bank_accounts || found.mask_financial_amounts),
          ip: Boolean(found.mask_ip_addresses),
          domains: Boolean(found.mask_domains),
        });
      }
    }
  }, [redactionProfiles, activeRedactionProfileId]);

  const setBlurEnabled = useCallback((enabled: boolean) => {
    setBlurEnabledState(enabled);
    setItemOverrides(new Map());
    if (!enabled) setAutoRemaskNotice(null);
  }, []);

  const toggleGlobalBlur = useCallback(() => {
    setBlurEnabledState((prev) => !prev);
    setItemOverrides(new Map());
    setAutoRemaskNotice(null);
  }, []);

  const setRecordingMode = useCallback((enabled: boolean) => {
    setRecordingModeState(enabled);
    if (enabled) {
      setBlurEnabledState(true);
      setClickToBlurMode(true);
    } else {
      setClickToBlurMode(false);
    }
  }, []);

  const toggleRecordingMode = useCallback(() => {
    setRecordingModeState((prev) => {
      const next = !prev;
      if (next) {
        setBlurEnabledState(true);
        setClickToBlurMode(true);
      } else {
        setClickToBlurMode(false);
      }
      return next;
    });
  }, []);

  const toggleClickToBlurMode = useCallback(() => {
    setClickToBlurMode((prev) => !prev);
  }, []);

  const toggleBlurCategory = useCallback((category: BlurCategory) => {
    setBlurCategories((prev) => ({ ...prev, [category]: !prev[category] }));
  }, []);

  const setAllBlurCategories = useCallback((enabled: boolean) => {
    setBlurCategories({
      ip: enabled,
      phone: enabled,
      email: enabled,
      financial: enabled,
      personal: enabled,
      domains: enabled,
    });
  }, []);

  const blurAll = useCallback((reason?: string) => {
    setBlurEnabledState(true);
    setItemOverrides(new Map());
    if (reason) setAutoRemaskNotice(reason);
  }, []);

  const revealAll = useCallback(() => {
    setBlurEnabledState(false);
    setItemOverrides(new Map());
    setAutoRemaskNotice(null);
  }, []);

  const resetSelectiveBlurs = useCallback(() => {
    setItemOverrides(new Map());
    setBlurBoxes([]);
  }, []);

  const isCategoryAutoBlurred = useCallback(
    (category?: BlurCategory) => {
      if (blurPersonalInfo && (category === 'personal' || category === 'email' || category === 'phone')) {
        return true;
      }
      if (!blurEnabled) return false;
      if (!category) return true;
      return Boolean(blurCategories[category]);
    },
    [blurEnabled, blurPersonalInfo, blurCategories]
  );

  const isItemBlurred = useCallback(
    (itemKey: string, category?: BlurCategory) => {
      if (itemOverrides.has(itemKey)) {
        return Boolean(itemOverrides.get(itemKey));
      }
      return isCategoryAutoBlurred(category);
    },
    [itemOverrides, isCategoryAutoBlurred]
  );

  const toggleItemBlur = useCallback(
    (itemKey: string, category?: BlurCategory) => {
      setItemOverrides((prev) => {
        const next = new Map(prev);
        const currentVal = next.has(itemKey) ? Boolean(next.get(itemKey)) : isCategoryAutoBlurred(category);
        next.set(itemKey, !currentVal);
        return next;
      });
    },
    [isCategoryAutoBlurred]
  );

  const addBlurBox = useCallback(() => {
    const id = `bbox-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const offset = (blurBoxes.length % 5) * 28;
    setBlurBoxes((prev) => [
      ...prev,
      {
        id,
        x: Math.max(80, Math.round(window.innerWidth / 2 - 140 + offset)),
        y: Math.max(96, Math.round(window.innerHeight / 3 + offset)),
        width: 280,
        height: 76,
      },
    ]);
  }, [blurBoxes.length]);

  const updateBlurBox = useCallback((id: string, patch: Partial<Omit<ScreenBlurBox, 'id'>>) => {
    setBlurBoxes((prev) => prev.map((b) => (b.id === id ? { ...b, ...patch } : b)));
  }, []);

  const removeBlurBox = useCallback((id: string) => {
    setBlurBoxes((prev) => prev.filter((b) => b.id !== id));
  }, []);

  const clearBlurBoxes = useCallback(() => {
    setBlurBoxes([]);
  }, []);

  // Keyboard shortcuts for smooth video recording (Alt+R Recording Mode, Alt+B Global Blur, Alt+X Click-to-Blur)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const tag = target?.tagName?.toLowerCase();
      if (tag === 'input' || tag === 'textarea' || tag === 'select' || target?.isContentEditable) return;
      if (!e.altKey) return;
      const key = e.key.toLowerCase();
      if (key === 'r') {
        e.preventDefault();
        toggleRecordingMode();
      } else if (key === 'b') {
        e.preventDefault();
        toggleGlobalBlur();
      } else if (key === 'x') {
        e.preventDefault();
        toggleClickToBlurMode();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [toggleRecordingMode, toggleGlobalBlur, toggleClickToBlurMode]);

  // Automatic re-masking after 5 minutes of inactivity
  useEffect(() => {
    let timerId: number | null = null;

    const triggerRemask = () => {
      let hadUnmasked = false;
      setBlurEnabledState((prevBlur) => {
        if (!prevBlur) hadUnmasked = true;
        return true;
      });
      setItemOverrides((prev) => {
        if (prev.size > 0) hadUnmasked = true;
        return prev.size > 0 ? new Map() : prev;
      });
      listenersRef.current.forEach((cb) => cb());
      if (hadUnmasked) {
        setAutoRemaskNotice('Sensitive information automatically re-masked after 5 minutes of inactivity.');
      }
    };

    const resetTimer = () => {
      if (timerId !== null) window.clearTimeout(timerId);
      timerId = window.setTimeout(triggerRemask, INACTIVITY_REMASK_MS);
    };

    const events: (keyof WindowEventMap)[] = ['mousemove', 'keydown', 'mousedown', 'touchstart', 'scroll'];
    events.forEach((ev) => window.addEventListener(ev, resetTimer, { passive: true }));
    resetTimer();

    return () => {
      if (timerId !== null) window.clearTimeout(timerId);
      events.forEach((ev) => window.removeEventListener(ev, resetTimer));
    };
  }, []);

  const { individuallyRevealedCount, individuallyBlurredCount } = useMemo(() => {
    let revealed = 0;
    let blurred = 0;
    itemOverrides.forEach((val) => {
      if (val) blurred += 1;
      else revealed += 1;
    });
    return { individuallyRevealedCount: revealed, individuallyBlurredCount: blurred };
  }, [itemOverrides]);

  const value = useMemo<PrivacyBlurContextValue>(
    () => ({
      blurEnabled,
      blurPersonalInfo,
      redactionProfiles,
      activeRedactionProfileId,
      recordingMode,
      openCardsAsReportInRecording,
      clickToBlurMode,
      blurIntensity,
      blurCategories,
      blurBoxes,
      individuallyRevealedCount,
      individuallyBlurredCount,
      autoRemaskNotice,
      clearAutoRemaskNotice,
      toggleGlobalBlur,
      setBlurEnabled,
      setBlurPersonalInfo,
      toggleBlurPersonalInfo,
      refreshRedactionProfiles,
      applyRedactionProfile,
      toggleRecordingMode,
      setRecordingMode,
      setOpenCardsAsReportInRecording,
      toggleClickToBlurMode,
      setClickToBlurMode,
      setBlurIntensity,
      toggleBlurCategory,
      setAllBlurCategories,
      isCategoryAutoBlurred,
      isItemBlurred,
      toggleItemBlur,
      blurAll,
      revealAll,
      resetSelectiveBlurs,
      addBlurBox,
      updateBlurBox,
      removeBlurBox,
      clearBlurBoxes,
      registerAutoRemaskListener,
    }),
    [
      blurEnabled,
      blurPersonalInfo,
      redactionProfiles,
      activeRedactionProfileId,
      recordingMode,
      openCardsAsReportInRecording,
      clickToBlurMode,
      blurIntensity,
      blurCategories,
      blurBoxes,
      individuallyRevealedCount,
      individuallyBlurredCount,
      autoRemaskNotice,
      clearAutoRemaskNotice,
      toggleGlobalBlur,
      setBlurEnabled,
      setBlurPersonalInfo,
      toggleBlurPersonalInfo,
      refreshRedactionProfiles,
      applyRedactionProfile,
      toggleRecordingMode,
      setRecordingMode,
      setOpenCardsAsReportInRecording,
      toggleClickToBlurMode,
      setBlurIntensity,
      toggleBlurCategory,
      setAllBlurCategories,
      isCategoryAutoBlurred,
      isItemBlurred,
      toggleItemBlur,
      blurAll,
      revealAll,
      resetSelectiveBlurs,
      addBlurBox,
      updateBlurBox,
      removeBlurBox,
      clearBlurBoxes,
      registerAutoRemaskListener,
    ]
  );

  return <PrivacyBlurContext.Provider value={value}>{children}</PrivacyBlurContext.Provider>;
}

export function usePrivacyBlur(): PrivacyBlurContextValue {
  const ctx = useContext(PrivacyBlurContext);
  if (!ctx) {
    throw new Error('usePrivacyBlur must be used within PrivacyBlurProvider');
  }
  return ctx;
}

import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { apiFetch } from './api';
import {
  DatabaseStatusInfo,
  ThemePresetId,
  UserSettingsProfile,
} from '../types/investigation';

export interface ThemePresetConfig {
  id: Exclude<ThemePresetId, 'custom'>;
  name: string;
  description: string;
  sidebar_bg: string;
  accent_color: string;
  surface_mode: 'light' | 'dark';
}

export const THEME_PRESETS: ThemePresetConfig[] = [
  {
    id: 'midnight_navy',
    name: 'Midnight Navy (Institutional)',
    description: 'Default high-contrast forensic workspace with deep navy chrome and cyan signal accents.',
    sidebar_bg: '#0B192C',
    accent_color: '#0891B2',
    surface_mode: 'light',
  },
  {
    id: 'parrot_cyber',
    name: 'Parrot Sec Cyber',
    description: 'Dark terminal-inspired OSINT theme styled after Parrot Security OS with emerald-cyan highlights.',
    sidebar_bg: '#06151C',
    accent_color: '#10B981',
    surface_mode: 'dark',
  },
  {
    id: 'stealth_dark',
    name: 'Stealth Obsidian',
    description: 'Low-glare charcoal dark workspace built for extended night investigations and screen recordings.',
    sidebar_bg: '#0F172A',
    accent_color: '#38BDF8',
    surface_mode: 'dark',
  },
  {
    id: 'slate_light',
    name: 'Slate Judicial',
    description: 'Crisp steel-slate sidebar and bright editorial surfaces optimised for courtroom report drafting.',
    sidebar_bg: '#1E293B',
    accent_color: '#2563EB',
    surface_mode: 'light',
  },
];

const DEFAULT_PROFILE: UserSettingsProfile = {
  id: 'default',
  first_name: '',
  surname: '',
  email: '',
  mobile: '',
  website: '',
  organisation: '',
  role_title: '',
  theme_preset: 'midnight_navy',
  sidebar_bg: '#0B192C',
  accent_color: '#0891B2',
  surface_mode: 'light',
  font_scale: 'normal',
  biometric_lock_enabled: 0,
  biometric_method: 'none',
  updated_at: '',
};

const STORAGE_KEY = 'sa_shield_theme_settings_v1';

interface ThemeContextValue {
  profile: UserSettingsProfile;
  database: DatabaseStatusInfo | null;
  loading: boolean;
  saving: boolean;
  refreshSettings: () => Promise<void>;
  saveSettings: (patch: Partial<UserSettingsProfile>) => Promise<UserSettingsProfile>;
  applyPreview: (patch: Partial<UserSettingsProfile>) => void;
}

const ThemeContext = createContext<ThemeContextValue | null>(null);

function applyDocumentTheme(p: UserSettingsProfile) {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  root.style.setProperty('--sa-sidebar-bg', p.sidebar_bg || '#0B192C');
  root.style.setProperty('--sa-accent', p.accent_color || '#0891B2');
  root.setAttribute('data-sa-surface', p.surface_mode || 'light');
  root.setAttribute('data-sa-density', p.font_scale || 'normal');
}

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  const [profile, setProfile] = useState<UserSettingsProfile>(() => {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        return { ...DEFAULT_PROFILE, ...parsed };
      }
    } catch {
      // ignore storage errors
    }
    return DEFAULT_PROFILE;
  });
  const [database, setDatabase] = useState<DatabaseStatusInfo | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [saving, setSaving] = useState<boolean>(false);

  useEffect(() => {
    applyDocumentTheme(profile);
  }, [profile]);

  const refreshSettings = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiFetch<{ profile: UserSettingsProfile; database: DatabaseStatusInfo }>('/api/settings');
      if (res?.profile) {
        const merged = { ...DEFAULT_PROFILE, ...res.profile };
        setProfile(merged);
        applyDocumentTheme(merged);
        try {
          localStorage.setItem(STORAGE_KEY, JSON.stringify(merged));
        } catch {
          // ignore
        }
      }
      if (res?.database) {
        setDatabase(res.database);
      }
    } catch {
      // keep cached/default theme gracefully
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshSettings();
  }, [refreshSettings]);

  const applyPreview = useCallback((patch: Partial<UserSettingsProfile>) => {
    setProfile((prev) => {
      const next = { ...prev, ...patch };
      applyDocumentTheme(next);
      return next;
    });
  }, []);

  const saveSettings = useCallback(async (patch: Partial<UserSettingsProfile>) => {
    setSaving(true);
    try {
      const res = await apiFetch<{ profile: UserSettingsProfile; database: DatabaseStatusInfo }>('/api/settings', {
        method: 'PATCH',
        body: JSON.stringify(patch),
      });
      const merged = { ...DEFAULT_PROFILE, ...res.profile };
      setProfile(merged);
      setDatabase(res.database);
      applyDocumentTheme(merged);
      try {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(merged));
      } catch {
        // ignore
      }
      return merged;
    } finally {
      setSaving(false);
    }
  }, []);

  return (
    <ThemeContext.Provider
      value={{
        profile,
        database,
        loading,
        saving,
        refreshSettings,
        saveSettings,
        applyPreview,
      }}
    >
      {children}
    </ThemeContext.Provider>
  );
}

export function useThemeSettings() {
  const ctx = useContext(ThemeContext);
  if (!ctx) {
    throw new Error('useThemeSettings must be used inside ThemeProvider');
  }
  return ctx;
}
